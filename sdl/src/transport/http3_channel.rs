use anyhow::Context;
use bytes::{Buf, Bytes};
use futures_util::future;
use h3::client::{RequestStream, SendRequest};
use h3_quinn::quinn::crypto::rustls::QuicClientConfig;
use h3_quinn::{quinn, RecvStream as H3RecvStream, SendStream as H3SendStream};
use rustls::RootCertStore;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tokio::sync::mpsc::{channel, unbounded_channel, Receiver, Sender, UnboundedSender};

use crossbeam_utils::atomic::AtomicCell;
use parking_lot::Mutex;

use crate::protocol::NetPacket;
use crate::transport::control_addr::parse_control_address;
use crate::transport::quic_channel::{consume_pending_frames, frame_packet, PacketCallback};
use crate::transport::ConnectProtocol;
use crate::transport::TransportEndpoint;
use crate::util::StopManager;

type TransportErrorCallback = Arc<dyn Fn(String) + Send + Sync>;

const CONTROL_HTTP3_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_HTTP3_SETUP_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_HTTP3_SEND_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) enum Http3Command {
    Send(Vec<u8>),
    Close,
}

enum Http3ReadEvent {
    Closed { connection_id: u64, reason: String },
}

struct ActiveConnection {
    connection_id: u64,
    addr: SocketAddr,
    config_rev: u64,
    endpoint: quinn::Endpoint,
    _request_sender: SendRequest<h3_quinn::OpenStreams, Bytes>,
    send: RequestStream<H3SendStream<Bytes>, Bytes>,
    reader_task: tokio::task::JoinHandle<()>,
}

impl ActiveConnection {
    fn close(self) {
        self.reader_task.abort();
        self.endpoint.close(0u32.into(), &[]);
    }
}

#[derive(Clone)]
pub struct Http3Channel {
    server_addr: Arc<AtomicCell<SocketAddr>>,
    server_name: Arc<Mutex<String>>,
    request_uri: String,
    config_rev: Arc<AtomicU64>,
    sender: Sender<Http3Command>,
    receiver: Arc<Mutex<Option<Receiver<Http3Command>>>>,
}

impl Http3Channel {
    pub fn new(server_addr: SocketAddr, server_addr_str: &str) -> anyhow::Result<Self> {
        let control_addr = parse_control_address(server_addr_str)?;
        let (sender, receiver) = channel(128);
        Ok(Self {
            server_addr: Arc::new(AtomicCell::new(server_addr)),
            server_name: Arc::new(Mutex::new(control_addr.server_name().to_string())),
            request_uri: control_addr.request_uri().to_string(),
            config_rev: Arc::new(AtomicU64::new(0)),
            sender,
            receiver: Arc::new(Mutex::new(Some(receiver))),
        })
    }

    pub fn start<F, E>(
        &self,
        stop_manager: StopManager,
        on_packet: F,
        on_transport_error: E,
    ) -> anyhow::Result<()>
    where
        F: Fn(Vec<u8>, TransportEndpoint) + Send + Sync + 'static,
        E: Fn(String) + Send + Sync + 'static,
    {
        let Some(receiver) = self.receiver.lock().take() else {
            return Ok(());
        };
        let callback: PacketCallback = Arc::new(on_packet);
        let on_transport_error: TransportErrorCallback = Arc::new(on_transport_error);
        let server_addr = self.server_addr.clone();
        let server_name = self.server_name.clone();
        let config_rev = self.config_rev.clone();
        let request_uri = self.request_uri.clone();
        let worker_name = "controlHttp3".to_string();
        let (stop_sender, stop_receiver) = tokio::sync::oneshot::channel::<()>();
        let worker = stop_manager.add_listener(worker_name.clone(), move || {
            let _ = stop_sender.send(());
        })?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .with_context(|| format!("{worker_name} runtime build failed"))?;
        thread::Builder::new()
            .name(worker_name.clone())
            .spawn(move || {
                let worker_task = runtime.spawn(async move {
                    run_http3_worker(
                        receiver,
                        server_addr,
                        server_name,
                        config_rev,
                        request_uri,
                        callback,
                        on_transport_error,
                    )
                    .await;
                });
                runtime.block_on(async {
                    let mut worker_task = worker_task;
                    tokio::select! {
                        _ = stop_receiver => {
                            worker_task.abort();
                            let _ = worker_task.await;
                        }
                        _ = &mut worker_task => {}
                    }
                });
                runtime.shutdown_background();
                drop(worker);
            })
            .with_context(|| format!("{worker_name} thread build failed"))?;
        Ok(())
    }

    pub fn update_server_addr(&self, server_addr: SocketAddr) {
        if self.server_addr.load() != server_addr {
            self.server_addr.store(server_addr);
            self.config_rev.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub fn server_addr(&self) -> SocketAddr {
        self.server_addr.load()
    }

    pub fn update_server_name(&self, server_name: String) {
        let mut guard = self.server_name.lock();
        if *guard != server_name {
            *guard = server_name;
            self.config_rev.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub fn reset_connection(&self) {
        self.config_rev.fetch_add(1, Ordering::SeqCst);
        let _ = self.sender.try_send(Http3Command::Close);
    }

    #[cfg(test)]
    pub(crate) fn config_rev_arc_for_test(&self) -> Arc<AtomicU64> {
        self.config_rev.clone()
    }

    #[cfg(test)]
    pub(crate) fn take_receiver_for_test(&self) -> Option<Receiver<Http3Command>> {
        self.receiver.lock().take()
    }

    pub fn send_packet<B: AsRef<[u8]>>(&self, packet: &NetPacket<B>) -> io::Result<()> {
        self.sender
            .try_send(Http3Command::Send(packet.buffer().to_vec()))
            .map_err(|e| match e {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    io::Error::new(io::ErrorKind::WouldBlock, "control http3 queue full")
                }
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    io::Error::new(io::ErrorKind::NotConnected, "control http3 worker stopped")
                }
            })
    }
}

async fn run_http3_worker(
    mut receiver: Receiver<Http3Command>,
    server_addr: Arc<AtomicCell<SocketAddr>>,
    server_name: Arc<Mutex<String>>,
    config_rev: Arc<AtomicU64>,
    request_uri: String,
    on_packet: PacketCallback,
    on_transport_error: TransportErrorCallback,
) {
    let (read_event_sender, mut read_event_receiver) = unbounded_channel();
    let mut active: Option<ActiveConnection> = None;
    let mut next_connection_id = 1u64;
    loop {
        tokio::select! {
            maybe_event = read_event_receiver.recv() => {
                let Some(event) = maybe_event else {
                    continue;
                };
                handle_read_event(&mut active, event, &on_transport_error);
            }
            maybe_command = receiver.recv() => {
                let Some(command) = maybe_command else {
                    break;
                };
                match command {
                    Http3Command::Close => {
                        if let Some(connection) = active.take() {
                            connection.close();
                        }
                    }
                    Http3Command::Send(data) => {
                        let addr = server_addr.load();
                        let current_rev = config_rev.load(Ordering::Acquire);
                        if active.as_ref().map(|conn| (conn.addr, conn.config_rev)) != Some((addr, current_rev)) {
                            if let Some(connection) = active.take() {
                                connection.close();
                            }
                        }
                        if active.is_none() {
                            let name = server_name.lock().clone();
                            match connect(addr, &name, &request_uri).await {
                                Ok(connection) => {
                                    active = Some(register_active_connection(
                                        connection,
                                        current_rev,
                                        config_rev.clone(),
                                        &mut next_connection_id,
                                        on_packet.clone(),
                                        read_event_sender.clone(),
                                    ));
                                }
                                Err(e) => {
                                    log::warn!("control http3 connect failed {}: {:?}", addr, e);
                                    report_transport_failure(
                                        &mut receiver,
                                        &on_transport_error,
                                        format!("control http3 connect failed {}: {:?}", addr, e),
                                        addr,
                                    );
                                    continue;
                                }
                            }
                        }
                        let frame = Bytes::from(frame_packet(&data));
                        let send_result = if let Some(connection) = active.as_mut() {
                            send_h3_data(&mut connection.send, frame).await
                        } else {
                            continue;
                        };
                        if let Err(e) = send_result {
                            log::warn!("control http3 send failed {}: {:?}", addr, e);
                            if let Some(connection) = active.take() {
                                connection.close();
                            }
                            let name = server_name.lock().clone();
                            match connect(addr, &name, &request_uri).await {
                                Ok(connection) => {
                                    let Http3ClientConnection {
                                        addr,
                                        endpoint,
                                        request_sender,
                                        mut send,
                                        recv,
                                        remote_endpoint,
                                    } = connection;
                                    let connection_id = next_connection_id;
                                    next_connection_id = next_connection_id.wrapping_add(1);
                                    let reader_task = spawn_h3_reader(
                                        connection_id,
                                        current_rev,
                                        config_rev.clone(),
                                        recv,
                                        remote_endpoint,
                                        on_packet.clone(),
                                        read_event_sender.clone(),
                                    );
                                    if let Err(e) = send_h3_data(
                                        &mut send,
                                        Bytes::from(frame_packet(&data)),
                                    )
                                    .await
                                    {
                                        log::warn!("control http3 resend failed {}: {:?}", addr, e);
                                        reader_task.abort();
                                        report_transport_failure(
                                            &mut receiver,
                                            &on_transport_error,
                                            format!(
                                                "control http3 resend failed {}: {:?}",
                                                addr, e
                                            ),
                                            addr,
                                        );
                                        endpoint.close(0u32.into(), &[]);
                                    } else {
                                        active = Some(ActiveConnection {
                                            connection_id,
                                            addr,
                                            config_rev: current_rev,
                                            endpoint,
                                            _request_sender: request_sender,
                                            send,
                                            reader_task,
                                        });
                                    }
                                }
                                Err(e) => {
                                    log::warn!("control http3 reconnect failed {}: {:?}", addr, e);
                                    report_transport_failure(
                                        &mut receiver,
                                        &on_transport_error,
                                        format!(
                                            "control http3 reconnect failed {}: {:?}",
                                            addr, e
                                        ),
                                        addr,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(connection) = active {
        connection.close();
    }
}

fn register_active_connection(
    connection: Http3ClientConnection,
    config_rev: u64,
    active_config_rev: Arc<AtomicU64>,
    next_connection_id: &mut u64,
    on_packet: PacketCallback,
    read_event_sender: UnboundedSender<Http3ReadEvent>,
) -> ActiveConnection {
    let connection_id = *next_connection_id;
    *next_connection_id = next_connection_id.wrapping_add(1);
    let Http3ClientConnection {
        addr,
        remote_endpoint,
        endpoint,
        request_sender,
        send,
        recv,
    } = connection;
    let reader_task = spawn_h3_reader(
        connection_id,
        config_rev,
        active_config_rev,
        recv,
        remote_endpoint,
        on_packet,
        read_event_sender,
    );
    ActiveConnection {
        connection_id,
        addr,
        config_rev,
        endpoint,
        _request_sender: request_sender,
        send,
        reader_task,
    }
}

fn spawn_h3_reader(
    connection_id: u64,
    connection_rev: u64,
    active_config_rev: Arc<AtomicU64>,
    recv: RequestStream<H3RecvStream, Bytes>,
    remote_endpoint: TransportEndpoint,
    on_packet: PacketCallback,
    read_event_sender: UnboundedSender<Http3ReadEvent>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let reason = match read_h3_packets(
            recv,
            connection_rev,
            &active_config_rev,
            remote_endpoint,
            on_packet,
        )
        .await
        {
            Ok(true) => format!(
                "control http3 read loop ended unexpectedly {}",
                remote_endpoint.addr
            ),
            Ok(false) => {
                // Connection was deliberately superseded (e.g. reset_connection);
                // drop without triggering a spurious transport error.
                return;
            }
            Err(e) => {
                if active_config_rev.load(Ordering::Acquire) != connection_rev {
                    return;
                }
                format!(
                    "control http3 read failed {}: {:?}",
                    remote_endpoint.addr, e
                )
            }
        };
        if active_config_rev.load(Ordering::Acquire) != connection_rev {
            return;
        }
        let _ = read_event_sender.send(Http3ReadEvent::Closed {
            connection_id,
            reason,
        });
    })
}

fn handle_read_event(
    active: &mut Option<ActiveConnection>,
    event: Http3ReadEvent,
    on_transport_error: &TransportErrorCallback,
) {
    match event {
        Http3ReadEvent::Closed {
            connection_id,
            reason,
        } => {
            if active.as_ref().map(|conn| conn.connection_id) != Some(connection_id) {
                return;
            }
            if let Some(connection) = active.take() {
                connection.close();
            }
            on_transport_error(reason);
        }
    }
}

struct Http3ClientConnection {
    addr: SocketAddr,
    remote_endpoint: TransportEndpoint,
    endpoint: quinn::Endpoint,
    request_sender: SendRequest<h3_quinn::OpenStreams, Bytes>,
    send: RequestStream<H3SendStream<Bytes>, Bytes>,
    recv: RequestStream<H3RecvStream, Bytes>,
}

async fn send_h3_data(
    send: &mut RequestStream<H3SendStream<Bytes>, Bytes>,
    frame: Bytes,
) -> io::Result<()> {
    tokio::time::timeout(CONTROL_HTTP3_SEND_TIMEOUT, send.send_data(frame))
        .await
        .map_err(|_| timeout_io_error("send_data", CONTROL_HTTP3_SEND_TIMEOUT))?
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, format!("{e:?}")))
}

fn report_transport_failure(
    receiver: &mut Receiver<Http3Command>,
    on_transport_error: &TransportErrorCallback,
    reason: String,
    addr: SocketAddr,
) {
    let drained = drain_pending_commands(receiver);
    if drained > 0 {
        log::warn!(
            "dropped {} queued control http3 packets after transport failure {}",
            drained,
            addr
        );
    }
    on_transport_error(reason);
}

fn drain_pending_commands(receiver: &mut Receiver<Http3Command>) -> usize {
    let mut drained = 0usize;
    loop {
        match receiver.try_recv() {
            Ok(Http3Command::Send(_)) => drained += 1,
            Ok(Http3Command::Close) => {}
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => return drained,
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => return drained,
        }
    }
}

fn timeout_io_error(stage: &str, timeout: Duration) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("control http3 {stage} timed out after {timeout:?}"),
    )
}

fn timeout_anyhow_error(stage: &str, timeout: Duration) -> anyhow::Error {
    anyhow::anyhow!("control http3 {stage} timed out after {timeout:?}")
}

async fn connect(
    addr: SocketAddr,
    server_name: &str,
    request_uri: &str,
) -> anyhow::Result<Http3ClientConnection> {
    if addr.ip().is_unspecified() || addr.port() == 0 {
        anyhow::bail!("control server address unresolved ({addr})");
    }
    let mut roots = RootCertStore::empty();
    let certs = rustls_native_certs::load_native_certs();
    for cert in certs.certs {
        if let Err(e) = roots.add(cert) {
            log::warn!("skip system cert {:?}", e);
        }
    }
    if roots.is_empty() {
        anyhow::bail!("no valid system root certificates for http3");
    }

    let mut client_crypto = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_crypto.enable_early_data = true;
    client_crypto.alpn_protocols = vec![b"h3".to_vec()];
    let quic_crypto = QuicClientConfig::try_from(client_crypto)?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(std::time::Duration::from_secs(30).try_into().unwrap()));
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
    client_config.transport_config(std::sync::Arc::new(transport));

    let bind_addr: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let mut endpoint = quinn::Endpoint::client(bind_addr)?;
    endpoint.set_default_client_config(client_config);

    let connecting = endpoint.connect(addr, server_name)?;
    let conn = tokio::time::timeout(CONTROL_HTTP3_CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_| timeout_anyhow_error("quic_connect", CONTROL_HTTP3_CONNECT_TIMEOUT))??;
    let remote_endpoint = TransportEndpoint::new(ConnectProtocol::QUIC, addr);

    let (request_sender, send, recv) =
        tokio::time::timeout(CONTROL_HTTP3_SETUP_TIMEOUT, async move {
            let quinn_conn = h3_quinn::Connection::new(conn);
            let (mut driver, mut send_request) = h3::client::new(quinn_conn).await?;
            tokio::spawn(async move {
                let err = future::poll_fn(|cx| driver.poll_close(cx)).await;
                if !err.is_h3_no_error() {
                    log::debug!("control http3 driver closed: {:?}", err);
                }
            });

            let request = http::Request::builder()
                .method(http::Method::POST)
                .uri(request_uri)
                .header(http::header::CONTENT_TYPE, "application/octet-stream")
                .body(())?;
            let req_stream = send_request.send_request(request).await?;
            let (send, mut recv) = req_stream.split();
            let response = recv.recv_response().await?;
            if !response.status().is_success() {
                anyhow::bail!("control http3 response status {}", response.status());
            }
            Ok::<_, anyhow::Error>((send_request, send, recv))
        })
        .await
        .map_err(|_| timeout_anyhow_error("request_setup", CONTROL_HTTP3_SETUP_TIMEOUT))??;

    Ok(Http3ClientConnection {
        addr,
        remote_endpoint,
        endpoint,
        request_sender,
        send,
        recv,
    })
}

pub(crate) fn dispatch_h3_frames_if_current(
    pending: &mut Vec<u8>,
    connection_rev: u64,
    active_config_rev: &AtomicU64,
    remote_endpoint: TransportEndpoint,
    on_packet: &PacketCallback,
) -> anyhow::Result<bool> {
    if active_config_rev.load(Ordering::Acquire) != connection_rev {
        return Ok(false);
    }
    let mut superseded = false;
    consume_pending_frames(pending, &mut |packet| {
        if superseded || active_config_rev.load(Ordering::Acquire) != connection_rev {
            superseded = true;
            return;
        }
        on_packet(packet, remote_endpoint);
    })?;
    Ok(!superseded)
}

async fn read_h3_packets(
    mut recv: RequestStream<H3RecvStream, Bytes>,
    connection_rev: u64,
    active_config_rev: &AtomicU64,
    remote_endpoint: TransportEndpoint,
    on_packet: PacketCallback,
) -> anyhow::Result<bool> {
    let mut pending = Vec::new();
    loop {
        if active_config_rev.load(Ordering::Acquire) != connection_rev {
            return Ok(false);
        }
        let Some(mut chunk) = recv.recv_data().await? else {
            return Ok(true);
        };
        let bytes = chunk.copy_to_bytes(chunk.remaining());
        pending.extend_from_slice(bytes.as_ref());
        if !dispatch_h3_frames_if_current(
            &mut pending,
            connection_rev,
            active_config_rev,
            remote_endpoint,
            &on_packet,
        )? {
            log::debug!(
                "dropping late control http3 frame from superseded connection rev={} (current={})",
                connection_rev,
                active_config_rev.load(Ordering::Acquire)
            );
            return Ok(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{drain_pending_commands, timeout_io_error, Http3Channel, Http3Command};
    use std::io;
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::sync::mpsc::channel;

    #[test]
    fn timeout_io_error_marks_timed_out_stage() {
        let err = timeout_io_error("send_data", Duration::from_secs(5));
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err
            .to_string()
            .contains("control http3 send_data timed out"));
    }

    #[test]
    fn drain_pending_commands_clears_queued_packets() {
        let (sender, mut receiver) = channel(4);
        sender.try_send(Http3Command::Send(vec![1])).unwrap();
        sender.try_send(Http3Command::Send(vec![2])).unwrap();
        sender.try_send(Http3Command::Send(vec![3])).unwrap();

        assert_eq!(drain_pending_commands(&mut receiver), 3);
        assert_eq!(drain_pending_commands(&mut receiver), 0);
    }

    #[test]
    fn reset_connection_bumps_revision_and_queues_close() {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let channel = Http3Channel::new(addr, "https://control.example.com/control").unwrap();
        let before = channel.config_rev.load(Ordering::Relaxed);
        channel.reset_connection();
        assert_eq!(channel.config_rev.load(Ordering::Relaxed), before + 1);
        let mut rx = channel.receiver.lock().take().expect("receiver");
        assert!(matches!(rx.try_recv(), Ok(Http3Command::Close)));
    }

    #[test]
    fn update_server_name_only_bumps_revision_on_change() {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let channel = Http3Channel::new(addr, "https://control.example.com/control").unwrap();
        let before = channel.config_rev.load(Ordering::Relaxed);
        channel.update_server_name("control.example.com".to_string());
        assert_eq!(channel.config_rev.load(Ordering::Relaxed), before);
        channel.update_server_name("other.example.com".to_string());
        assert_eq!(channel.config_rev.load(Ordering::Relaxed), before + 1);
    }
}
