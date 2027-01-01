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
    Send { config_rev: u64, data: Vec<u8> },
    Close { config_rev: u64 },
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
        let new_rev = self.config_rev.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self
            .sender
            .try_send(Http3Command::Close { config_rev: new_rev });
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
        let config_rev = self.config_rev.load(Ordering::Acquire);
        self.sender
            .try_send(Http3Command::Send {
                config_rev,
                data: packet.buffer().to_vec(),
            })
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
                handle_read_event(&mut active, &config_rev, event, &on_transport_error);
            }
            maybe_command = receiver.recv() => {
                let Some(command) = maybe_command else {
                    break;
                };
                match command {
                    Http3Command::Close {
                        config_rev: close_rev,
                    } => {
                        if active
                            .as_ref()
                            .is_some_and(|conn| should_close_connection(conn.config_rev, close_rev))
                        {
                            if let Some(connection) = active.take() {
                                connection.close();
                            }
                        }
                    }
                    Http3Command::Send {
                        config_rev: cmd_rev,
                        data,
                    } => {
                        let Some(current_rev) = is_send_command_current(cmd_rev, &config_rev)
                        else {
                            log::debug!(
                                "dropping stale queued control http3 packet rev={} (current={})",
                                cmd_rev,
                                config_rev.load(Ordering::Acquire)
                            );
                            continue;
                        };
                        let addr = server_addr.load();
                        if active.as_ref().map(|conn| (conn.addr, conn.config_rev))
                            != Some((addr, current_rev))
                        {
                            if let Some(connection) = active.take() {
                                connection.close();
                            }
                        }
                        if active.is_none() {
                            let name = server_name.lock().clone();
                            match connect(addr, &name, &request_uri).await {
                                Ok(connection) => {
                                    if !is_connection_revision_current(
                                        current_rev,
                                        addr,
                                        &config_rev,
                                        &server_addr,
                                    ) {
                                        log::debug!(
                                            "discarding control http3 connection superseded during connect rev={}",
                                            current_rev
                                        );
                                        connection.endpoint.close(0u32.into(), &[]);
                                        continue;
                                    }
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
                                    invalidate_failed_revision(
                                        current_rev,
                                        &config_rev,
                                        &on_transport_error,
                                        format!("control http3 connect failed {}: {:?}", addr, e),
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
                            // Never silently reconnect and replay an application frame on a brand
                            // new HTTP/3 Control stream: Control tracks handshake nonce and
                            // registration state per stream, so replaying DNSQuery/ClientStatusInfo/
                            // RegistrationRequest on a fresh stream produces unregistered-session
                            // or invalid-signature rejections. Atomically invalidate this revision
                            // and report transport failure so stale queued commands are dropped by
                            // revision filtering while ControlSession performs a clean handshake.
                            invalidate_failed_revision(
                                current_rev,
                                &config_rev,
                                &on_transport_error,
                                format!("control http3 send failed {}: {:?}", addr, e),
                            );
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

fn handle_read_close_event<C>(
    active: &mut Option<C>,
    match_rev: impl FnOnce(&C) -> Option<u64>,
    close_conn: impl FnOnce(C),
    active_config_rev: &AtomicU64,
    on_transport_error: &TransportErrorCallback,
    reason: String,
) -> bool {
    let Some(failed_rev) = active.as_ref().and_then(match_rev) else {
        return false;
    };
    if let Some(connection) = active.take() {
        close_conn(connection);
    }
    invalidate_failed_revision(failed_rev, active_config_rev, on_transport_error, reason)
}

fn handle_read_event(
    active: &mut Option<ActiveConnection>,
    active_config_rev: &AtomicU64,
    event: Http3ReadEvent,
    on_transport_error: &TransportErrorCallback,
) {
    match event {
        Http3ReadEvent::Closed {
            connection_id,
            reason,
        } => {
            handle_read_close_event(
                active,
                |conn| (conn.connection_id == connection_id).then_some(conn.config_rev),
                ActiveConnection::close,
                active_config_rev,
                on_transport_error,
                reason,
            );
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

fn is_send_command_current(cmd_rev: u64, active_config_rev: &AtomicU64) -> Option<u64> {
    let current_rev = active_config_rev.load(Ordering::Acquire);
    (cmd_rev == current_rev).then_some(current_rev)
}

fn should_close_connection(active_rev: u64, close_rev: u64) -> bool {
    active_rev < close_rev
}

fn is_connection_revision_current(
    expected_rev: u64,
    expected_addr: SocketAddr,
    active_config_rev: &AtomicU64,
    server_addr: &AtomicCell<SocketAddr>,
) -> bool {
    active_config_rev.load(Ordering::Acquire) == expected_rev && server_addr.load() == expected_addr
}

fn invalidate_failed_revision(
    expected_rev: u64,
    active_config_rev: &AtomicU64,
    on_transport_error: &TransportErrorCallback,
    reason: String,
) -> bool {
    // Atomically invalidate `expected_rev` on both read and write failures so
    // any remaining queued commands from the failed connection are dropped via
    // revision filtering—even if `on_transport_error` returns early without
    // calling `reset_connection()`—while preserving newer commands enqueued
    // after a concurrent `reset_connection()`.
    if active_config_rev
        .compare_exchange(
            expected_rev,
            expected_rev.wrapping_add(1),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return false;
    }
    on_transport_error(reason);
    true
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
    use super::{
        handle_read_close_event, invalidate_failed_revision, is_connection_revision_current,
        is_send_command_current, should_close_connection, timeout_io_error, Http3Channel,
        Http3Command, TransportErrorCallback,
    };
    use crate::protocol::NetPacket;
    use crossbeam_utils::atomic::AtomicCell;
    use parking_lot::Mutex;
    use std::io;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn timeout_io_error_marks_timed_out_stage() {
        let err = timeout_io_error("send_data", Duration::from_secs(5));
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err
            .to_string()
            .contains("control http3 send_data timed out"));
    }

    #[test]
    fn reset_connection_bumps_revision_and_queues_close_with_new_rev() {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let channel = Http3Channel::new(addr, "https://control.example.com/control").unwrap();
        let before = channel.config_rev.load(Ordering::Relaxed);
        channel.reset_connection();
        assert_eq!(channel.config_rev.load(Ordering::Relaxed), before + 1);
        let mut rx = channel.receiver.lock().take().expect("receiver");
        assert!(matches!(
            rx.try_recv(),
            Ok(Http3Command::Close { config_rev }) if config_rev == before + 1
        ));
    }

    #[test]
    fn close_command_only_closes_older_connection_revisions() {
        assert!(should_close_connection(3, 4));
        assert!(!should_close_connection(4, 4));
        assert!(!should_close_connection(5, 4));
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

    #[test]
    fn send_failure_invalidates_revision_without_draining_newer_commands() {
        let rev = AtomicU64::new(3);
        let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let errors_cb = errors.clone();
        let cb: TransportErrorCallback = Arc::new(move |reason| {
            errors_cb.lock().push(reason);
        });

        assert!(invalidate_failed_revision(
            3,
            &rev,
            &cb,
            "control http3 send failed".to_string(),
        ));
        assert_eq!(errors.lock().len(), 1);
        assert_eq!(rev.load(Ordering::Acquire), 4);
        // Any remaining queued commands stamped with rev=3 are now filtered out.
        assert_eq!(is_send_command_current(3, &rev), None);
        // Commands stamped with rev=4 remain valid.
        assert_eq!(is_send_command_current(4, &rev), Some(4));
    }

    #[test]
    fn send_failure_on_superseded_revision_does_not_bump_or_report_error() {
        let rev = AtomicU64::new(4);
        let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let errors_cb = errors.clone();
        let cb: TransportErrorCallback = Arc::new(move |reason| {
            errors_cb.lock().push(reason);
        });

        assert!(!invalidate_failed_revision(
            3,
            &rev,
            &cb,
            "stale send failed".to_string(),
        ));
        assert!(errors.lock().is_empty());
        assert_eq!(rev.load(Ordering::Acquire), 4);
        assert_eq!(is_send_command_current(4, &rev), Some(4));
    }

    #[test]
    fn read_failure_invalidates_revision_so_queued_commands_become_stale() {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let channel = Http3Channel::new(addr, "https://control.example.com/control").unwrap();
        let rev_arc = channel.config_rev_arc_for_test();
        let mut rx = channel.take_receiver_for_test().expect("receiver");

        // Enqueue a command on rev=0 (e.g. RegistrationRequest on an active stream).
        let pkt = NetPacket::new0(16, vec![7u8; 16]).unwrap();
        channel.send_packet(&pkt).unwrap();

        // Simulate read-loop close while on_transport_error does NOT call reset_connection()
        // (matching early-return branches in ControlSession::force_reconnect_without_callback).
        let mut active: Option<(u64, u64)> = Some((10, 0));
        let mut closed = false;
        let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let errors_cb = errors.clone();
        let cb: TransportErrorCallback = Arc::new(move |reason| {
            errors_cb.lock().push(reason);
        });

        assert!(handle_read_close_event(
            &mut active,
            |&(id, rev)| (id == 10).then_some(rev),
            |_| closed = true,
            &rev_arc,
            &cb,
            "control http3 read failed".to_string(),
        ));
        assert!(closed);
        assert!(active.is_none());
        assert_eq!(errors.lock().len(), 1);
        assert_eq!(rev_arc.load(Ordering::Acquire), 1);

        // The previously queued rev=0 command must now be filtered out as stale.
        match rx.try_recv().expect("queued command") {
            Http3Command::Send { config_rev, .. } => {
                assert_eq!(config_rev, 0);
                assert_eq!(is_send_command_current(config_rev, &rev_arc), None);
            }
            Http3Command::Close { .. } => panic!("expected Send command"),
        }
    }

    #[test]
    fn send_packet_stamps_config_rev_and_drops_stale_queued_commands_after_reset() {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let channel = Http3Channel::new(addr, "https://control.example.com/control").unwrap();
        let rev_arc = channel.config_rev_arc_for_test();
        let mut rx = channel.take_receiver_for_test().expect("receiver");

        let pkt1 = NetPacket::new0(16, vec![0u8; 16]).unwrap();
        channel.send_packet(&pkt1).unwrap();
        channel.reset_connection();
        let pkt2 = NetPacket::new0(16, vec![1u8; 16]).unwrap();
        channel.send_packet(&pkt2).unwrap();

        match rx.try_recv().expect("first send") {
            Http3Command::Send { config_rev, .. } => {
                assert_eq!(config_rev, 0);
                assert_eq!(is_send_command_current(config_rev, &rev_arc), None);
            }
            Http3Command::Close { .. } => panic!("expected queued Send before Close"),
        }
        assert!(matches!(
            rx.try_recv(),
            Ok(Http3Command::Close { config_rev: 1 })
        ));
        match rx.try_recv().expect("second send") {
            Http3Command::Send { config_rev, .. } => {
                assert_eq!(config_rev, 1);
                assert_eq!(is_send_command_current(config_rev, &rev_arc), Some(1));
            }
            Http3Command::Close { .. } => panic!("expected post-reset Send after Close"),
        }
    }

    #[test]
    fn connection_revision_check_rejects_stale_rev_or_changed_addr() {
        let addr1: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.2:443".parse().unwrap();
        let rev = AtomicU64::new(2);
        let cell = AtomicCell::new(addr1);
        assert!(is_connection_revision_current(2, addr1, &rev, &cell));
        assert!(!is_connection_revision_current(1, addr1, &rev, &cell));
        cell.store(addr2);
        assert!(!is_connection_revision_current(2, addr1, &rev, &cell));
    }
}
