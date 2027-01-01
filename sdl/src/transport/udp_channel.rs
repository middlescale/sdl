use fnv::FnvHashMap;
use mio::net::UdpSocket as MioUdpSocket;
use mio::{Events, Interest, Poll, Token, Waker};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};

use crate::core::Config;
use crate::data_plane::stats::DataPlaneStats;
use crate::nat::{looks_like_observed_addr_response, looks_like_stun_response};
use crate::protocol::{Protocol, Version, BUFFER_SIZE, HEAD_LEN, MAX_TTL};
use crate::transport::ConnectProtocol;
use crate::transport::TransportEndpoint;
use crate::util::StopManager;

const NOTIFY: Token = Token(0);
const UNKNOWN_UDP_GLOBAL_BURST: usize = 4096;
const UNKNOWN_UDP_GLOBAL_REFILL_PER_SEC: usize = 2048;
const UNKNOWN_UDP_PER_SOURCE_BURST: usize = 128;
const UNKNOWN_UDP_PER_SOURCE_REFILL_PER_SEC: usize = 64;
const UNKNOWN_UDP_SOURCE_TRACK_LIMIT: usize = 4096;
const UNKNOWN_UDP_SOURCE_IDLE_TTL: Duration = Duration::from_secs(30);
const UNKNOWN_UDP_SOURCE_CLEANUP_INTERVAL: Duration = Duration::from_secs(1);
static SHORT_UDP_INGRESS_DROP_COUNT: AtomicU64 = AtomicU64::new(0);
static SHORT_UDP_INGRESS_DROP_LOG_LIMITER: OnceLock<crate::util::limit::ConcurrentRateLimiter> =
    OnceLock::new();
static INVALID_UDP_INGRESS_DROP_COUNT: AtomicU64 = AtomicU64::new(0);
static INVALID_UDP_INGRESS_DROP_LOG_LIMITER: OnceLock<crate::util::limit::ConcurrentRateLimiter> =
    OnceLock::new();
static GLOBAL_UNKNOWN_UDP_RATE_LIMIT_DROP_COUNT: AtomicU64 = AtomicU64::new(0);
static GLOBAL_UNKNOWN_UDP_RATE_LIMIT_DROP_LOG_LIMITER: OnceLock<
    crate::util::limit::ConcurrentRateLimiter,
> = OnceLock::new();
static PER_SOURCE_UNKNOWN_UDP_RATE_LIMIT_DROP_COUNT: AtomicU64 = AtomicU64::new(0);
static PER_SOURCE_UNKNOWN_UDP_RATE_LIMIT_DROP_LOG_LIMITER: OnceLock<
    crate::util::limit::ConcurrentRateLimiter,
> = OnceLock::new();
static UDP_RECV_ERROR_COUNT: AtomicU64 = AtomicU64::new(0);
static UDP_RECV_ERROR_LOG_LIMITER: OnceLock<crate::util::limit::ConcurrentRateLimiter> =
    OnceLock::new();

fn log_sampled_udp_ingress_drop(
    counter: &AtomicU64,
    limiter: &'static OnceLock<crate::util::limit::ConcurrentRateLimiter>,
    message: impl FnOnce(u64) -> String,
) {
    let count = counter.fetch_add(1, Ordering::Relaxed) + 1;
    if limiter
        .get_or_init(|| crate::util::limit::ConcurrentRateLimiter::new(1, 1))
        .try_acquire()
    {
        let sampled = counter.swap(0, Ordering::Relaxed);
        let total = sampled.max(count);
        log::debug!("{}", message(total));
    }
}

struct SourceRateLimitState {
    limiter: crate::util::limit::RateLimiter,
    last_seen: Instant,
}

struct UnknownUdpIngressLimiter {
    global: crate::util::limit::RateLimiter,
    per_source_capacity: usize,
    per_source_refill_rate: usize,
    per_source: FnvHashMap<IpAddr, SourceRateLimitState>,
    last_cleanup_at: Instant,
}

enum UnknownUdpLimitDecision {
    Allow,
    GlobalLimited,
    PerSourceLimited,
}

impl UnknownUdpIngressLimiter {
    fn new(
        global_capacity: usize,
        global_refill_rate: usize,
        per_source_capacity: usize,
        per_source_refill_rate: usize,
    ) -> Self {
        Self {
            global: crate::util::limit::RateLimiter::new(global_capacity, global_refill_rate),
            per_source_capacity,
            per_source_refill_rate,
            per_source: FnvHashMap::with_capacity_and_hasher(64, Default::default()),
            last_cleanup_at: Instant::now(),
        }
    }

    fn check(&mut self, source_ip: IpAddr) -> UnknownUdpLimitDecision {
        self.maybe_cleanup_expired();
        if !self.global.try_acquire() {
            return UnknownUdpLimitDecision::GlobalLimited;
        }
        let now = Instant::now();
        if !self.per_source.contains_key(&source_ip)
            && self.per_source.len() >= UNKNOWN_UDP_SOURCE_TRACK_LIMIT
        {
            self.evict_one();
        }
        let entry = self
            .per_source
            .entry(source_ip)
            .or_insert_with(|| SourceRateLimitState {
                limiter: crate::util::limit::RateLimiter::new(
                    self.per_source_capacity,
                    self.per_source_refill_rate,
                ),
                last_seen: now,
            });
        entry.last_seen = now;
        if entry.limiter.try_acquire() {
            UnknownUdpLimitDecision::Allow
        } else {
            UnknownUdpLimitDecision::PerSourceLimited
        }
    }

    fn maybe_cleanup_expired(&mut self) {
        if self.last_cleanup_at.elapsed() < UNKNOWN_UDP_SOURCE_CLEANUP_INTERVAL {
            return;
        }
        self.last_cleanup_at = Instant::now();
        let now = Instant::now();
        self.per_source.retain(|_, state| {
            now.saturating_duration_since(state.last_seen) < UNKNOWN_UDP_SOURCE_IDLE_TTL
        });
    }

    fn evict_one(&mut self) {
        if let Some(oldest_ip) = self
            .per_source
            .iter()
            .min_by_key(|(_, state)| state.last_seen)
            .map(|(ip, _)| *ip)
        {
            self.per_source.remove(&oldest_ip);
        }
    }
}

fn looks_like_sdl_udp_packet(buf: &[u8]) -> bool {
    if buf.len() < HEAD_LEN {
        return false;
    }
    if !matches!(Version::from(buf[0] & 0x0F), Version::V2 | Version::V3) {
        return false;
    }
    if !matches!(
        Protocol::from(buf[1]),
        Protocol::Service
            | Protocol::Error
            | Protocol::Control
            | Protocol::IpTurn
            | Protocol::OtherTurn
    ) {
        return false;
    }
    let ttl = buf[3] & MAX_TTL;
    let origin_ttl = buf[3] >> 4;
    ttl != 0 && origin_ttl >= ttl
}

fn should_accept_udp_ingress_frame(buf: &[u8]) -> bool {
    looks_like_stun_response(buf)
        || looks_like_observed_addr_response(buf)
        || looks_like_sdl_udp_packet(buf)
}

#[derive(Clone)]
pub struct UdpChannel {
    state: Arc<UdpChannelState>,
    stats: DataPlaneStats,
}

struct UdpChannelState {
    driver: RwLock<Option<UdpSocketDriver>>,
    bind_interface: crate::transport::socket::LocalInterface,
    command_sender: Mutex<Option<mpsc::Sender<UdpRuntimeCommand>>>,
    command_waker: Mutex<Option<Arc<Waker>>>,
}

enum UdpRuntimeCommand {
    Rebind(mpsc::Sender<anyhow::Result<u16>>),
    Stop,
}

#[derive(Clone)]
pub(crate) struct UdpSocketDriver {
    socket: Arc<UdpSocket>,
    dual_stack: bool,
}

impl UdpChannel {
    pub fn bind(config: &Config, stats: DataPlaneStats) -> anyhow::Result<Self> {
        let port = config
            .ports
            .as_ref()
            .and_then(|ports| ports.first().copied())
            .unwrap_or(0);
        let driver = UdpSocketDriver::bind(port, &config.local_interface)?;
        Ok(Self {
            state: Arc::new(UdpChannelState {
                driver: RwLock::new(Some(driver)),
                bind_interface: config.local_interface.clone(),
                command_sender: Mutex::new(None),
                command_waker: Mutex::new(None),
            }),
            stats,
        })
    }

    pub fn local_udp_port(&self) -> io::Result<u16> {
        let driver = self.state.driver.read();
        Ok(driver
            .as_ref()
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "main UDP socket unavailable")
            })?
            .local_addr()?
            .port())
    }

    pub fn supports_ipv6(&self) -> bool {
        self.state
            .driver
            .read()
            .as_ref()
            .is_some_and(UdpSocketDriver::supports_ipv6)
    }

    pub(crate) fn egress_constraint(
        &self,
        sdl_tun_name: Option<String>,
    ) -> crate::net::path_classifier::SocketEgressConstraint {
        let dual_stack = self.supports_ipv6();
        if dual_stack {
            // Dual-stack bind_udp_ops does not call set_ip_unicast_if.
            return crate::net::path_classifier::SocketEgressConstraint {
                linux_bound_if_v4: None,
                bound_if_index_v4: None,
                sdl_tun_name,
            };
        }
        #[cfg(target_os = "linux")]
        let linux_bound_if_v4 = self
            .state
            .bind_interface
            .linux_name()
            .map(ToString::to_string);
        #[cfg(not(target_os = "linux"))]
        let linux_bound_if_v4 = None;

        #[cfg(any(target_os = "macos", target_os = "windows"))]
        let bound_if_index_v4 = self.state.bind_interface.bound_index();
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let bound_if_index_v4 = None;

        crate::net::path_classifier::SocketEgressConstraint {
            linux_bound_if_v4,
            bound_if_index_v4,
            sdl_tun_name,
        }
    }

    pub fn up_traffic_total(&self) -> u64 {
        self.stats.up_traffic_total()
    }

    pub fn up_traffic_all(&self) -> Option<(u64, std::collections::HashMap<usize, u64>)> {
        self.stats.up_traffic_all()
    }

    pub fn up_traffic_history(
        &self,
    ) -> Option<(u64, std::collections::HashMap<usize, (u64, Vec<usize>)>)> {
        self.stats.up_traffic_history()
    }

    pub fn down_traffic_total(&self) -> u64 {
        self.stats.down_traffic_total()
    }

    pub fn down_traffic_all(&self) -> Option<(u64, std::collections::HashMap<usize, u64>)> {
        self.stats.down_traffic_all()
    }

    pub fn down_traffic_history(
        &self,
    ) -> Option<(u64, std::collections::HashMap<usize, (u64, Vec<usize>)>)> {
        self.stats.down_traffic_history()
    }

    pub fn send_to(&self, buf: &[u8], addr: SocketAddr) -> io::Result<()> {
        let driver = self.state.driver.read();
        driver
            .as_ref()
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "main UDP socket unavailable")
            })?
            .send_to(buf, addr)?;
        self.record_up_traffic(buf.len());
        self.stats.record_transport_up(addr.ip(), buf.len());
        Ok(())
    }

    pub fn send_to_endpoint(&self, buf: &[u8], endpoint: TransportEndpoint) -> io::Result<()> {
        if !endpoint.protocol.is_udp() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("not udp route: {:?}", endpoint.protocol),
            ));
        }
        self.send_to(buf, endpoint.addr)
    }

    pub fn start<H, K>(
        &self,
        stop_manager: StopManager,
        recv_handler: H,
        known_source: K,
    ) -> anyhow::Result<()>
    where
        H: Fn(&mut [u8], &mut [u8], TransportEndpoint) + Clone + Send + Sync + 'static,
        K: Fn(SocketAddr) -> bool + Clone + Send + Sync + 'static,
    {
        self.start_main_listener(stop_manager, recv_handler, known_source)
    }

    /// Rebinds the main data-plane UDP socket while preserving its current
    /// port. This is used after an underlay change invalidates the old socket's
    /// interface binding or NAT mapping.
    pub fn rebind(&self) -> anyhow::Result<u16> {
        let (sender, waker) = {
            let sender = self
                .state
                .command_sender
                .lock()
                .clone()
                .ok_or_else(|| anyhow::anyhow!("main UDP listener is not running"))?;
            let waker = self
                .state
                .command_waker
                .lock()
                .clone()
                .ok_or_else(|| anyhow::anyhow!("main UDP listener is not running"))?;
            (sender, waker)
        };
        let (reply_sender, reply_receiver) = mpsc::channel();
        sender
            .send(UdpRuntimeCommand::Rebind(reply_sender))
            .map_err(|_| anyhow::anyhow!("main UDP listener is not running"))?;
        waker.wake()?;
        reply_receiver
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| anyhow::anyhow!("main UDP rebind timed out"))?
    }

    fn replace_driver(&self) -> anyhow::Result<u16> {
        let port = {
            let mut driver = self.state.driver.write();
            let port = driver
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("main UDP socket unavailable"))?
                .local_addr()?
                .port();
            *driver = None;
            port
        };
        let driver = UdpSocketDriver::bind(port, &self.state.bind_interface)?;
        *self.state.driver.write() = Some(driver);
        Ok(port)
    }

    fn record_up_traffic(&self, len: usize) {
        self.stats.record_up(0, len);
    }

    fn record_down_traffic(&self, len: usize) {
        self.stats.record_down(0, len);
    }

    fn start_main_listener<H, K>(
        &self,
        stop_manager: StopManager,
        recv_handler: H,
        known_source: K,
    ) -> anyhow::Result<()>
    where
        H: Fn(&mut [u8], &mut [u8], TransportEndpoint) + Clone + Send + Sync + 'static,
        K: Fn(SocketAddr) -> bool + Clone + Send + Sync + 'static,
    {
        let poll = Poll::new()?;
        let waker = Arc::new(Waker::new(poll.registry(), NOTIFY)?);
        let (command_sender, command_receiver) = mpsc::channel();
        {
            let mut sender = self.state.command_sender.lock();
            if sender.is_some() {
                anyhow::bail!("main UDP listener already running");
            }
            *sender = Some(command_sender.clone());
        }
        *self.state.command_waker.lock() = Some(waker.clone());
        let wake = waker.clone();
        let worker = stop_manager.add_listener("mainUdp".into(), move || {
            let _ = command_sender.send(UdpRuntimeCommand::Stop);
            if let Err(err) = wake.wake() {
                log::error!("wake main UDP listener failed: {:?}", err);
            }
        })?;
        let channel = self.clone();
        thread::Builder::new()
            .name("mainUdp".into())
            .spawn(move || {
                if let Err(err) = main_listener_loop(
                    channel.clone(),
                    poll,
                    command_receiver,
                    recv_handler,
                    known_source,
                ) {
                    log::error!("main UDP listener failed: {:?}", err);
                }
                channel.state.command_sender.lock().take();
                channel.state.command_waker.lock().take();
                drop(waker);
                // The main UDP socket is the data-plane anchor. Its listener cannot
                // exit independently, so stop the runtime rather than leave it alive
                // without a functioning data plane.
                worker.stop_all();
            })?;
        Ok(())
    }
}

fn main_listener_socket(channel: &UdpChannel) -> io::Result<MioUdpSocket> {
    let driver = channel.state.driver.read();
    let socket = driver
        .as_ref()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "main UDP socket unavailable"))?
        .socket
        .try_clone()?;
    socket.set_nonblocking(true)?;
    Ok(MioUdpSocket::from_std(socket))
}

fn main_listener_loop<H, K>(
    channel: UdpChannel,
    mut poll: Poll,
    command_receiver: mpsc::Receiver<UdpRuntimeCommand>,
    recv_handler: H,
    known_source: K,
) -> io::Result<()>
where
    H: Fn(&mut [u8], &mut [u8], TransportEndpoint) + Clone + Send + Sync + 'static,
    K: Fn(SocketAddr) -> bool + Clone + Send + Sync + 'static,
{
    let mut udp = Some(main_listener_socket(&channel)?);
    poll.registry().register(
        udp.as_mut().expect("main UDP socket"),
        Token(1),
        Interest::READABLE,
    )?;
    let mut events = Events::with_capacity(2);
    let mut buf = [0; BUFFER_SIZE];
    let mut extend = [0; BUFFER_SIZE];
    let mut unknown_limiter = UnknownUdpIngressLimiter::new(
        UNKNOWN_UDP_GLOBAL_BURST,
        UNKNOWN_UDP_GLOBAL_REFILL_PER_SEC,
        UNKNOWN_UDP_PER_SOURCE_BURST,
        UNKNOWN_UDP_PER_SOURCE_REFILL_PER_SEC,
    );
    loop {
        if let Err(err) = poll.poll(&mut events, None) {
            crate::ignore_io_interrupted(err)?;
            continue;
        }
        for event in events.iter() {
            match event.token() {
                NOTIFY => {
                    while let Ok(command) = command_receiver.try_recv() {
                        match command {
                            UdpRuntimeCommand::Stop => return Ok(()),
                            UdpRuntimeCommand::Rebind(reply) => {
                                if let Some(mut old_socket) = udp.take() {
                                    poll.registry().deregister(&mut old_socket)?;
                                    drop(old_socket);
                                }
                                let result = channel.replace_driver().and_then(|port| {
                                    let mut socket = main_listener_socket(&channel)?;
                                    poll.registry().register(
                                        &mut socket,
                                        Token(1),
                                        Interest::READABLE,
                                    )?;
                                    udp = Some(socket);
                                    Ok(port)
                                });
                                if let Err(err) = &result {
                                    log::warn!("main UDP rebind failed: {:?}", err);
                                }
                                let _ = reply.send(result);
                            }
                        }
                    }
                }
                Token(1) => {
                    let Some(udp) = udp.as_mut() else {
                        continue;
                    };
                    drain_udp_datagrams(
                        udp,
                        &mut buf,
                        &mut extend,
                        &recv_handler,
                        &known_source,
                        should_accept_udp_ingress_frame,
                        |len, addr| {
                            channel.record_down_traffic(len);
                            channel.stats.record_transport_down(addr.ip(), len);
                        },
                        &mut unknown_limiter,
                    )?;
                }
                token => log::error!("invalid UDP token {:?}", token),
            }
        }
    }
}

impl UdpSocketDriver {
    pub(crate) fn bind(
        port: u16,
        default_interface: &crate::transport::socket::LocalInterface,
    ) -> anyhow::Result<Self> {
        let (socket, dual_stack) = match bind_dual_stack_udp(port, default_interface) {
            Ok(socket) => (socket, true),
            Err(e) => {
                log::warn!("bind dual-stack udp failed: {:?}", e);
                (bind_ipv4_udp(port, default_interface)?, false)
            }
        };
        Ok(Self {
            socket: Arc::new(socket),
            dual_stack,
        })
    }

    pub(crate) fn bind_unspecified_for_remote(remote_addr: SocketAddr) -> anyhow::Result<Self> {
        let bind_addr = match remote_addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = UdpSocket::bind(bind_addr)?;
        Ok(Self {
            socket: Arc::new(socket),
            dual_stack: false,
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) fn supports_ipv6(&self) -> bool {
        self.dual_stack
    }

    pub(crate) fn send_to(&self, buf: &[u8], addr: SocketAddr) -> io::Result<()> {
        let addr = normalize_send_addr(self.dual_stack, addr);
        self.socket.send_to(buf, addr)?;
        Ok(())
    }

    pub(crate) fn start_named<H, K, A, D>(
        &self,
        stop_manager: StopManager,
        worker_name: &str,
        recv_handler: H,
        known_source: K,
        accept_frame: A,
        down_traffic_hook: D,
    ) -> anyhow::Result<()>
    where
        H: Fn(&mut [u8], &mut [u8], TransportEndpoint) + Clone + Send + Sync + 'static,
        K: Fn(SocketAddr) -> bool + Clone + Send + Sync + 'static,
        A: Fn(&[u8]) -> bool + Clone + Send + Sync + 'static,
        D: Fn(usize, SocketAddr) + Clone + Send + Sync + 'static,
    {
        listen(
            self.clone(),
            stop_manager,
            worker_name,
            recv_handler,
            known_source,
            accept_frame,
            down_traffic_hook,
        )
    }
}

fn bind_dual_stack_udp(
    port: u16,
    default_interface: &crate::transport::socket::LocalInterface,
) -> anyhow::Result<UdpSocket> {
    let addr_v6: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    let socket = crate::transport::socket::bind_udp_ops(addr_v6, false, default_interface)?;
    if let Err(e) = socket.set_recv_buffer_size(2 * 1024 * 1024) {
        log::warn!("set_recv_buffer_size {:?}", e);
    }
    Ok(socket.into())
}

fn bind_ipv4_udp(
    port: u16,
    default_interface: &crate::transport::socket::LocalInterface,
) -> anyhow::Result<UdpSocket> {
    let addr_v4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let socket = crate::transport::socket::bind_udp(addr_v4, default_interface)?;
    if let Err(e) = socket.set_recv_buffer_size(2 * 1024 * 1024) {
        log::warn!("set_recv_buffer_size {:?}", e);
    }
    Ok(socket.into())
}

fn listen<H, K, A, D>(
    driver: UdpSocketDriver,
    stop_manager: StopManager,
    worker_name: &str,
    recv_handler: H,
    known_source: K,
    accept_frame: A,
    down_traffic_hook: D,
) -> anyhow::Result<()>
where
    H: Fn(&mut [u8], &mut [u8], TransportEndpoint) + Clone + Send + Sync + 'static,
    K: Fn(SocketAddr) -> bool + Clone + Send + Sync + 'static,
    A: Fn(&[u8]) -> bool + Clone + Send + Sync + 'static,
    D: Fn(usize, SocketAddr) + Clone + Send + Sync + 'static,
{
    let poll = Poll::new()?;
    let waker = Arc::new(Waker::new(poll.registry(), NOTIFY)?);
    let wake = waker.clone();
    let worker_name = worker_name.to_string();
    let worker = stop_manager.add_listener(worker_name.clone(), move || {
        if let Err(e) = wake.wake() {
            log::error!("{:?}", e);
        }
    })?;
    thread::Builder::new().name(worker_name).spawn(move || {
        if let Err(e) = listen_loop(
            driver,
            poll,
            recv_handler,
            known_source,
            accept_frame,
            down_traffic_hook,
        ) {
            log::error!("{:?}", e);
        }
        drop(waker);
        worker.stop_all();
    })?;
    Ok(())
}

fn listen_loop<H, K, A, D>(
    driver: UdpSocketDriver,
    mut poll: Poll,
    recv_handler: H,
    known_source: K,
    accept_frame: A,
    down_traffic_hook: D,
) -> io::Result<()>
where
    H: Fn(&mut [u8], &mut [u8], TransportEndpoint) + Clone + Send + Sync + 'static,
    K: Fn(SocketAddr) -> bool + Clone + Send + Sync + 'static,
    A: Fn(&[u8]) -> bool + Clone + Send + Sync + 'static,
    D: Fn(usize, SocketAddr) + Clone + Send + Sync + 'static,
{
    let mut buf = [0; BUFFER_SIZE];
    let udp_socket = driver.socket.try_clone()?;
    udp_socket.set_nonblocking(true)?;
    let mut udp = MioUdpSocket::from_std(udp_socket);
    poll.registry()
        .register(&mut udp, Token(1), Interest::READABLE)?;

    let mut events = Events::with_capacity(2);
    let mut extend = [0; BUFFER_SIZE];
    let mut unknown_limiter = UnknownUdpIngressLimiter::new(
        UNKNOWN_UDP_GLOBAL_BURST,
        UNKNOWN_UDP_GLOBAL_REFILL_PER_SEC,
        UNKNOWN_UDP_PER_SOURCE_BURST,
        UNKNOWN_UDP_PER_SOURCE_REFILL_PER_SEC,
    );
    loop {
        if let Err(e) = poll.poll(&mut events, None) {
            crate::ignore_io_interrupted(e)?;
            continue;
        }
        for event in events.iter() {
            match event.token() {
                NOTIFY => return Ok(()),
                Token(1) => drain_udp_datagrams(
                    &mut udp,
                    &mut buf,
                    &mut extend,
                    &recv_handler,
                    &known_source,
                    &accept_frame,
                    &down_traffic_hook,
                    &mut unknown_limiter,
                )?,
                token => {
                    log::error!("invalid udp token {:?}", token);
                    continue;
                }
            }
        }
    }
}

fn drain_udp_datagrams<H, K, A, D>(
    udp: &mut MioUdpSocket,
    buf: &mut [u8; BUFFER_SIZE],
    extend: &mut [u8; BUFFER_SIZE],
    recv_handler: &H,
    known_source: &K,
    accept_frame: A,
    down_traffic_hook: D,
    unknown_limiter: &mut UnknownUdpIngressLimiter,
) -> io::Result<()>
where
    H: Fn(&mut [u8], &mut [u8], TransportEndpoint),
    K: Fn(SocketAddr) -> bool,
    A: Fn(&[u8]) -> bool,
    D: Fn(usize, SocketAddr),
{
    loop {
        match udp.recv_from(buf) {
            Ok((len, addr)) => {
                let addr = normalize_recv_addr(addr);
                if !known_source(addr) {
                    match unknown_limiter.check(addr.ip()) {
                        UnknownUdpLimitDecision::Allow => {}
                        UnknownUdpLimitDecision::GlobalLimited => {
                            log_sampled_udp_ingress_drop(
                                &GLOBAL_UNKNOWN_UDP_RATE_LIMIT_DROP_COUNT,
                                &GLOBAL_UNKNOWN_UDP_RATE_LIMIT_DROP_LOG_LIMITER,
                                |count| {
                                    format!(
                                        "dropping unknown udp ingress by global rate limit (sample addr={}, count={})",
                                        addr, count
                                    )
                                },
                            );
                            continue;
                        }
                        UnknownUdpLimitDecision::PerSourceLimited => {
                            log_sampled_udp_ingress_drop(
                                &PER_SOURCE_UNKNOWN_UDP_RATE_LIMIT_DROP_COUNT,
                                &PER_SOURCE_UNKNOWN_UDP_RATE_LIMIT_DROP_LOG_LIMITER,
                                |count| {
                                    format!(
                                        "dropping unknown udp ingress by per-source rate limit (sample addr={}, count={})",
                                        addr, count
                                    )
                                },
                            );
                            continue;
                        }
                    }
                }
                let packet = &mut buf[..len];
                if !accept_frame(packet) {
                    if len < HEAD_LEN {
                        log_sampled_udp_ingress_drop(
                            &SHORT_UDP_INGRESS_DROP_COUNT,
                            &SHORT_UDP_INGRESS_DROP_LOG_LIMITER,
                            |count| {
                                format!(
                                    "dropping too-short udp ingress frames (sample addr={}, len={}, count={})",
                                    addr, len, count
                                )
                            },
                        );
                    } else {
                        let head = &packet[..HEAD_LEN];
                        log_sampled_udp_ingress_drop(
                            &INVALID_UDP_INGRESS_DROP_COUNT,
                            &INVALID_UDP_INGRESS_DROP_LOG_LIMITER,
                            |count| {
                                format!(
                                    "dropping invalid udp ingress frames (sample addr={}, head={:?}, count={})",
                                    addr, head, count
                                )
                            },
                        );
                    }
                    continue;
                }
                down_traffic_hook(len, addr);
                recv_handler(
                    packet,
                    extend,
                    TransportEndpoint::new(ConnectProtocol::UDP, addr),
                );
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(err) => {
                let count = UDP_RECV_ERROR_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
                if UDP_RECV_ERROR_LOG_LIMITER
                    .get_or_init(|| crate::util::limit::ConcurrentRateLimiter::new(1, 1))
                    .try_acquire()
                {
                    let sampled = UDP_RECV_ERROR_COUNT.swap(0, Ordering::Relaxed);
                    log::warn!(
                        "UDP receive failed; pausing this drain cycle (error={:?}, count={})",
                        err,
                        sampled.max(count)
                    );
                }
                // Do not let a persistent socket error spin this listener or stop the
                // whole runtime. The next readiness notification retries the receive.
                thread::sleep(Duration::from_millis(10));
                return Ok(());
            }
        }
    }
}

pub(crate) fn normalize_send_addr(dual_stack: bool, addr: SocketAddr) -> SocketAddr {
    if dual_stack {
        if let SocketAddr::V4(addr_v4) = addr {
            return SocketAddr::V6(std::net::SocketAddrV6::new(
                addr_v4.ip().to_ipv6_mapped(),
                addr_v4.port(),
                0,
                0,
            ));
        }
    }
    addr
}

pub(crate) fn normalize_recv_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(addr_v6) => {
            if let Some(ipv4) = addr_v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(ipv4), addr_v6.port())
            } else {
                SocketAddr::V6(addr_v6)
            }
        }
        SocketAddr::V4(_) => addr,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        looks_like_sdl_udp_packet, normalize_recv_addr, normalize_send_addr,
        should_accept_udp_ingress_frame, UdpChannel, UdpChannelState, UdpSocketDriver,
        UnknownUdpIngressLimiter, UnknownUdpLimitDecision,
    };
    use crate::data_plane::stats::DataPlaneStats;
    use crate::transport::ConnectProtocol;
    use crate::transport::TransportEndpoint;
    use crate::util::StopManager;
    use parking_lot::{Mutex, RwLock};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
    use std::sync::Arc;
    use std::time::Duration;

    fn test_channel(socket: UdpSocket, dual_stack: bool, enable_traffic: bool) -> UdpChannel {
        UdpChannel {
            state: Arc::new(UdpChannelState {
                driver: RwLock::new(Some(UdpSocketDriver {
                    socket: Arc::new(socket),
                    dual_stack,
                })),
                bind_interface: Default::default(),
                command_sender: Mutex::new(None),
                command_waker: Mutex::new(None),
            }),
            stats: DataPlaneStats::new(enable_traffic),
        }
    }

    #[test]
    fn normalize_send_addr_maps_ipv4_when_dual_stack() {
        let channel = test_channel(UdpSocket::bind("127.0.0.1:0").unwrap(), true, false);
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3000));

        let normalized = normalize_send_addr(
            channel.state.driver.read().as_ref().unwrap().dual_stack,
            addr,
        );

        assert_eq!(
            normalized,
            SocketAddr::V6(SocketAddrV6::new(
                Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
                3000,
                0,
                0,
            ))
        );
    }

    #[test]
    fn normalize_recv_addr_restores_ipv4_from_mapped_ipv6() {
        let _ = test_channel(UdpSocket::bind("127.0.0.1:0").unwrap(), true, false);
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped(),
            4000,
            0,
            0,
        ));

        let normalized = normalize_recv_addr(mapped);

        assert_eq!(
            normalized,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 4000))
        );
    }

    #[test]
    fn send_to_uses_single_socket_and_records_up_traffic() {
        let sender = test_channel(UdpSocket::bind("127.0.0.1:0").unwrap(), false, true);
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();

        let payload = b"hello-udp";
        sender
            .send_to(payload, receiver.local_addr().unwrap())
            .unwrap();

        let mut buf = [0_u8; 64];
        let (len, from) = receiver.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], payload);
        assert_eq!(from.port(), sender.local_udp_port().unwrap());
        assert_eq!(sender.up_traffic_total(), payload.len() as u64);
        assert_eq!(
            sender.up_traffic_all(),
            Some((
                payload.len() as u64,
                std::collections::HashMap::from([(0_usize, payload.len() as u64)]),
            ))
        );
    }

    #[test]
    fn main_listener_rebind_reuses_the_existing_port() {
        let channel = test_channel(UdpSocket::bind("0.0.0.0:0").unwrap(), false, false);
        let port = channel.local_udp_port().unwrap();
        let stop_manager = StopManager::new(|| {});
        channel
            .start(stop_manager.clone(), |_, _, _| {}, |_| true)
            .unwrap();

        assert_eq!(channel.rebind().unwrap(), port);
        assert_eq!(channel.local_udp_port().unwrap(), port);

        stop_manager.stop();
        assert!(stop_manager.wait_timeout(Duration::from_secs(1)));
    }

    #[test]
    fn send_to_endpoint_rejects_non_udp_route() {
        let channel = test_channel(UdpSocket::bind("127.0.0.1:0").unwrap(), false, false);
        let endpoint = TransportEndpoint::new(
            ConnectProtocol::QUIC,
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 3000, 0, 0)),
        );

        let err = channel.send_to_endpoint(b"nope", endpoint).unwrap_err();

        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn record_down_traffic_uses_single_channel_slot() {
        let channel = test_channel(UdpSocket::bind("127.0.0.1:0").unwrap(), false, true);

        channel.record_down_traffic(7);
        channel.record_down_traffic(5);

        assert_eq!(channel.down_traffic_total(), 12);
        assert_eq!(
            channel.down_traffic_all(),
            Some((12, std::collections::HashMap::from([(0_usize, 12_u64)])))
        );
    }

    #[test]
    fn accept_udp_ingress_frame_accepts_stun_response_shape() {
        let buf = [
            0x01, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
        ];

        assert!(should_accept_udp_ingress_frame(&buf));
    }

    #[test]
    fn should_accept_udp_ingress_frame_accepts_observed_addr_response() {
        let mut buf = [0u8; 52];
        buf[0..4].copy_from_slice(b"MOA1");
        buf[4] = 1;
        buf[5] = 2;
        assert!(super::should_accept_udp_ingress_frame(&buf));
        assert!(!super::should_accept_udp_ingress_frame(&buf[..51]));
    }

    #[test]
    fn looks_like_sdl_udp_packet_accepts_valid_head() {
        let mut buf = [0_u8; 12];
        buf[0] = 3;
        buf[1] = 1;
        buf[3] = 0x11;

        assert!(looks_like_sdl_udp_packet(&buf));
    }

    #[test]
    fn looks_like_sdl_udp_packet_rejects_unknown_version() {
        let mut buf = [0_u8; 12];
        buf[0] = 1;
        buf[1] = 1;
        buf[3] = 0x11;

        assert!(!looks_like_sdl_udp_packet(&buf));
    }

    #[test]
    fn looks_like_sdl_udp_packet_rejects_unknown_protocol() {
        let mut buf = [0_u8; 12];
        buf[0] = 3;
        buf[1] = 99;
        buf[3] = 0x11;

        assert!(!looks_like_sdl_udp_packet(&buf));
    }

    #[test]
    fn looks_like_sdl_udp_packet_rejects_invalid_ttl_shape() {
        let mut buf = [0_u8; 12];
        buf[0] = 3;
        buf[1] = 1;
        buf[3] = 0x01;

        assert!(!looks_like_sdl_udp_packet(&buf));
    }

    #[test]
    fn unknown_udp_limiter_enforces_global_budget() {
        let mut limiter = UnknownUdpIngressLimiter::new(1, 0, 10, 10);

        assert!(matches!(
            limiter.check(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            UnknownUdpLimitDecision::Allow
        ));
        assert!(matches!(
            limiter.check(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
            UnknownUdpLimitDecision::GlobalLimited
        ));
    }

    #[test]
    fn unknown_udp_limiter_enforces_per_source_budget() {
        let mut limiter = UnknownUdpIngressLimiter::new(10, 10, 1, 0);
        let source = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));

        assert!(matches!(
            limiter.check(source),
            UnknownUdpLimitDecision::Allow
        ));
        assert!(matches!(
            limiter.check(source),
            UnknownUdpLimitDecision::PerSourceLimited
        ));
    }
}
