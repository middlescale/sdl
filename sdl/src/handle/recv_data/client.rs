use anyhow::anyhow;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use protobuf::Message;

use sdl_packet::icmp::{icmp, Kind};
use sdl_packet::ip::ipv4;
use sdl_packet::ip::ipv4::packet::IpV4Packet;
use sdl_packet::udp::udp::UdpPacket;

use crate::core::runtime::PendingDnsQuery;
use crate::core::SdlRuntime;
use crate::data_plane::route::Route;
use crate::handle::extension::handle_extension_tail;
use crate::handle::recv_data::PacketIngress;
use crate::handle::CurrentDeviceInfo;
use crate::nat::punch::NatInfo;
use crate::net::dns::forward::forward_dns_query_to_system_resolver;
use crate::net::dns::tunnel::build_dns_response_packet;
use crate::proto::message::{PunchInfo, PunchNatType};
use crate::protocol::body::ENCRYPTION_RESERVED;
use crate::protocol::control_packet::ControlPacket;
use crate::protocol::{
    control_packet, ip_turn_packet, other_turn_packet, NetPacket, Protocol, MAX_TTL,
};
use crate::transport::TransportEndpoint;
use crate::tun_device::io::write_full_device;
use crate::tun_device::TunDeviceWriter;

static UNKNOWN_PEER_DROP_COUNT: AtomicU64 = AtomicU64::new(0);
static UNKNOWN_PEER_DROP_LOG_LIMITER: OnceLock<crate::util::limit::ConcurrentRateLimiter> =
    OnceLock::new();
static UNENCRYPTED_PEER_DROP_COUNT: AtomicU64 = AtomicU64::new(0);
static UNENCRYPTED_PEER_DROP_LOG_LIMITER: OnceLock<crate::util::limit::ConcurrentRateLimiter> =
    OnceLock::new();
static INVALID_CIPHER_DROP_COUNT: AtomicU64 = AtomicU64::new(0);
static INVALID_CIPHER_DROP_LOG_LIMITER: OnceLock<crate::util::limit::ConcurrentRateLimiter> =
    OnceLock::new();
static EXIT_NODE_DNS_QUEUE_DROP_COUNT: AtomicU64 = AtomicU64::new(0);
static EXIT_NODE_DNS_QUEUE_DROP_LOG_LIMITER: OnceLock<crate::util::limit::ConcurrentRateLimiter> =
    OnceLock::new();

const EXIT_NODE_DNS_QUEUE_CAPACITY: usize = 64;
const EXIT_NODE_DNS_WORKER_COUNT: usize = 4;

struct ExitNodeDnsRequest {
    source: Ipv4Addr,
    current_virtual_ip: Ipv4Addr,
    endpoint: TransportEndpoint,
    dns_server_ip: Ipv4Addr,
    client_ip: Ipv4Addr,
    client_port: u16,
    payload: Vec<u8>,
}

fn log_sampled_drop(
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

/// 处理来源于客户端的包
#[derive(Clone)]
pub(crate) struct ClientPacketHandler {
    device: TunDeviceWriter,
    runtime: Arc<SdlRuntime>,
    exit_node_dns_tx: SyncSender<ExitNodeDnsRequest>,
}

impl ClientPacketHandler {
    pub(crate) fn new(runtime: Arc<SdlRuntime>, device: TunDeviceWriter) -> Self {
        let (exit_node_dns_tx, exit_node_dns_rx) = sync_channel(EXIT_NODE_DNS_QUEUE_CAPACITY);
        let exit_node_dns_rx = Arc::new(Mutex::new(exit_node_dns_rx));
        for worker_index in 0..EXIT_NODE_DNS_WORKER_COUNT {
            let worker_runtime = runtime.clone();
            let worker_rx = exit_node_dns_rx.clone();
            if let Err(err) = thread::Builder::new()
                .name(format!("exit-node-dns-worker-{worker_index}"))
                .spawn(move || loop {
                    let request = {
                        let receiver = worker_rx.lock().unwrap();
                        receiver.recv()
                    };
                    let Ok(request) = request else {
                        break;
                    };
                    if let Err(err) = handle_exit_node_dns_request(worker_runtime.as_ref(), request)
                    {
                        log::warn!("exit-node DNS request failed: {:?}", err);
                    }
                })
            {
                log::warn!("failed to start exit-node DNS worker: {:?}", err);
            }
        }
        Self {
            device,
            runtime,
            exit_node_dns_tx,
        }
    }

    fn decrypt_by_route<B: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        peer_ip: &Ipv4Addr,
        endpoint: TransportEndpoint,
        net_packet: &mut NetPacket<B>,
    ) -> anyhow::Result<bool> {
        if !net_packet.is_encrypt() {
            log_sampled_drop(
                &UNENCRYPTED_PEER_DROP_COUNT,
                &UNENCRYPTED_PEER_DROP_LOG_LIMITER,
                |count| {
                    format!(
                        "dropping unencrypted peer packets (sample via {:?}, peer={}, count={})",
                        endpoint, peer_ip, count
                    )
                },
            );
            return Ok(false);
        }
        let peers = self.runtime.peers();
        let Some(peer_identity) = peers.identity_for_vip(peer_ip) else {
            log_sampled_drop(
                &INVALID_CIPHER_DROP_COUNT,
                &INVALID_CIPHER_DROP_LOG_LIMITER,
                |count| {
                    format!(
                        "dropping peer packets without peer identity (sample via {:?}, peer={}, count={})",
                        endpoint, peer_ip, count
                    )
                },
            );
            return Ok(false);
        };
        match peers.crypto.decrypt_ipv4(&peer_identity, net_packet) {
            Ok(()) => {
                // Phase 4 §8.1: any verified authenticated packet from this peer
                // refreshes local reachability to `Online` (independent of business `idle`).
                self.runtime
                    .state
                    .reachability
                    .write()
                    .record_authenticated_rx(
                        *peer_ip,
                        crate::control::trusted_time::ContinuousInstant::now(),
                    );
                Ok(true)
            }
            Err(err) => {
                log_sampled_drop(
                    &INVALID_CIPHER_DROP_COUNT,
                    &INVALID_CIPHER_DROP_LOG_LIMITER,
                    |count| {
                        format!(
                            "dropping peer packets with invalid cipher (sample via {:?}, peer={}, err={:?}, count={})",
                            endpoint, peer_ip, err, count
                        )
                    },
                );
                // Rekey trigger (P2-04): decryption failure in authority mode initiates a
                // rate-limited Noise_XX re-handshake so a restarted peer recovers automatically.
                if self.runtime.state.manifest_authority.read().is_enabled() {
                    self.runtime.initiate_peer_handshake(*peer_ip, false);
                }
                Ok(false)
            }
        }
    }

    fn handle_exit_node_dns_query<B: AsRef<[u8]>>(
        &self,
        net_packet: &NetPacket<B>,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        current_device: &CurrentDeviceInfo,
        endpoint: TransportEndpoint,
    ) -> anyhow::Result<bool> {
        if destination != current_device.virtual_ip {
            return Ok(false);
        }
        let ipv4 = IpV4Packet::new(net_packet.payload())?;
        if ipv4.protocol() != ipv4::protocol::Protocol::Udp {
            return Ok(false);
        }
        let dns_server_ip = ipv4.destination_ip();
        if !self.runtime.state.dns.is_service_ip(dns_server_ip) {
            return Ok(false);
        }
        let udp = UdpPacket::new(ipv4.source_ip(), dns_server_ip, ipv4.payload())?;
        if udp.destination_port() != 53 || udp.payload().is_empty() {
            return Ok(false);
        }
        if !self.runtime.state.exit_node.local_ready() {
            return Ok(false);
        }

        let request = ExitNodeDnsRequest {
            source,
            current_virtual_ip: current_device.virtual_ip,
            endpoint,
            dns_server_ip,
            client_ip: ipv4.source_ip(),
            client_port: udp.source_port(),
            payload: udp.payload().to_vec(),
        };
        match self.exit_node_dns_tx.try_send(request) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                log_sampled_drop(
                    &EXIT_NODE_DNS_QUEUE_DROP_COUNT,
                    &EXIT_NODE_DNS_QUEUE_DROP_LOG_LIMITER,
                    |count| {
                        format!(
                            "dropping exit-node DNS queries because worker queue is full (count={})",
                            count
                        )
                    },
                );
            }
            Err(TrySendError::Disconnected(_)) => {
                log::warn!("dropping exit-node DNS query because worker is stopped");
            }
        }
        Ok(true)
    }
}

fn encrypt_by_route<B: AsRef<[u8]> + AsMut<[u8]>>(
    runtime: &SdlRuntime,
    peer_ip: &Ipv4Addr,
    net_packet: &mut NetPacket<B>,
) -> anyhow::Result<()> {
    let peer_identity = runtime
        .state
        .peers
        .identity_for_vip(peer_ip)
        .ok_or_else(|| anyhow::anyhow!("missing peer identity for {}", peer_ip))?;
    runtime
        .state
        .peers
        .crypto
        .current_cipher(&peer_identity)?
        .encrypt_ipv4(net_packet)
}

fn send_reply_by_route<B: AsRef<[u8]>>(
    runtime: &SdlRuntime,
    packet: &NetPacket<B>,
    endpoint: TransportEndpoint,
) -> anyhow::Result<()> {
    let packet_len = packet.buffer().as_ref().len();
    let destination = packet.destination();
    runtime.state.data_plane_stats.record_logical_up(packet_len);
    if runtime.data_plane.send_reply_by_route(packet, endpoint)? {
        runtime.state.data_plane_stats.record_gateway_up(packet_len);
    }
    let gateway_vip = runtime.state.current_device.load().virtual_gateway;
    if destination != gateway_vip {
        runtime
            .state
            .data_plane_stats
            .record_peer_up(destination, packet_len);
    }
    Ok(())
}

fn handle_exit_node_dns_request(
    runtime: &SdlRuntime,
    request: ExitNodeDnsRequest,
) -> anyhow::Result<()> {
    let response_payload: Vec<u8> = match forward_dns_query_to_system_resolver(&request.payload) {
        Ok(response) => response,
        Err(err) => {
            log::warn!(
                "exit-node DNS forward failed resolver={} client={} err={:?}",
                request.dns_server_ip,
                request.client_ip,
                err
            );
            return Ok(());
        }
    };
    let pending = PendingDnsQuery::new(
        request.client_ip,
        request.dns_server_ip,
        request.client_port,
    );
    let response_packet = build_dns_response_packet(&pending, &response_payload)?;
    let mut reply =
        NetPacket::new_encrypt(vec![0u8; 12 + response_packet.len() + ENCRYPTION_RESERVED])?;
    reply.set_default_version();
    reply.set_protocol(Protocol::IpTurn);
    reply.set_transport_protocol(ip_turn_packet::Protocol::Ipv4.into());
    reply.set_initial_ttl(MAX_TTL);
    reply.set_source(request.current_virtual_ip);
    reply.set_destination(request.source);
    reply.set_payload(&response_packet)?;
    encrypt_by_route(runtime, &request.source, &mut reply)?;
    send_reply_by_route(runtime, &reply, request.endpoint)
}

impl ClientPacketHandler {
    pub(super) fn handle(
        &self,
        mut net_packet: NetPacket<&mut [u8]>,
        mut extend: NetPacket<&mut [u8]>,
        endpoint: TransportEndpoint,
        current_device: &CurrentDeviceInfo,
        ingress: PacketIngress,
        recv_at: std::time::Instant,
    ) -> anyhow::Result<()> {
        let source = net_packet.source();
        // Phase 2 restricted peer handshake entry (§6.2 & §6.3):
        // Handled BEFORE decrypt_by_route and unknown-peer drop, strictly rate-limited
        // and length-capped, and NEVER allowed to write TUN, forward business traffic,
        // or publish confirmed routes.
        if net_packet.protocol() == Protocol::Control {
            let sub_proto = control_packet::Protocol::from(net_packet.transport_protocol());
            if matches!(
                sub_proto,
                control_packet::Protocol::PeerHandshakeInit
                    | control_packet::Protocol::PeerHandshakeResp
                    | control_packet::Protocol::PeerHandshakeConfirm
                    | control_packet::Protocol::PeerHandshakeAck
                    | control_packet::Protocol::PeerManifestChunk
            ) {
                self.handle_restricted_peer_handshake(
                    current_device,
                    sub_proto,
                    source,
                    net_packet.payload(),
                    ingress,
                    endpoint.addr,
                );
                return Ok(());
            }
        }
        // RecvDataHandler has already rejected gateway-sourced packets unless
        // they arrived through the authenticated gateway receive path.
        let is_peer = !current_device.is_gateway_vip(&source);
        if is_peer && !self.runtime.state.peers.contains(&source) {
            log_sampled_drop(
                &UNKNOWN_PEER_DROP_COUNT,
                &UNKNOWN_PEER_DROP_LOG_LIMITER,
                |count| {
                    format!(
                        "dropping packets from unknown peer (sample via {:?}, peer={}, count={})",
                        endpoint, source, count
                    )
                },
            );
            return Ok(());
        }
        if is_peer && !self.decrypt_by_route(&source, endpoint, &mut net_packet)? {
            return Ok(());
        }
        let packet_len = net_packet.buffer().as_ref().len();
        self.runtime
            .state
            .data_plane_stats
            .record_logical_down(packet_len);
        if source != current_device.virtual_gateway {
            self.runtime
                .state
                .data_plane_stats
                .record_peer_down(source, packet_len);
        }
        if ingress == PacketIngress::Gateway {
            self.runtime
                .state
                .data_plane_stats
                .record_gateway_down(packet_len);
            if source != current_device.virtual_gateway {
                if let Some(peer) = self.runtime.state.peers.identity_for_vip(&source) {
                    self.runtime
                        .data_plane
                        .gateway_sessions
                        .remember_peer_ingress_gateway(peer, endpoint.addr);
                }
                self.runtime
                    .data_plane
                    .gateway_sessions
                    .observe_peer_relay_receive(source, endpoint);
                self.runtime
                    .data_plane
                    .gateway_sessions
                    .mark_rendezvous_peer_discovered(source);
            }
        }
        if self.runtime.routes().has_direct_path(&source, &endpoint) {
            self.runtime.routes().touch_path(&source, &endpoint);
        }
        //处理扩展
        let net_packet = if net_packet.is_extension() {
            //这样重用数组，减少一次数据拷贝
            if handle_extension_tail(&mut net_packet, &mut extend)? {
                extend
            } else {
                net_packet
            }
        } else {
            net_packet
        };
        match net_packet.protocol() {
            Protocol::Service => {}
            Protocol::Error => {}
            Protocol::Control => {
                self.control(current_device, net_packet, endpoint, recv_at)?;
            }
            Protocol::IpTurn => {
                self.activate_peer_for_payload(source);
                self.ip_turn(net_packet, current_device, endpoint)?;
            }
            Protocol::OtherTurn => {
                self.other_turn(current_device, net_packet, endpoint)?;
            }
            Protocol::Unknown(_) => {}
        }
        Ok(())
    }
}

impl ClientPacketHandler {
    fn handle_restricted_peer_handshake(
        &self,
        current_device: &CurrentDeviceInfo,
        sub_proto: control_packet::Protocol,
        source: Ipv4Addr,
        payload: &[u8],
        ingress: PacketIngress,
        gateway_addr: SocketAddr,
    ) {
        if current_device.virtual_ip == Ipv4Addr::UNSPECIFIED
            || source == current_device.virtual_ip
            || self.runtime.state.trusted_time.is_clock_untrusted()
        {
            return;
        }
        let ctx = {
            self.runtime
                .state
                .manifest_authority
                .read()
                .handshake_context(&self.runtime.config.device_id, current_device.virtual_ip)
        };
        let Some(ctx) = ctx else {
            return;
        };
        let now_ms = crate::handle::now_time() as i64;
        let now = std::time::Instant::now();
        let outcome = match sub_proto {
            control_packet::Protocol::PeerHandshakeInit => self
                .runtime
                .state
                .peer_handshake
                .handle_init(&ctx, source, payload, now_ms, now),
            control_packet::Protocol::PeerHandshakeResp => self
                .runtime
                .state
                .peer_handshake
                .handle_resp(&ctx, source, payload, now_ms, now),
            control_packet::Protocol::PeerHandshakeConfirm => self
                .runtime
                .state
                .peer_handshake
                .handle_confirm(&ctx, source, payload, now_ms, now),
            control_packet::Protocol::PeerHandshakeAck => self
                .runtime
                .state
                .peer_handshake
                .handle_ack(&ctx, source, payload, now),
            control_packet::Protocol::PeerManifestChunk => self
                .runtime
                .state
                .peer_handshake
                .handle_manifest_chunk(&ctx, source, payload, now),
            _ => return,
        };
        match outcome {
            Ok(step) => {
                for pkt in step.outbound {
                    self.runtime.send_outbound_handshake_packet(pkt);
                }
                if let Some(est) = step.established {
                    match crate::cipher::Cipher::new_key(est.session_key) {
                        Ok(cipher) => {
                            self.runtime
                                .state
                                .peers
                                .crypto
                                .install_peer_session_cipher_with_deadline(
                                    est.peer_identity.clone(),
                                    cipher,
                                    Some(est.hard_deadline_unix_ms),
                                );
                            self.runtime
                                .state
                                .peers
                                .table
                                .write()
                                .mark_peer_online(&est.peer_vip);
                            self.runtime
                                .state
                                .reachability
                                .write()
                                .record_authenticated_rx(
                                    est.peer_vip,
                                    crate::control::trusted_time::ContinuousInstant::now(),
                                );
                            if est.peer_manifest_revision > 0 || est.peer_manifest_issuance_seq > 0
                            {
                                let supports_sync = (est.peer_capabilities
                                    & crate::data_plane::peer_handshake::PEER_CAP_MANIFEST_SYNC_V1)
                                    != 0;
                                self.runtime.handle_peer_manifest_summary(
                                    est.peer_vip,
                                    est.peer_manifest_revision,
                                    est.peer_manifest_issuance_seq,
                                    supports_sync,
                                );
                            }
                            if ingress == PacketIngress::Gateway {
                                self.runtime
                                    .data_plane
                                    .gateway_sessions
                                    .remember_peer_ingress_gateway(
                                        est.peer_identity,
                                        gateway_addr,
                                    );
                                self.runtime
                                    .data_plane
                                    .gateway_sessions
                                    .mark_rendezvous_peer_discovered(est.peer_vip);
                            }
                            log::info!(
                                "Noise_XX peer handshake established BusinessAuthorized session cipher for peer={} hard_deadline_ms={} peer_caps=0x{:x}",
                                est.peer_vip,
                                est.hard_deadline_unix_ms,
                                est.peer_capabilities
                            );
                            if self.runtime.routes().is_peer_active(&est.peer_vip)
                                && self.runtime.routes().direct_path_count(&est.peer_vip) == 0
                            {
                                let _ = self
                                    .runtime
                                    .try_handle_autonomous_direct_recovery(est.peer_vip);
                            }
                        }
                        Err(err) => {
                            log::warn!(
                                "failed to construct peer session cipher for {}: {:?}",
                                est.peer_vip,
                                err
                            );
                        }
                    }
                }
                if let Some((peer_vip, envelope_wire)) = step.reassembled_manifest {
                    log::info!(
                        "received §6.3 catch-up manifest from peer={} ({} bytes); submitting for §4 verification",
                        peer_vip,
                        envelope_wire.len()
                    );
                    // Trigger a fresh handshake strictly AFTER the catch-up manifest
                    // has been verified, persisted, and applied by the worker.
                    let runtime = self.runtime.clone();
                    self.runtime.control_session.receive_peer_catchup_manifest(
                        &envelope_wire,
                        Box::new(move |outcome| {
                            if outcome
                                == crate::control::manifest_shadow::VerifiedManifestApplyOutcome::Applied
                            {
                                runtime.initiate_peer_handshake(peer_vip, true);
                            } else {
                                log::debug!(
                                    "skipping post-catchup peer handshake for {} because manifest apply outcome was {:?}",
                                    peer_vip,
                                    outcome
                                );
                            }
                        }),
                    );
                }
            }
            Err(reason) => {
                log::debug!(
                    "restricted peer handshake {:?} from {} rejected: {}",
                    sub_proto,
                    source,
                    reason
                );
            }
        }
    }

    fn activate_peer_for_payload(&self, peer_ip: Ipv4Addr) {
        if self
            .runtime
            .state
            .current_device
            .load()
            .is_gateway_vip(&peer_ip)
        {
            return;
        }
        let route_manager = self.runtime.routes().clone();
        route_manager.activate_peer(&peer_ip);
        let (_, has_direct_route) = route_manager.payload_route_read(&peer_ip);
        if !route_manager.use_channel_type().is_only_relay()
            && route_manager.take_direct_recovery_request(&peer_ip, has_direct_route)
        {
            self.runtime
                .control_session()
                .request_direct_recovery_for(peer_ip);
        }
    }
}

impl ClientPacketHandler {
    fn ip_turn(
        &self,
        mut net_packet: NetPacket<&mut [u8]>,
        current_device: &CurrentDeviceInfo,
        endpoint: TransportEndpoint,
    ) -> anyhow::Result<()> {
        let destination = net_packet.destination();
        let source = net_packet.source();
        match ip_turn_packet::Protocol::from(net_packet.transport_protocol()) {
            ip_turn_packet::Protocol::Ipv4 => {
                {
                    let mut ipv4 = IpV4Packet::new(net_packet.payload_mut())?;
                    if ipv4.protocol() == ipv4::protocol::Protocol::Icmp
                        && ipv4.destination_ip() == destination
                    {
                        let mut icmp_packet = icmp::IcmpPacket::new(ipv4.payload_mut())?;
                        if icmp_packet.kind() == Kind::EchoRequest {
                            //开启ping
                            icmp_packet.set_kind(Kind::EchoReply);
                            icmp_packet.update_checksum();
                            ipv4.set_source_ip(destination);
                            ipv4.set_destination_ip(source);
                            ipv4.update_checksum();
                            net_packet.set_source(destination);
                            net_packet.set_destination(source);
                            encrypt_by_route(self.runtime.as_ref(), &source, &mut net_packet)?;
                            send_reply_by_route(self.runtime.as_ref(), &net_packet, endpoint)?;
                            return Ok(());
                        }
                    }
                    // ip代理只关心实际目标
                    let real_dest = ipv4.destination_ip();
                    if real_dest != destination
                        && !(real_dest.is_broadcast()
                            || real_dest.is_multicast()
                            || real_dest == current_device.broadcast_ip
                            || real_dest.is_unspecified())
                    {
                        match ipv4.protocol() {
                            ipv4::protocol::Protocol::Tcp => {
                                let payload = ipv4.payload();
                                if payload.len() < 20 {
                                    return Ok(());
                                }
                                let _destination_port =
                                    u16::from_be_bytes(payload[2..4].try_into().unwrap());
                            }
                            ipv4::protocol::Protocol::Udp => {
                                let payload = ipv4.payload();
                                if payload.len() < 8 {
                                    return Ok(());
                                }
                                let destination_port =
                                    u16::from_be_bytes(payload[2..4].try_into().unwrap());
                                if self
                                    .runtime
                                    .nat_test
                                    .is_local_udp(real_dest, destination_port)
                                {
                                    return Ok(());
                                }
                            }
                            _ => {}
                        }
                    }
                }
                if self.handle_exit_node_dns_query(
                    &net_packet,
                    source,
                    destination,
                    current_device,
                    endpoint,
                )? {
                    return Ok(());
                }
                write_full_device(&self.device, net_packet.payload(), "peer ip packet inject")?;
            }
            ip_turn_packet::Protocol::WGIpv4 => {
                // WG客户端的数据不会直接发过来，不用处理
            }
            ip_turn_packet::Protocol::Ipv4Broadcast => {
                //客户端不帮忙转发广播包，所以不会出现这种类型的数据
            }
            ip_turn_packet::Protocol::Unknown(_) => {}
        }
        Ok(())
    }
    fn control(
        &self,
        current_device: &CurrentDeviceInfo,
        mut net_packet: NetPacket<&mut [u8]>,
        endpoint: TransportEndpoint,
        recv_at: std::time::Instant,
    ) -> anyhow::Result<()> {
        let metric = net_packet.origin_ttl() - net_packet.ttl() + 1;
        let source = net_packet.source();
        use crate::data_plane::route_state::RouteKind;
        let kind = if self
            .runtime
            .data_plane
            .gateway_sessions
            .is_gateway_addr(endpoint.addr)
        {
            RouteKind::GatewayRelay
        } else if net_packet.origin_ttl() == net_packet.ttl() {
            RouteKind::P2p
        } else {
            RouteKind::Relay
        };
        match ControlPacket::new(net_packet.transport_protocol(), net_packet.payload())? {
            ControlPacket::PingPacket(ping_packet) => {
                if let Some((rev, seq)) = ping_packet.manifest_hint() {
                    let supports_sync = self
                        .runtime
                        .state
                        .peer_handshake
                        .peer_supports_manifest_sync(source);
                    self.runtime
                        .handle_peer_manifest_summary(source, rev, seq, supports_sync);
                }
                let ping_time = ping_packet.time();
                let ping_epoch = ping_packet.epoch();
                let local_ver = self.runtime.routes().local_manifest_version();
                let payload_len = if local_ver.is_some() {
                    4 + control_packet::PING_MANIFEST_HINT_SUFFIX_LEN
                } else {
                    4
                };
                let mut reply = NetPacket::new_encrypt(vec![
                    0u8;
                    crate::protocol::HEAD_LEN + payload_len + ENCRYPTION_RESERVED
                ])?;
                reply.set_default_version();
                reply.set_protocol(Protocol::Control);
                reply.set_transport_protocol(control_packet::Protocol::Pong.into());
                reply.set_source(current_device.virtual_ip);
                reply.set_destination(source);
                reply.set_initial_ttl(MAX_TTL);
                let mut pong = control_packet::PongPacket::new(reply.payload_mut())?;
                pong.set_time(ping_time);
                pong.set_epoch(ping_epoch);
                if let Some((rev, seq)) = local_ver {
                    pong.set_manifest_hint(rev, seq);
                }
                encrypt_by_route(self.runtime.as_ref(), &source, &mut reply)?;
                send_reply_by_route(self.runtime.as_ref(), &reply, endpoint)?;
            }
            ControlPacket::PongPacket(pong_packet) => {
                if let Some((rev, seq)) = pong_packet.manifest_hint() {
                    let supports_sync = self
                        .runtime
                        .state
                        .peer_handshake
                        .peer_supports_manifest_sync(source);
                    self.runtime
                        .handle_peer_manifest_summary(source, rev, seq, supports_sync);
                }
                if self
                    .runtime
                    .data_plane
                    .gateway_sessions
                    .handle_gateway_probe_pong(source, endpoint, pong_packet.epoch())
                {
                    return Ok(());
                }
                if self
                    .runtime
                    .data_plane
                    .gateway_sessions
                    .handle_peer_relay_probe_pong(source, endpoint, pong_packet.epoch())
                {
                    return Ok(());
                }
                let snap = self
                    .runtime
                    .routes()
                    .path_identity_snapshot(&source, &endpoint);
                let Some(matched) = self
                    .runtime
                    .state
                    .peers
                    .probe_tracker
                    .match_ping_response_at(
                        source,
                        endpoint,
                        pong_packet.epoch(),
                        recv_at,
                        snap.underlay_gen,
                        snap.peer_session_id,
                        snap.path_id,
                    )
                else {
                    return Ok(());
                };
                let loss_rate = self
                    .runtime
                    .state
                    .peers
                    .probe_tracker
                    .ping_loss_rate(source, endpoint);
                self.runtime.routes().apply_pong_sample(
                    source,
                    endpoint,
                    kind,
                    metric,
                    matched,
                    loss_rate,
                );
            }
            ControlPacket::PunchRequest => {
                log::info!("PunchRequest={:?},source={}", endpoint, source);
                if self.runtime.routes().use_channel_type().is_only_relay() {
                    return Ok(());
                }
                //忽略掉来源于自己的包
                if self
                    .runtime
                    .nat_test
                    .is_local_address(endpoint.protocol.is_base_tcp(), endpoint.addr)
                {
                    return Ok(());
                }

                //回应
                net_packet.set_transport_protocol(control_packet::Protocol::PunchResponse.into());
                net_packet.set_source(current_device.virtual_ip);
                net_packet.set_destination(source);
                net_packet.set_initial_ttl(1);
                encrypt_by_route(self.runtime.as_ref(), &source, &mut net_packet)?;
                send_reply_by_route(self.runtime.as_ref(), &net_packet, endpoint)?;
                // 收到PunchRequest就添加路由，会导致单向通信的问题，删掉试试
                // let route = Route::with_default_rt(endpoint, 1);
                // runtime.routes().add_path_if_absent(source, route);
            }
            ControlPacket::PunchResponse => {
                log::info!("PunchResponse={:?},source={}", endpoint, source);
                if self.runtime.routes().use_channel_type().is_only_relay() {
                    return Ok(());
                }
                if self
                    .runtime
                    .nat_test
                    .is_local_address(endpoint.protocol.is_base_tcp(), endpoint.addr)
                {
                    return Ok(());
                }
                if !self
                    .runtime
                    .state
                    .peers
                    .probe_tracker
                    .match_punch_response(source, endpoint.addr)
                {
                    return Ok(());
                }
                let route =
                    Route::with_kind(endpoint, kind, metric, crate::data_plane::route::DEFAULT_RT);
                self.runtime.routes().add_path_if_absent(source, route);
                if let Err(err) = self.runtime.routes().send_immediate_heartbeat(
                    *current_device,
                    source,
                    endpoint,
                ) {
                    log::warn!(
                        "failed to send immediate heartbeat after punch response source={} route={:?}: {:?}",
                        source,
                        endpoint,
                        err
                    );
                }
            }
            ControlPacket::AddrRequest => match endpoint.addr.ip() {
                std::net::IpAddr::V4(ipv4) => {
                    let mut packet = NetPacket::new_encrypt([0; 12 + 6 + ENCRYPTION_RESERVED])?;
                    packet.set_default_version();
                    packet.set_protocol(Protocol::Control);
                    packet.set_transport_protocol(control_packet::Protocol::AddrResponse.into());
                    packet.set_initial_ttl(MAX_TTL);
                    packet.set_source(current_device.virtual_ip);
                    packet.set_destination(source);
                    let mut addr_packet = control_packet::AddrPacket::new(packet.payload_mut())?;
                    addr_packet.set_ipv4(ipv4);
                    addr_packet.set_port(endpoint.addr.port());
                    encrypt_by_route(self.runtime.as_ref(), &source, &mut packet)?;
                    send_reply_by_route(self.runtime.as_ref(), &packet, endpoint)?;
                }
                std::net::IpAddr::V6(_) => {}
            },
            ControlPacket::AddrResponse(_) => {}
            ControlPacket::PeerPunchOffer(payload) => {
                if self.runtime.state.trusted_time.is_clock_untrusted() {
                    return Ok(());
                }
                if let Ok(offer_msg) = crate::proto::message::PeerPunchOffer::parse_from_bytes(payload)
                {
                    if offer_msg.manifest_revision > 0 || offer_msg.manifest_issuance_seq > 0 {
                        let supports_sync = self
                            .runtime
                            .state
                            .peer_handshake
                            .peer_supports_manifest_sync(source);
                        self.runtime.handle_peer_manifest_summary(
                            source,
                            offer_msg.manifest_revision,
                            offer_msg.manifest_issuance_seq,
                            supports_sync,
                        );
                    }
                }
                let peer_info = self.runtime.state.peers.info(&source);
                let peer_device_id = peer_info
                    .as_ref()
                    .map(|p| p.device_id.as_str())
                    .unwrap_or("");
                let peer_channel_mode = peer_info.as_ref().map(|p| p.preferred_channel_mode);
                if !self.runtime.nat_test.has_public_udp_endpoints() {
                    let _ = self.runtime.trigger_observed_addr_probe();
                }
                let local_nat = self.runtime.nat_test.nat_info();
                let local_candidate_revision = self.runtime.nat_test.candidate_revision();
                let actions = self.runtime.state.autonomous_punch.handle_offer(
                    &self.runtime.config.device_id,
                    current_device.virtual_ip,
                    peer_device_id,
                    source,
                    payload,
                    self.runtime.control_session.is_control_online(),
                    self.runtime.peer_has_business_session(source),
                    self.runtime
                        .state
                        .peer_handshake
                        .peer_supports_punch_coord(source),
                    self.runtime.routes().use_channel_type(),
                    peer_channel_mode,
                    &local_nat,
                    local_candidate_revision,
                    std::time::Instant::now(),
                );
                self.runtime.execute_autonomous_punch_actions(actions);
            }
            ControlPacket::PeerPunchAnswer(payload) => {
                if self.runtime.state.trusted_time.is_clock_untrusted() {
                    return Ok(());
                }
                if let Ok(answer_msg) =
                    crate::proto::message::PeerPunchAnswer::parse_from_bytes(payload)
                {
                    if answer_msg.manifest_revision > 0 || answer_msg.manifest_issuance_seq > 0 {
                        let supports_sync = self
                            .runtime
                            .state
                            .peer_handshake
                            .peer_supports_manifest_sync(source);
                        self.runtime.handle_peer_manifest_summary(
                            source,
                            answer_msg.manifest_revision,
                            answer_msg.manifest_issuance_seq,
                            supports_sync,
                        );
                    }
                }
                let actions = self.runtime.state.autonomous_punch.handle_answer(
                    source,
                    payload,
                    self.runtime.routes().use_channel_type(),
                    std::time::Instant::now(),
                );
                self.runtime.execute_autonomous_punch_actions(actions);
            }
            ControlPacket::PeerPunchCancel(payload) => {
                if let Some(session_id) = self.runtime.state.autonomous_punch.handle_cancel(
                    source,
                    payload,
                    std::time::Instant::now(),
                ) {
                    self.runtime
                        .data_plane
                        .punch_coordinator
                        .cancel_autonomous_session(source, session_id);
                }
            }
            ControlPacket::PeerManifestSyncRequest(payload) => {
                if payload.len() > crate::control::manifest_sync::MAX_PEER_SYNC_REQUEST_BYTES
                    || self.runtime.state.trusted_time.is_clock_untrusted()
                {
                    return Ok(());
                }
                let Ok(req) =
                    crate::proto::message::PeerManifestSyncRequest::parse_from_bytes(payload)
                else {
                    return Ok(());
                };
                let now_ms = crate::handle::now_time() as i64;
                // Only respond when local manifest is unexpired AND requester is
                // an active authorized unexpired member in our verified manifest!
                let raw_manifest = {
                    let auth = self.runtime.state.manifest_authority.read();
                    let ctx = auth
                        .handshake_context(&self.runtime.config.device_id, current_device.virtual_ip);
                    ctx.and_then(|c| {
                        let src_u32 = u32::from(source);
                        let member_valid = c.manifest_expires_at_unix_ms > now_ms
                            && c.members.iter().any(|m| {
                                m.virtual_ip == src_u32
                                    && (m.authorized_until_unix_ms <= 0
                                        || m.authorized_until_unix_ms > now_ms)
                            });
                        member_valid.then_some(c.raw_signed_manifest)
                    })
                };
                let Some(raw_manifest) = raw_manifest else {
                    return Ok(());
                };
                let chunks = self
                    .runtime
                    .state
                    .manifest_sync
                    .lock()
                    .build_sync_response_chunks(
                        source,
                        &req,
                        &raw_manifest,
                        std::time::Instant::now(),
                    );
                for chunk in chunks {
                    if let Ok(bytes) = chunk.write_to_bytes() {
                        self.runtime.send_encrypted_peer_control_packet(
                            source,
                            control_packet::Protocol::PeerManifestSyncChunk,
                            &bytes,
                        );
                    }
                }
            }
            ControlPacket::PeerManifestSyncChunk(payload) => {
                if payload.len() > crate::control::manifest_sync::MAX_PEER_SYNC_CHUNK_WIRE_BYTES
                    || self.runtime.state.trusted_time.is_clock_untrusted()
                {
                    return Ok(());
                }
                let Ok(chunk) =
                    crate::proto::message::PeerManifestSyncChunk::parse_from_bytes(payload)
                else {
                    return Ok(());
                };
                let now = std::time::Instant::now();
                let res = self
                    .runtime
                    .state
                    .manifest_sync
                    .lock()
                    .handle_incoming_sync_chunk(source, &chunk, now);
                match res {
                    Ok(Some((peer_vip, envelope_wire))) => {
                        let runtime = self.runtime.clone();
                        self.runtime.control_session.receive_peer_catchup_manifest(
                            &envelope_wire,
                            Box::new(move |outcome| {
                                if outcome
                                    != crate::control::manifest_shadow::VerifiedManifestApplyOutcome::Applied
                                {
                                    let actions = runtime
                                        .state
                                        .manifest_sync
                                        .lock()
                                        .on_peer_envelope_rejected(
                                            peer_vip,
                                            std::time::Instant::now(),
                                            runtime.control_session.is_control_online(),
                                        );
                                    runtime.execute_manifest_sync_actions(actions);
                                }
                            }),
                        );
                    }
                    Ok(None) => {}
                    Err(reason) => {
                        log::debug!("PeerManifestSyncChunk from {} rejected: {}", source, reason);
                    }
                }
            }
        }
        Ok(())
    }
    fn other_turn(
        &self,
        current_device: &CurrentDeviceInfo,
        net_packet: NetPacket<&mut [u8]>,
        endpoint: TransportEndpoint,
    ) -> anyhow::Result<()> {
        if self.runtime.routes().use_channel_type().is_only_relay() {
            return Ok(());
        }
        let source = net_packet.source();
        match other_turn_packet::Protocol::from(net_packet.transport_protocol()) {
            other_turn_packet::Protocol::Punch => {
                if self
                    .runtime
                    .state
                    .peers
                    .table
                    .read()
                    .get(&source)
                    .map_or(false, |p| {
                        p.preferred_channel_mode
                            == crate::proto::message::ChannelMode::CHANNEL_MODE_RELAY
                    })
                {
                    log::info!(
                        "bypassing peer punch request from {} because peer is in forced relay mode",
                        source
                    );
                    return Ok(());
                }
                let punch_info = PunchInfo::parse_from_bytes(net_packet.payload())
                    .map_err(|e| anyhow!("PunchInfo {:?}", e))?;
                let public_udp_endpoints: Vec<std::net::SocketAddr> = punch_info
                    .public_udp_endpoints
                    .iter()
                    .filter_map(|endpoint| {
                        if endpoint.port == 0 {
                            return None;
                        }
                        if endpoint.ip != 0 {
                            return Some(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                                Ipv4Addr::from(endpoint.ip),
                                endpoint.port as u16,
                            )));
                        }
                        if endpoint.ipv6.len() == 16 {
                            let ipv6: [u8; 16] = endpoint.ipv6.clone().try_into().ok()?;
                            return Some(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                                Ipv6Addr::from(ipv6),
                                endpoint.port as u16,
                                0,
                                0,
                            )));
                        }
                        None
                    })
                    .collect();
                let local_udp_endpoints: Vec<std::net::SocketAddr> = punch_info
                    .local_udp_endpoints
                    .iter()
                    .filter_map(|endpoint| {
                        if endpoint.port == 0 {
                            return None;
                        }
                        if endpoint.ip != 0 {
                            return Some(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                                Ipv4Addr::from(endpoint.ip),
                                endpoint.port as u16,
                            )));
                        }
                        if endpoint.ipv6.len() == 16 {
                            let ipv6: [u8; 16] = endpoint.ipv6.clone().try_into().ok()?;
                            return Some(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                                Ipv6Addr::from(ipv6),
                                endpoint.port as u16,
                                0,
                                0,
                            )));
                        }
                        None
                    })
                    .collect();
                let public_ips = public_udp_endpoints
                    .iter()
                    .filter_map(|addr| match addr {
                        std::net::SocketAddr::V4(addr) => Some(*addr.ip()),
                        std::net::SocketAddr::V6(_) => None,
                    })
                    .collect();
                let public_ports = public_udp_endpoints
                    .iter()
                    .map(|addr| addr.port())
                    .collect();
                let local_ipv4 = local_udp_endpoints.iter().find_map(|addr| match addr {
                    std::net::SocketAddr::V4(addr) => Some(*addr.ip()),
                    std::net::SocketAddr::V6(_) => None,
                });
                let ipv6 = local_udp_endpoints.iter().find_map(|addr| match addr {
                    std::net::SocketAddr::V4(_) => None,
                    std::net::SocketAddr::V6(addr) => Some(*addr.ip()),
                });
                let local_udp_ports = local_udp_endpoints.iter().map(|addr| addr.port()).collect();
                let peer_nat_info = NatInfo::new(
                    public_ips,
                    public_ports,
                    public_udp_endpoints,
                    punch_info.public_port_range as u16,
                    local_ipv4,
                    ipv6,
                    local_udp_ports,
                    punch_info.nat_type.enum_value_or_default().into(),
                    punch_info.punch_model.enum_value_or_default().into(),
                );
                {
                    let peer_nat_info = peer_nat_info.clone();
                    self.runtime
                        .state
                        .peers
                        .nat_info_map
                        .write()
                        .insert(source, peer_nat_info);
                }
                if !punch_info.reply {
                    let mut punch_reply = PunchInfo::new();
                    punch_reply.reply = true;
                    let nat_info = self.runtime.nat_test.nat_info();
                    punch_reply.public_port_range = nat_info.public_port_range as u32;
                    punch_reply.nat_type =
                        protobuf::EnumOrUnknown::new(PunchNatType::from(nat_info.nat_type));
                    punch_reply.punch_model =
                        protobuf::EnumOrUnknown::new(nat_info.punch_model.into());
                    punch_reply.public_udp_endpoints = nat_info
                        .public_udp_endpoints
                        .iter()
                        .map(|addr| {
                            let mut endpoint = crate::proto::message::PunchEndpoint::new();
                            endpoint.port = u32::from(addr.port());
                            match addr {
                                std::net::SocketAddr::V4(addr) => {
                                    endpoint.ip = u32::from(*addr.ip());
                                }
                                std::net::SocketAddr::V6(addr) => {
                                    endpoint.ipv6 = addr.ip().octets().to_vec();
                                }
                            }
                            endpoint
                        })
                        .collect();
                    punch_reply.local_udp_endpoints = nat_info
                        .local_udp_endpoints()
                        .into_iter()
                        .map(|addr| {
                            let mut endpoint = crate::proto::message::PunchEndpoint::new();
                            endpoint.port = u32::from(addr.port());
                            match addr {
                                std::net::SocketAddr::V4(addr) => {
                                    endpoint.ip = u32::from(*addr.ip());
                                }
                                std::net::SocketAddr::V6(addr) => {
                                    endpoint.ipv6 = addr.ip().octets().to_vec();
                                }
                            }
                            endpoint
                        })
                        .collect();
                    let bytes = punch_reply
                        .write_to_bytes()
                        .map_err(|e| anyhow!("punch_reply {:?}", e))?;
                    let mut punch_packet =
                        NetPacket::new_encrypt(vec![0u8; 12 + bytes.len() + ENCRYPTION_RESERVED])?;
                    punch_packet.set_default_version();
                    punch_packet.set_protocol(Protocol::OtherTurn);
                    punch_packet.set_transport_protocol(other_turn_packet::Protocol::Punch.into());
                    punch_packet.set_initial_ttl(MAX_TTL);
                    punch_packet.set_source(current_device.virtual_ip());
                    punch_packet.set_destination(source);
                    punch_packet.set_payload(&bytes)?;
                    encrypt_by_route(self.runtime.as_ref(), &source, &mut punch_packet)?;
                    if self
                        .runtime
                        .data_plane
                        .punch_coordinator
                        .submit_from_peer(source, peer_nat_info)
                    {
                        self.runtime.data_plane.send_p2p(&punch_packet, endpoint)?;
                    }
                } else {
                    self.runtime
                        .data_plane
                        .punch_coordinator
                        .submit_local(source, peer_nat_info);
                }
            }
            other_turn_packet::Protocol::Unknown(e) => {
                log::warn!("不支持的转发协议 {:?},source:{:?}", e, source);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_plane::gateway_session::hrw::RendezvousPeerStatus;
    use crate::transport::ConnectProtocol;

    #[test]
    fn unauthenticated_handshake_frame_does_not_mark_rendezvous_peer_discovered() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-unauth-hs-rendezvous-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let server_handler = super::super::server::device_list::tests::build_test_handler(
            "dev-self",
            vec![0x11u8; 32],
            &dir,
            super::super::server::device_list::tests::TestRegisterCallback {
                allow_register: true,
                register_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
        );
        let runtime = server_handler.runtime_for_test();
        let client_handler = ClientPacketHandler::new(runtime.clone(), runtime.state.tun.writer());
        let current_device = CurrentDeviceInfo::new(
            Ipv4Addr::new(10, 26, 0, 2),
            Ipv4Addr::new(10, 26, 0, 1),
            Ipv4Addr::new(255, 255, 255, 0),
        );
        let peer_vip = Ipv4Addr::new(10, 26, 0, 9);
        let gw_addr: SocketAddr = "198.16.240.10:29872".parse().unwrap();

        runtime
            .data_plane
            .gateway_sessions
            .register_rendezvous_discovery(peer_vip);
        assert_eq!(
            runtime
                .data_plane
                .gateway_sessions
                .rendezvous_peer_status(peer_vip),
            RendezvousPeerStatus::Discovering
        );

        let fake_payload = b"forged-handshake-init-payload";
        let mut pkt_buf = vec![0u8; 12 + fake_payload.len()];
        let mut extend_buf = vec![0u8; 128];
        let mut pkt = NetPacket::new(pkt_buf.as_mut_slice()).unwrap();
        pkt.set_default_version();
        pkt.set_protocol(Protocol::Control);
        pkt.set_transport_protocol(control_packet::Protocol::PeerHandshakeInit.into());
        pkt.set_source(peer_vip);
        pkt.set_destination(current_device.virtual_ip);
        pkt.set_payload(fake_payload).unwrap();
        let extend = NetPacket::new(extend_buf.as_mut_slice()).unwrap();

        client_handler
            .handle(
                pkt,
                extend,
                TransportEndpoint::new(ConnectProtocol::UDP, gw_addr),
                &current_device,
                PacketIngress::Gateway,
                std::time::Instant::now(),
            )
            .unwrap();

        assert_eq!(
            runtime
                .data_plane
                .gateway_sessions
                .rendezvous_peer_status(peer_vip),
            RendezvousPeerStatus::Discovering,
            "unauthenticated PeerHandshakeInit must NOT stop rendezvous discovery"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pong_with_wrapped_16bit_wire_time_uses_monotonic_rtt_and_is_not_dropped() {
        use crate::cipher::Cipher;
        use crate::core::{PeerInfo, PeerTable};
        use crate::protocol::body::ENCRYPTION_RESERVED;
        use crate::protocol::MAX_TTL;
        use crate::transport::ConnectProtocol;
        use crate::util::ProbeKind;
        use std::time::{Duration, Instant};

        let dir = std::env::temp_dir().join(format!(
            "sdl-pong-wrap-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let server_handler = super::super::server::device_list::tests::build_test_handler(
            "dev-local",
            vec![0x11u8; 32],
            &dir,
            super::super::server::device_list::tests::TestRegisterCallback {
                allow_register: true,
                register_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
        );
        let runtime = server_handler.runtime_for_test();
        let client_handler = ClientPacketHandler::new(runtime.clone(), runtime.state.tun.writer());
        let current_device = CurrentDeviceInfo::new(
            Ipv4Addr::new(10, 26, 0, 2),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(10, 26, 0, 1),
        );
        let peer_vip = Ipv4Addr::new(10, 26, 0, 9);
        let peer_ep = TransportEndpoint::new(
            ConnectProtocol::UDP,
            "192.168.10.9:29873".parse().unwrap(),
        );
        let peer_info = PeerInfo::new(
            peer_vip,
            "peer-9".into(),
            0,
            "dev-peer-9".into(),
            vec![0x22u8; 32],
            vec![],
            crate::proto::message::ChannelMode::CHANNEL_MODE_AUTO,
            false,
            false,
            false,
        );
        let peer_id = peer_info.identity();
        *runtime.state.peers.table.write() =
            PeerTable::new(1, std::collections::HashMap::from([(peer_vip, peer_info)]));
        let cipher = Cipher::new_key([0x33u8; 32]).unwrap();
        runtime
            .state
            .peers
            .crypto
            .install_peer_session_cipher_with_deadline(peer_id, cipher.clone(), None);

        // Register a candidate direct probe at t0.
        let t0 = Instant::now();
        let snap = runtime.routes().path_identity_snapshot(&peer_vip, &peer_ep);
        let tok = runtime
            .state
            .peers
            .probe_tracker
            .allocate_epoch_at(
                peer_vip,
                peer_ep,
                ProbeKind::Immediate,
                snap.underlay_gen,
                snap.peer_session_id,
                snap.path_id,
                t0,
            )
            .unwrap();
        assert!(runtime.state.peers.probe_tracker.register_ping_probe(tok, t0));
        runtime
            .state
            .peers
            .probe_tracker
            .confirm_ping_probe_sent(tok);

        // Build an encrypted Pong whose wire `time` field is 65535 (wrapped relative to current u16 ms!).
        let mut pkt_buf = vec![0u8; crate::protocol::HEAD_LEN + 4 + ENCRYPTION_RESERVED];
        let mut extend_buf = vec![0u8; 128];
        let mut pkt = NetPacket::new_encrypt(pkt_buf.as_mut_slice()).unwrap();
        pkt.set_default_version();
        pkt.set_protocol(Protocol::Control);
        pkt.set_transport_protocol(control_packet::Protocol::Pong.into());
        pkt.set_initial_ttl(MAX_TTL);
        pkt.set_source(peer_vip);
        pkt.set_destination(current_device.virtual_ip);
        {
            let mut pong = control_packet::PongPacket::new(pkt.payload_mut()).unwrap();
            pong.set_time(u16::MAX);
            pong.set_epoch(tok.epoch);
        }
        cipher.encrypt_ipv4(&mut pkt).unwrap();
        let extend = NetPacket::new(extend_buf.as_mut_slice()).unwrap();

        let recv_at = t0 + Duration::from_micros(13_500);
        client_handler
            .handle(
                pkt,
                extend,
                peer_ep,
                &current_device,
                PacketIngress::DirectUdp,
                recv_at,
            )
            .unwrap();

        let route = runtime
            .routes()
            .measured_direct_route(&peer_vip)
            .expect("wrapped-time Pong must be accepted and produce a measured direct route");
        assert_eq!(route.endpoint, peer_ep);
        assert_eq!(route.rtt_last_us, Some(13_500));
        assert_eq!(route.srtt_us, Some(13_500));
        assert_eq!(route.rt, 13);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
