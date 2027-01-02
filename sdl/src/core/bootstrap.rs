use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use crossbeam_utils::atomic::AtomicCell;
use parking_lot::{Mutex, RwLock};

use crate::control::ControlSession;
use crate::core::ExitNodeRoute;
use crate::core::{
    runtime::{
        AuthRequestConfig, DnsSubsystem, ExitNodeLocalState, ExitNodeSubsystem, PeerSubsystem,
        PendingRenameRequest, PendingRequestTable, RenameRequestOutcome, RuntimeConfig,
        SdlNodeState, PENDING_REQUEST_TTL_MS,
    },
    Config, SdlRuntime,
};
use crate::core::{PeerIdentity, PeerInfo};
use crate::data_plane::gateway_session::GatewaySessions;
use crate::data_plane::peer_crypto::PeerCryptoManager;
use crate::data_plane::route::Route;
use crate::data_plane::route_manager::RouteManager;
use crate::data_plane::route_state::RouteState;
use crate::data_plane::runtime::DataPlaneRuntime;
use crate::data_plane::stats::DataPlaneStats;
use crate::handle::recv_data::{PacketIngress, RecvDataHandler};
use crate::handle::{ConnectStatus, CurrentDeviceInfo};
use crate::nat::punch::{NatInfo, Punch};
use crate::nat::punch_workers::{spawn_punch_workers, PunchCoordinator};
use crate::nat::NatTest;
use crate::transport::http3_channel::Http3Channel;
use crate::transport::udp_channel::UdpChannel;
use crate::transport::TransportEndpoint;
use crate::tun_device::TunSubsystem;
use crate::util::{load_or_create_device_signing_key, StopManager};
use crate::{ensure_rustls_crypto_provider, nat, DnsProfile, SdlCallback};

#[derive(Clone)]
struct NullCallback;

impl SdlCallback for NullCallback {}

#[derive(Clone, Debug)]
pub struct PeerRouteViewEntry {
    pub peer_ip: Ipv4Addr,
    pub routes: Vec<RouteState>,
    pub active_relay: Option<crate::data_plane::gateway_session::SelectedRelayEndpoint>,
}

pub struct Sdl {
    stop_manager: StopManager,
    config: Config,
    runtime: Arc<SdlRuntime>,
    // Retain the stop-listener handle: dropping it unregisters and runs the
    // DNS cleanup callback, so it must live with Sdl rather than init's scope.
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    _split_dns_stop_worker: crate::util::Worker,
}

impl Sdl {
    pub fn new<Call: SdlCallback>(config: Config, callback: Call) -> anyhow::Result<Self> {
        Sdl::init(config, callback)
    }

    fn init<Call: SdlCallback>(config: Config, callback: Call) -> anyhow::Result<Self> {
        ensure_rustls_crypto_provider();
        log::info!("config: {:?}", config);
        let device_signing_key = Arc::new(load_or_create_device_signing_key(&config.device_id)?);
        let device_pub_key = device_signing_key.verifying_key().to_bytes().to_vec();
        //当前设备信息
        let current_device = Arc::new(AtomicCell::new(CurrentDeviceInfo::new0()));
        let local_ipv4 = if let Some(local_ipv4) = config.local_ipv4 {
            Some(local_ipv4)
        } else {
            nat::local_ipv4()
        };
        //基础信息
        let auth_request = Arc::new(RwLock::new(AuthRequestConfig {
            user_id: config.auth_user_id.clone(),
            group: config.auth_group.clone(),
            ticket: config.auth_ticket.clone(),
        }));
        let exit_node_state = Arc::new(RwLock::new(ExitNodeLocalState::default()));
        let runtime_config = Arc::new(RuntimeConfig {
            name: config.name.clone(),
            token: config.token.clone(),
            ip: config.ip,
            device_id: config.device_id.clone(),
            device_pub_key,
            server_addr: config.server_address_str.clone(),
            mtu: config.mtu.unwrap_or(crate::protocol::DEFAULT_TUN_MTU),
            #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
            device_name: config.device_name.clone(),
        });
        // 服务停止管理器
        let stop_manager = {
            let callback = callback.clone();
            StopManager::new(move || callback.stop())
        };
        #[cfg(feature = "port_mapping")]
        crate::port_mapping::start_port_mapping(
            stop_manager.clone(),
            config.port_mapping_list.clone(),
        )?;
        let data_plane_stats = DataPlaneStats::new(config.enable_traffic);
        let udp_channel = UdpChannel::bind(&config, data_plane_stats.clone())?;
        let local_ipv6 = nat::local_ipv6();
        let udp_ports = vec![udp_channel.local_udp_port()?];
        //nat检测工具
        let nat_test = NatTest::new(
            config.stun_server.clone(),
            config.local_interface.clone(),
            udp_channel.clone(),
            local_ipv4,
            local_ipv6,
            udp_ports,
            config.local_ipv4.is_none(),
            config.punch_model,
        );
        let exit_node_route = ExitNodeRoute::new();
        let punch_coordinator = PunchCoordinator::new();
        let trusted_time =
            Arc::new(crate::control::trusted_time::TrustedTimeState::load_from_env());
        let gateway_sessions = GatewaySessions::new_with_trusted_time(
            current_device.clone(),
            data_plane_stats.clone(),
            trusted_time.clone(),
        );
        gateway_sessions.set_device_signing_key(device_signing_key.clone());
        let peers = PeerSubsystem {
            table: Arc::new(RwLock::new(Default::default())),
            nat_info_map: Arc::new(RwLock::new(HashMap::with_capacity(16))),
            crypto: Arc::new(PeerCryptoManager::new_with_trusted_time(
                16,
                trusted_time.clone(),
            )),
            probe_tracker: Arc::new(crate::util::PeerProbeTracker::new(16)),
        };
        let negotiated_capabilities = Arc::new(RwLock::new(HashSet::new()));
        let gateway_grant_policy_rev = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let route_manager = RouteManager::new(&config, udp_channel.clone(), &peers);
        let control_session = ControlSession::new(
            Http3Channel::new(config.server_address, &config.server_address_str)?,
            runtime_config.clone(),
            auth_request.clone(),
            exit_node_state.clone(),
            crate::control::SharedDataPlane {
                current_device: current_device.clone(),
                peer_crypto: peers.crypto.clone(),
                peer_table: peers.table.clone(),
                gateway_sessions: gateway_sessions.clone(),
                gateway_grant_policy_rev: gateway_grant_policy_rev.clone(),
                route_manager: route_manager.clone(),
            },
            data_plane_stats.clone(),
            nat_test.clone(),
            negotiated_capabilities.clone(),
            trusted_time.clone(),
        );
        {
            let control_session = control_session.clone();
            route_manager.set_direct_route_timeout_handler(Arc::new(move |peer_ip| {
                log::info!(
                    "last direct route expired for {}, triggering repunch",
                    peer_ip
                );
                control_session.request_direct_recovery_for(peer_ip);
            }));
        }
        {
            let callback = callback.clone();
            route_manager.set_direct_route_update_handler(Arc::new(move |peer_ip| {
                callback.direct_route_changed(peer_ip);
            }));
        }
        route_manager.start(stop_manager.clone(), current_device.clone())?;
        let runtime = Arc::new_cyclic(|weak_runtime| {
            let tun = TunSubsystem::new(
                stop_manager.clone(),
                weak_runtime.clone(),
                config.compressor,
            );
            SdlRuntime {
                config: runtime_config.clone(),
                state: SdlNodeState {
                    auth_request: auth_request.clone(),
                    peers: peers.clone(),
                    gateway_grant_policy_rev: gateway_grant_policy_rev.clone(),
                    dns: DnsSubsystem {
                        profile: Arc::new(RwLock::new(None::<DnsProfile>)),
                        pending_queries: Arc::new(PendingRequestTable::new(PENDING_REQUEST_TTL_MS)),
                        #[cfg(any(
                            target_os = "windows",
                            target_os = "linux",
                            target_os = "macos"
                        ))]
                        last_interface: Arc::new(Mutex::new(None)),
                        #[cfg(any(
                            target_os = "windows",
                            target_os = "linux",
                            target_os = "macos"
                        ))]
                        applied_interface: Arc::new(Mutex::new(None)),
                        #[cfg(any(
                            target_os = "windows",
                            target_os = "linux",
                            target_os = "macos"
                        ))]
                        applied_profile: Arc::new(Mutex::new(None)),
                    },
                    exit_node: ExitNodeSubsystem {
                        state: exit_node_state.clone(),
                        route: exit_node_route.clone(),
                    },
                    auth_pending_block_applied: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    pending_rename_requests: Arc::new(PendingRequestTable::new(
                        PENDING_REQUEST_TTL_MS,
                    )),
                    current_device: current_device.clone(),
                    manifest_apply_lock: Arc::new(Mutex::new(())),
                    gateway_grant_lifecycle_lock: Arc::new(Mutex::new(())),
                    manifest_authority: Arc::new(RwLock::new(
                        crate::control::manifest_authority::ManifestAuthorityState::load_from_env(),
                    )),
                    trusted_time: trusted_time.clone(),
                    peer_handshake: Arc::new(
                        crate::data_plane::peer_handshake::PeerHandshakeManager::new(
                            device_signing_key.clone(),
                        ),
                    ),
                    autonomous_punch: Arc::new(
                        crate::data_plane::autonomous_punch::AutonomousPunchManager::new(),
                    ),
                    manifest_sync: Arc::new(Mutex::new(
                        crate::control::manifest_sync::ManifestSyncCoordinator::new(),
                    )),
                    reachability: Arc::new(RwLock::new(
                        crate::core::reachability::PeerReachabilityTracker::new(),
                    )),
                    data_plane_stats: data_plane_stats.clone(),
                    tun,
                },
                data_plane: DataPlaneRuntime {
                    route_manager: route_manager.clone(),
                    udp_channel: udp_channel.clone(),
                    gateway_sessions: gateway_sessions.clone(),
                    punch_coordinator: punch_coordinator.clone(),
                },
                control_session: control_session.clone(),
                nat_test: nat_test.clone(),
            }
        });
        #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
        let split_dns_stop_worker = {
            let runtime = runtime.clone();
            stop_manager.add_listener("splitDns".into(), move || {
                runtime.revert_dns_on_shutdown();
            })?
        };
        let handler = RecvDataHandler::new(
            runtime.clone(),
            runtime.state.tun.writer(),
            callback.clone(),
        );
        {
            let rt = runtime.clone();
            runtime
                .control_session
                .set_autonomous_recovery_handler(Arc::new(move |peer_ip| {
                    rt.try_handle_autonomous_direct_recovery(peer_ip)
                }));
            let rt_guard = runtime.clone();
            runtime
                .control_session
                .set_all_peers_autonomous_check(Arc::new(move || {
                    rt_guard.state.autonomous_punch.all_peers_autonomous()
                }));
            let rt_fail = runtime.clone();
            runtime
                .control_session
                .set_on_control_dial_failed(Arc::new(move || {
                    rt_fail
                        .state
                        .manifest_sync
                        .lock()
                        .on_control_dial_failed(std::time::Instant::now());
                }));
        }
        {
            let rt = runtime.clone();
            gateway_sessions.set_rendezvous_probe_callback(Arc::new(
                move |peer_vip, gw_endpoint| {
                    if let Some(offer_pkt) =
                        rt.state.autonomous_punch.pending_offer_for_peer(peer_vip)
                    {
                        rt.send_autonomous_punch_packet(offer_pkt, Some(gw_endpoint));
                    } else if !rt.peer_has_business_session(peer_vip)
                        && rt.state.manifest_authority.read().is_enabled()
                    {
                        rt.initiate_peer_handshake_via(peer_vip, true, Some(gw_endpoint));
                    }
                },
            ));
        }
        let control_handler = handler.clone();
        {
            let handler = handler.clone();
            gateway_sessions.start(stop_manager.clone(), move |mut packet, endpoint| {
                let mut extend = [0u8; crate::protocol::BUFFER_SIZE];
                handler.handle(&mut packet, &mut extend, endpoint, PacketIngress::Gateway);
            })?;
        }
        handler.start_offline_cold_start_if_pinned(stop_manager.clone());
        {
            let runtime = runtime.clone();
            let stop = stop_manager.clone();
            if let Err(err) = std::thread::Builder::new()
                .name("phase4SyncWorker".into())
                .spawn(move || {
                    while !stop.is_stopping() {
                        std::thread::sleep(Duration::from_millis(250));
                        if stop.is_stopping() {
                            break;
                        }
                        let now = std::time::Instant::now();
                        let now_ms = runtime.state.trusted_time.now_unix_ms();
                        let control_online = runtime.control_session.is_control_online();
                        // 1. Poll ManifestSyncCoordinator (peer 1.5s budget cutoff, 10s urgent bucket refill).
                        let sync_actions = runtime
                            .state
                            .manifest_sync
                            .lock()
                            .poll(now, control_online);
                        if !sync_actions.is_empty() {
                            runtime.execute_manifest_sync_actions(sync_actions);
                        }
                        // 2. Proactive Noise_XX rekey for active peers approaching original session hard deadline.
                        if runtime.state.manifest_authority.read().is_enabled()
                            && !runtime.state.trusted_time.is_clock_untrusted()
                        {
                            let due_peers = runtime
                                .state
                                .peers
                                .crypto
                                .peers_needing_proactive_rekey(now_ms, now);
                            for peer_id in due_peers {
                                if let Some(peer_vip) =
                                    runtime.state.peers.vip_for_identity(&peer_id)
                                {
                                    let is_active = runtime.routes().direct_path_count(&peer_vip) > 0
                                        || runtime.state.reachability.read().evaluate(
                                            peer_vip,
                                            runtime.routes().use_channel_type(),
                                            false,
                                            crate::control::trusted_time::ContinuousInstant::now(),
                                        ) == crate::core::reachability::PeerReachabilityStatus::Online;
                                    if is_active {
                                        runtime.initiate_peer_handshake(peer_vip, false);
                                    }
                                }
                            }
                        }
                        // 3. Independent Timer A: enforce exact credential hard deadlines decoupled from backoff.
                        // 3a. Gateway tickets: serialize expiry detection + retirement with grant installation
                        //     under `gateway_grant_lifecycle_lock` so there is zero window between filtering
                        //     and installing a grant.
                        {
                            let _grant_guard =
                                runtime.state.gateway_grant_lifecycle_lock.lock();
                            let expired = runtime.control_session.poll_gateway_hard_deadlines();
                            if !expired.is_empty() {
                                let pairs: Vec<(String, i64)> = expired
                                    .iter()
                                    .map(|e| (e.gateway_id.clone(), e.hard_expire_unix_ms))
                                    .collect();
                                let retired = runtime
                                    .data_plane
                                    .gateway_sessions
                                    .retire_expired_gateway_grants(&pairs);
                                if runtime
                                    .data_plane
                                    .gateway_sessions
                                    .current_grant_snapshot()
                                    .is_none()
                                {
                                    runtime
                                        .state
                                        .manifest_authority
                                        .read()
                                        .clear_persisted_v2_gateway_grants();
                                }
                                log::warn!(
                                    "hard_deadline_timer: gateway ticket(s) expired {:?}; retired {} expired grant(s) while preserving valid gateways",
                                    expired,
                                    retired
                                );
                            }
                        }
                        // 3b. Manifest/member hard deadline: re-verify under `manifest_apply_lock`
                        //     so a concurrent renewal is never clobbered by a stale expiry event.
                        if let Some(expired) = runtime.control_session.poll_manifest_hard_deadline()
                        {
                            let _manifest_guard = runtime.state.manifest_apply_lock.lock();
                            if !runtime
                                .control_session
                                .is_manifest_deadline_still_expired(&expired)
                            {
                                log::info!(
                                    "hard_deadline_timer: ignoring stale manifest expiry {:?} superseded by concurrent renewal",
                                    expired
                                );
                            } else {
                                log::warn!(
                                    "hard_deadline_timer: manifest/member hard deadline reached {:?}; stopping data plane",
                                    expired
                                );
                                runtime.state.peers.crypto.clear_all();
                                runtime.state.peer_handshake.clear_all();
                                {
                                    let _grant_guard =
                                        runtime.state.gateway_grant_lifecycle_lock.lock();
                                    runtime.data_plane.gateway_sessions.clear_gateway_grant();
                                    runtime
                                        .control_session
                                        .update_scheduler_gateway_grants(Vec::new());
                                    runtime
                                        .state
                                        .manifest_authority
                                        .read()
                                        .clear_persisted_v2_gateway_grants();
                                }
                                runtime.state.exit_node.reset_for_auth_pending();
                                runtime.control_session.trigger_ondemand_sync(true);
                            }
                        }
                    }
                })
            {
                log::warn!("failed to start phase4 sync worker: {err}");
            }
        }
        {
            let runtime = runtime.clone();
            let stop = stop_manager.clone();
            if let Err(err) = std::thread::Builder::new()
                .name("peerHandshakeRetrans".into())
                .spawn(move || {
                    while !stop.is_stopping() {
                        std::thread::sleep(Duration::from_millis(150));
                        if stop.is_stopping() {
                            break;
                        }
                        for pkt in runtime
                            .state
                            .peer_handshake
                            .poll_retransmits(std::time::Instant::now())
                        {
                            let dst_vip = match &pkt {
                                crate::data_plane::peer_handshake::OutboundHandshakePacket::Init { dst_vip, .. }
                                | crate::data_plane::peer_handshake::OutboundHandshakePacket::Resp { dst_vip, .. }
                                | crate::data_plane::peer_handshake::OutboundHandshakePacket::Confirm { dst_vip, .. }
                                | crate::data_plane::peer_handshake::OutboundHandshakePacket::Ack { dst_vip, .. }
                                | crate::data_plane::peer_handshake::OutboundHandshakePacket::ManifestChunk { dst_vip, .. } => *dst_vip,
                            };
                            runtime
                                .data_plane
                                .gateway_sessions
                                .register_rendezvous_discovery(dst_vip);
                            runtime.send_outbound_handshake_packet_with_options(pkt, None, true);
                        }
                    }
                })
            {
                log::warn!("failed to start peer handshake retransmit worker: {err}");
            }
        }
        {
            let runtime = runtime.clone();
            let stop = stop_manager.clone();
            if let Err(err) = std::thread::Builder::new()
                .name("phase3RendezvousPunch".into())
                .spawn(move || {
                    let mut last_observed_probe: Option<std::time::Instant> = None;
                    let mut last_underlay_gen = runtime.nat_test.underlay_generation();
                    let mut last_candidate_rev = runtime.nat_test.candidate_revision();
                    let mut last_offline_repunch = std::time::Instant::now();
                    let mut last_offline_repunch_target: Option<Ipv4Addr> = None;
                    while !stop.is_stopping() {
                        std::thread::sleep(Duration::from_millis(250));
                        if stop.is_stopping() {
                            break;
                        }
                        let now = std::time::Instant::now();
                        let current = runtime.state.current_device.load();
                        if current.virtual_ip == Ipv4Addr::UNSPECIFIED
                            || runtime.state.trusted_time.is_clock_untrusted()
                        {
                            continue;
                        }
                        // 1. P3-02 ObservedAddr aggregation flush & periodic probing over real UdpChannel.
                        let direct_enabled = !runtime.routes().use_channel_type().is_only_relay();
                        if direct_enabled {
                            let cur_underlay_gen = runtime.nat_test.underlay_generation();
                            let need_probe = cur_underlay_gen != last_underlay_gen
                                || (!runtime.nat_test.has_public_udp_endpoints()
                                    && last_observed_probe.is_none_or(|t| {
                                        now.saturating_duration_since(t) >= Duration::from_secs(3)
                                    }))
                                || last_observed_probe.is_none_or(|t| {
                                    now.saturating_duration_since(t) >= Duration::from_secs(25)
                                });
                            if need_probe {
                                if runtime.trigger_observed_addr_probe() > 0 {
                                    last_observed_probe = Some(now);
                                    last_underlay_gen = cur_underlay_gen;
                                }
                            }
                            let _ = runtime.nat_test.flush_candidate_aggregation();
                            let cur_candidate_rev = runtime.nat_test.candidate_revision();
                            if cur_candidate_rev != last_candidate_rev {
                                last_candidate_rev = cur_candidate_rev;
                                runtime
                                    .state
                                    .autonomous_punch
                                    .on_local_candidate_revision_changed(cur_candidate_rev, now);
                                // §3.4 trigger #3: revalidate existing direct P2P routes (2 s)
                                // AND proactively re-announce our new candidate revision to ALL
                                // active peers (even if our outbound direct route still works,
                                // the peer's reverse direct route still points at our old IP).
                                let routes_to_probe = runtime
                                    .routes()
                                    .begin_underlay_revalidation(Duration::from_secs(2));
                                for (peer_ip, route) in &routes_to_probe {
                                    let _ = runtime.routes().send_immediate_heartbeat(
                                        current,
                                        *peer_ip,
                                        route.endpoint,
                                    );
                                }
                                let active_peers: Vec<Ipv4Addr> = runtime
                                    .state
                                    .peers
                                    .list()
                                    .into_iter()
                                    .filter(|p| runtime.routes().is_peer_active(&p.virtual_ip))
                                    .map(|p| p.virtual_ip)
                                    .collect();
                                for peer_vip in active_peers {
                                    let _ = runtime
                                        .try_handle_autonomous_candidate_reannounce(peer_vip);
                                }
                            }
                        }

                        // 2. P3-03 autonomous punch state machine tick (retransmits, timeouts, 2 s rendezvous fallback).
                        let route_mgr = runtime.routes().clone();
                        let actions = runtime
                            .state
                            .autonomous_punch
                            .poll_tick(now, |vip| route_mgr.direct_path_count(&vip) > 0);
                        runtime.execute_autonomous_punch_actions(actions);

                        // 3. Offline periodic 60 s bounded recovery (when Control loop is disconnected).
                        if direct_enabled
                            && !runtime.control_session.is_control_online()
                            && now.saturating_duration_since(last_offline_repunch)
                                >= Duration::from_secs(60)
                        {
                            last_offline_repunch = now;
                            let mut missing: Vec<Ipv4Addr> = runtime
                                .state
                                .peers
                                .list()
                                .into_iter()
                                .filter(|p| {
                                    runtime.routes().is_peer_active(&p.virtual_ip)
                                        && runtime.routes().direct_path_count(&p.virtual_ip) == 0
                                })
                                .map(|p| p.virtual_ip)
                                .collect();
                            missing.sort_unstable();
                            let next_target = last_offline_repunch_target
                                .and_then(|last| missing.iter().copied().find(|ip| *ip > last))
                                .or_else(|| missing.first().copied());
                            if let Some(target) = next_target {
                                last_offline_repunch_target = Some(target);
                                let _ = runtime.try_handle_autonomous_direct_recovery(target);
                            }
                        }
                    }
                })
            {
                log::warn!("failed to start phase3 rendezvous/punch worker: {err}");
            }
        }

        //初始化网络数据通道
        udp_channel.start(
            stop_manager.clone(),
            {
                let handler = handler.clone();
                move |buf, extend, endpoint| {
                    handler.handle(buf, extend, endpoint, PacketIngress::DirectUdp)
                }
            },
            {
                let runtime = runtime.clone();
                move |addr| runtime.is_known_udp_source(addr)
            },
        )?;
        {
            let route_manager = route_manager.clone();
            let probe_tracker = peers.probe_tracker.clone();
            let control_session = control_session.clone();
            let gateway_sessions = gateway_sessions.clone();
            let udp_channel = udp_channel.clone();
            let current_device = current_device.clone();
            let callback = callback.clone();
            // Use one short grace period on every platform; power-source
            // detection is not part of underlay recovery.
            let revalidation_timeout = Duration::from_secs(3);
            crate::net::underlay_monitor::start_underlay_monitor(
                stop_manager.clone(),
                move || {
                    callback.underlay_changed();
                    // A suspend/resume may preserve both Wi-Fi and the old NAT
                    // mapping. Keep the direct endpoints, but require a fresh
                    // Ping/Pong before any payload can select them again.
                    probe_tracker.clear();
                    let routes_to_probe =
                        route_manager.begin_underlay_revalidation(revalidation_timeout);
                    match udp_channel.rebind() {
                        Ok(port) => log::info!("rebound main UDP socket on port {}", port),
                        Err(err) => {
                            log::warn!("main UDP rebind after underlay change failed: {:?}", err)
                        }
                    }
                    gateway_sessions.rebuild_udp_sessions_after_underlay_change();
                    let current = current_device.load();
                    for (peer_ip, route) in &routes_to_probe {
                        if let Err(err) = route_manager.send_immediate_heartbeat(
                            current,
                            *peer_ip,
                            route.endpoint,
                        ) {
                            log::debug!(
                                "underlay direct route revalidation heartbeat failed peer={} route={:?}: {:?}",
                                peer_ip,
                                route.endpoint,
                                err
                            );
                        }
                    }
                    log::info!(
                        "underlay recovery revalidating {} direct P2P routes for {:?}; refreshing NAT",
                        routes_to_probe.len(),
                        revalidation_timeout
                    );
                    // RouteManager's deadline-driven maintenance worker owns
                    // revalidation expiry; no per-transition timer is needed.
                    // Refresh the control-plane NAT view without proactively
                    // coordinating peers. The next payload requests direct
                    // recovery on demand while relay remains available.
                    control_session.refresh_nat_and_report_punch_status(
                        crate::proto::message::PunchTriggerReason::StatusReportOnly,
                    );
                },
            )?;
        }
        // 打洞逻辑
        let punch = Punch::new(
            udp_channel.clone(),
            route_manager.clone(),
            config.punch_model,
            nat_test.clone(),
            current_device.clone(),
            peers.probe_tracker.clone(),
        );
        spawn_punch_workers(
            current_device.clone(),
            peers.table.clone(),
            peers.crypto.clone(),
            true,
            punch_coordinator.clone(),
            punch.clone(),
        );
        runtime
            .control_session
            .start(stop_manager.clone(), callback.clone(), {
                let handler = control_handler;
                move |mut packet, endpoint| {
                    let mut extend = [0u8; crate::protocol::BUFFER_SIZE];
                    handler.handle(&mut packet, &mut extend, endpoint, PacketIngress::Control);
                }
            })?;
        {
            let runtime = runtime.clone();
            if !config.use_channel_type.is_only_relay() {
                runtime.nat_test.start_refresh_task(stop_manager.clone())?;
            }
        }
        Ok(Self {
            stop_manager,
            config,
            runtime,
            #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
            _split_dns_stop_worker: split_dns_stop_worker,
        })
    }
}

impl Sdl {
    pub fn name(&self) -> &str {
        &self.config.name
    }
    pub fn current_device(&self) -> CurrentDeviceInfo {
        self.runtime.state.current_device.load()
    }
    pub fn primary_dns_service_ip(&self) -> Option<Ipv4Addr> {
        self.runtime.state.dns.primary_service_ip()
    }
    pub fn tun_device_name(&self) -> Option<String> {
        self.runtime.state.tun.device_name()
    }
    #[cfg(target_os = "linux")]
    pub fn clear_exit_dns_and_restore_split(
        &self,
        state: Option<&crate::net::exit_node::ClientDnsState>,
        restore_split: bool,
    ) -> anyhow::Result<String> {
        self.runtime
            .clear_exit_dns_and_restore_split(state, restore_split, || {
                self.stop_manager.is_stopping()
            })
    }
    pub fn control_server_addr(&self) -> std::net::SocketAddr {
        self.runtime.control_session.server_addr()
    }
    pub fn current_device_info(&self) -> Arc<AtomicCell<CurrentDeviceInfo>> {
        self.runtime.state.current_device.clone()
    }
    pub fn peer_nat_info(&self, ip: &Ipv4Addr) -> Option<NatInfo> {
        self.runtime.state.peers.nat_info(ip)
    }
    pub fn control_traffic_snapshot(&self) -> serde_json::Value {
        self.runtime.control_session.traffic.snapshot()
    }
    pub fn manifest_shadow_snapshot(&self) -> Option<serde_json::Value> {
        self.runtime.control_session.manifest_shadow_snapshot()
    }

    pub fn connection_status(&self) -> ConnectStatus {
        self.runtime.state.current_device.load().status
    }
    pub fn nat_info(&self) -> NatInfo {
        self.runtime.nat_test.nat_info()
    }
    pub fn device_list(&self) -> Vec<PeerInfo> {
        self.runtime.state.peers.list()
    }
    pub fn peer_info(&self, ip: &Ipv4Addr) -> Option<PeerInfo> {
        self.runtime.state.peers.info(ip)
    }
    pub fn peer_vip_for_identity(&self, identity: &PeerIdentity) -> Option<Ipv4Addr> {
        self.runtime.state.peers.vip_for_identity(identity)
    }
    pub fn route(&self, ip: &Ipv4Addr) -> Option<Route> {
        self.runtime.routes().best_route(ip)
    }
    pub fn is_peer_active(&self, ip: &Ipv4Addr) -> bool {
        self.runtime.routes().is_peer_active(ip)
    }
    pub fn is_gateway(&self, ip: &Ipv4Addr) -> bool {
        self.runtime.state.current_device.load().is_gateway_vip(ip)
    }
    pub fn peer_for_endpoint(&self, endpoint: &TransportEndpoint) -> Option<Ipv4Addr> {
        self.runtime.routes().peer_for_direct_route(endpoint)
    }
    pub(crate) fn route_snapshot(&self) -> Vec<(Ipv4Addr, Vec<Route>)> {
        self.runtime.routes().snapshot_routes()
    }
    pub fn gateway_session_summary(
        &self,
    ) -> crate::data_plane::gateway_session::GatewaySessionSummary {
        self.runtime.data_plane.gateway_sessions.session_summary()
    }
    pub fn gateway_session_summaries(
        &self,
    ) -> Vec<crate::data_plane::gateway_session::GatewaySessionSummary> {
        self.runtime.data_plane.gateway_sessions.session_summaries()
    }

    pub fn peer_relay_health_summary(
        &self,
        ip: Ipv4Addr,
    ) -> crate::data_plane::gateway_session::PeerRelayHealthSummary {
        self.runtime
            .data_plane
            .gateway_sessions
            .peer_relay_health_summary(ip)
    }

    /// Local rendezvous state, independent of the peer's membership status.
    pub fn peer_rendezvous_status(&self, ip: Ipv4Addr) -> &'static str {
        self.runtime
            .data_plane
            .gateway_sessions
            .rendezvous_peer_status(ip)
            .as_str()
    }

    pub fn peer_rendezvous_unreachable(&self, ip: Ipv4Addr) -> bool {
        is_peer_rendezvous_unreachable(
            self.runtime.control_session.is_control_online(),
            self.runtime.routes().direct_path_count(&ip),
            self.peer_rendezvous_status(ip),
        )
    }

    pub fn is_manifest_authority_enabled(&self) -> bool {
        self.runtime.state.manifest_authority.read().is_enabled()
    }

    /// Pure read-only local three-state reachability (`Online | Offline | Unknown`)
    /// plus sleep-inclusive `last_seen` diagnostics per Architecture §8.1.
    /// Sends ZERO network packets.
    pub fn peer_local_reachability(
        &self,
        ip: Ipv4Addr,
    ) -> crate::core::reachability::PeerReachabilityView {
        let local_gw_unavailable = matches!(
            self.peer_rendezvous_status(ip),
            "no_reachable_gateway" | "rendezvous_budget_exhausted"
        );
        let now_cont = crate::control::trusted_time::ContinuousInstant::now();
        let snap = self.runtime.state.reachability.read().snapshot(
            ip,
            self.runtime.routes().use_channel_type(),
            local_gw_unavailable,
            now_cont,
        );
        let last_seen_age_secs = snap.last_seen_age.map(|d| d.as_secs());
        let last_seen_unix_ms = snap.last_seen_age.and_then(|d| {
            if self.runtime.state.trusted_time.is_clock_untrusted() {
                return None;
            }
            let now_ms = self.runtime.state.trusted_time.now_unix_ms_at(
                crate::control::trusted_time::raw_wall_clock_unix_ms(),
                now_cont,
            );
            let age_ms = i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
            let ts = now_ms.saturating_sub(age_ms);
            (ts > 0).then_some(ts)
        });
        crate::core::reachability::PeerReachabilityView {
            status: snap.status,
            last_seen_age_secs,
            last_seen_unix_ms,
        }
    }

    /// Pure read-only local three-state reachability (`Online | Offline | Unknown`)
    /// per Architecture §8.1. Sends ZERO network packets.
    pub fn peer_local_reachability_status(
        &self,
        ip: Ipv4Addr,
    ) -> crate::core::reachability::PeerReachabilityStatus {
        self.peer_local_reachability(ip).status
    }

    pub fn control_sync_status_snapshot(
        &self,
    ) -> crate::control::sync_scheduler::ControlSyncStatusSnapshot {
        self.runtime.control_session.control_sync_status_snapshot()
    }

    pub fn clock_diagnostics_snapshot(&self) -> crate::control::ClockDiagnostics {
        self.runtime.state.trusted_time.diagnostics()
    }

    pub fn upgrade_required_status(&self) -> Option<String> {
        self.runtime.control_session.upgrade_required_status()
    }

    pub fn manifest_sync_stats_snapshot(
        &self,
    ) -> crate::control::manifest_sync::ManifestSyncStatsSnapshot {
        self.runtime.state.manifest_sync.lock().stats()
    }
    pub fn set_gateway_selection(&self, endpoint: Option<SocketAddr>) -> anyhow::Result<()> {
        self.runtime.set_gateway_selection(endpoint)
    }
    pub fn use_channel_type(&self) -> crate::data_plane::use_channel_type::UseChannelType {
        self.runtime.routes().use_channel_type()
    }
    pub fn set_use_channel_type(
        &self,
        use_channel_type: crate::data_plane::use_channel_type::UseChannelType,
    ) {
        let previous = self.runtime.routes().use_channel_type();
        if previous == use_channel_type {
            return;
        }
        self.runtime.routes().set_use_channel_type(use_channel_type);
        if use_channel_type.is_only_relay() {
            self.runtime
                .control_session
                .report_interactive_client_status();
        } else {
            self.runtime
                .control_session
                .report_interactive_client_status();
            self.runtime
                .control_session
                .request_punch_status_report_with_nat_ready(
                    crate::proto::message::PunchTriggerReason::PunchTriggerManualRequest,
                );
        }
    }
    pub fn request_device_auth(
        &self,
        user_id: String,
        group: String,
        ticket: String,
    ) -> anyhow::Result<()> {
        {
            let mut auth_request = self.runtime.state.auth_request.write();
            auth_request.user_id = Some(user_id);
            auth_request.group = Some(group);
            auth_request.ticket = Some(ticket);
        }
        self.runtime.control_session.send_device_auth_request()
    }
    pub fn block_data_plane_for_auth_pending(&self) {
        self.runtime.block_data_plane_for_auth_pending();
    }
    pub fn request_device_rename(
        &self,
        new_name: String,
        timeout: Duration,
    ) -> anyhow::Result<RenameRequestOutcome> {
        let (sender, receiver) = mpsc::channel();
        let request_id = self
            .runtime
            .state
            .pending_rename_requests
            .remember(PendingRenameRequest { responder: sender });
        if let Err(err) = self.runtime.control_session.send_device_rename_request(
            request_id,
            new_name,
            Some(timeout),
        ) {
            self.runtime
                .state
                .pending_rename_requests
                .forget(request_id);
            self.runtime.control_session.cancel_dormant_request(
                crate::protocol::Protocol::Service,
                crate::protocol::service_packet::Protocol::DeviceRenameRequest.into(),
                request_id,
            );
            return Err(err);
        }
        match receiver.recv_timeout(timeout) {
            Ok(Ok(outcome)) => Ok(outcome),
            Ok(Err(reason)) => anyhow::bail!("rename rejected: {}", reason),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.runtime
                    .state
                    .pending_rename_requests
                    .forget(request_id);
                self.runtime.control_session.cancel_dormant_request(
                    crate::protocol::Protocol::Service,
                    crate::protocol::service_packet::Protocol::DeviceRenameRequest.into(),
                    request_id,
                );
                anyhow::bail!("rename request timed out")
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.runtime
                    .state
                    .pending_rename_requests
                    .forget(request_id);
                self.runtime.control_session.cancel_dormant_request(
                    crate::protocol::Protocol::Service,
                    crate::protocol::service_packet::Protocol::DeviceRenameRequest.into(),
                    request_id,
                );
                anyhow::bail!("rename response channel disconnected")
            }
        }
    }
    pub fn set_exit_node_state(&self, state: ExitNodeLocalState) {
        let selected = state.selected_identity.is_some();
        let should_report_status = self.runtime.set_exit_node_state(state);
        if should_report_status {
            self.runtime
                .control_session
                .report_interactive_client_status();
        } else if selected {
            self.runtime.control_session.wake_for_interactive_control();
        }
    }
    pub fn exit_node_state(&self) -> ExitNodeLocalState {
        self.runtime.state.exit_node.snapshot()
    }
    pub fn route_states(&self) -> Vec<(Ipv4Addr, Vec<RouteState>)> {
        let current_device = self.runtime.state.current_device.load();
        self.runtime
            .routes()
            .snapshot_route_states(current_device.virtual_gateway)
    }

    /// Pure read-only route view snapshot shared by `sdl route` and JSON
    /// diagnostics (SDL-ARCH-005 §4.2 & §5). Uses one consistent `now` and the
    /// same channel/path/relay selection rules as data-plane forwarding,
    /// without mutating peer activity, hysteresis, or gateway state.
    pub fn route_view_snapshot(&self) -> Vec<PeerRouteViewEntry> {
        let now = std::time::Instant::now();
        let current_device = self.runtime.state.current_device.load();
        let global_channel_type = self.runtime.routes().use_channel_type();
        let peers = self.runtime.state.peers.list();
        let active_peers = self.runtime.routes().active_peers_at(now);
        let route_entries = self
            .runtime
            .routes()
            .snapshot_route_states_at(current_device.virtual_gateway, now);
        build_peer_route_view(
            current_device,
            global_channel_type,
            &peers,
            &active_peers,
            route_entries,
            |peer| {
                let peer_id = peer.identity();
                self.runtime
                    .data_plane
                    .gateway_sessions
                    .select_relay_endpoint_for_peer(Some(&peer_id), now)
            },
        )
    }

    pub fn up_stream(&self) -> u64 {
        self.runtime.state.data_plane_stats.up_traffic_total()
    }
    pub fn up_stream_all(&self) -> Option<(u64, HashMap<usize, u64>)> {
        self.runtime.state.data_plane_stats.up_traffic_all()
    }
    pub fn up_stream_history(&self) -> Option<(u64, HashMap<usize, (u64, Vec<usize>)>)> {
        self.runtime.state.data_plane_stats.up_traffic_history()
    }
    pub fn down_stream(&self) -> u64 {
        self.runtime.state.data_plane_stats.down_traffic_total()
    }
    pub fn down_stream_all(&self) -> Option<(u64, HashMap<usize, u64>)> {
        self.runtime.state.data_plane_stats.down_traffic_all()
    }
    pub fn down_stream_history(&self) -> Option<(u64, HashMap<usize, (u64, Vec<usize>)>)> {
        self.runtime.state.data_plane_stats.down_traffic_history()
    }
    pub fn up_stream_by_peer(&self) -> Option<(u64, HashMap<Ipv4Addr, u64>)> {
        self.runtime.state.data_plane_stats.up_peer_traffic_all()
    }
    pub fn down_stream_by_peer(&self) -> Option<(u64, HashMap<Ipv4Addr, u64>)> {
        self.runtime.state.data_plane_stats.down_peer_traffic_all()
    }
    pub fn up_rate_by_peer(&self, window_secs: usize) -> Option<HashMap<Ipv4Addr, u64>> {
        self.runtime
            .state
            .data_plane_stats
            .up_peer_traffic_rates(window_secs)
    }
    pub fn down_rate_by_peer(&self, window_secs: usize) -> Option<HashMap<Ipv4Addr, u64>> {
        self.runtime
            .state
            .data_plane_stats
            .down_peer_traffic_rates(window_secs)
    }
    pub fn up_active_speed_by_peer(&self) -> Option<HashMap<Ipv4Addr, u64>> {
        self.runtime.state.data_plane_stats.up_peer_active_speeds()
    }
    pub fn down_active_speed_by_peer(&self) -> Option<HashMap<Ipv4Addr, u64>> {
        self.runtime
            .state
            .data_plane_stats
            .down_peer_active_speeds()
    }
    pub fn up_stream_by_transport(&self) -> Option<(u64, HashMap<std::net::IpAddr, u64>)> {
        self.runtime
            .state
            .data_plane_stats
            .up_transport_traffic_all()
    }
    pub fn down_stream_by_transport(&self) -> Option<(u64, HashMap<std::net::IpAddr, u64>)> {
        self.runtime
            .state
            .data_plane_stats
            .down_transport_traffic_all()
    }
    pub fn up_rate_by_transport(
        &self,
        window_secs: usize,
    ) -> Option<HashMap<std::net::IpAddr, u64>> {
        self.runtime
            .state
            .data_plane_stats
            .up_transport_traffic_rates(window_secs)
    }
    pub fn down_rate_by_transport(
        &self,
        window_secs: usize,
    ) -> Option<HashMap<std::net::IpAddr, u64>> {
        self.runtime
            .state
            .data_plane_stats
            .down_transport_traffic_rates(window_secs)
    }
    pub fn up_active_speed_by_transport(&self) -> Option<HashMap<std::net::IpAddr, u64>> {
        self.runtime
            .state
            .data_plane_stats
            .up_transport_active_speeds()
    }
    pub fn down_active_speed_by_transport(&self) -> Option<HashMap<std::net::IpAddr, u64>> {
        self.runtime
            .state
            .data_plane_stats
            .down_transport_active_speeds()
    }
    pub fn logical_up_stream(&self) -> u64 {
        self.runtime.state.data_plane_stats.logical_up_total()
    }
    pub fn logical_down_stream(&self) -> u64 {
        self.runtime.state.data_plane_stats.logical_down_total()
    }
    pub fn gateway_up_stream(&self) -> u64 {
        self.runtime.state.data_plane_stats.gateway_up_total()
    }
    pub fn gateway_down_stream(&self) -> u64 {
        self.runtime.state.data_plane_stats.gateway_down_total()
    }
    pub fn gateway_up_rate(&self, window_secs: usize) -> u64 {
        self.runtime
            .state
            .data_plane_stats
            .gateway_up_rate(window_secs)
    }
    pub fn gateway_down_rate(&self, window_secs: usize) -> u64 {
        self.runtime
            .state
            .data_plane_stats
            .gateway_down_rate(window_secs)
    }
    pub fn gateway_up_active_speed(&self) -> u64 {
        self.runtime
            .state
            .data_plane_stats
            .gateway_up_active_speed()
    }
    pub fn gateway_down_active_speed(&self) -> u64 {
        self.runtime
            .state
            .data_plane_stats
            .gateway_down_active_speed()
    }
    pub fn transport_up_stream(&self) -> u64 {
        self.runtime
            .state
            .data_plane_stats
            .up_transport_traffic_all()
            .map(|(total, _)| total)
            .unwrap_or(0)
    }
    pub fn transport_down_stream(&self) -> u64 {
        self.runtime
            .state
            .data_plane_stats
            .down_transport_traffic_all()
            .map(|(total, _)| total)
            .unwrap_or(0)
    }
    pub fn suspend(&self) -> anyhow::Result<()> {
        self.runtime.suspend();
        Ok(())
    }
    pub fn resume(&self) -> anyhow::Result<()> {
        self.runtime.resume(&NullCallback)
    }
    pub fn is_suspended(&self) -> bool {
        self.runtime.is_suspended()
    }
    pub fn stop(&self) {
        self.stop_manager.stop()
    }
    pub fn is_stopped(&self) -> bool {
        self.stop_manager.is_stopped()
    }
    pub fn add_stop_listener<F>(&self, name: String, f: F) -> anyhow::Result<crate::util::Worker>
    where
        F: FnOnce() + Send + 'static,
    {
        self.stop_manager.add_listener(name, f)
    }
    pub fn wait(&self) {
        self.stop_manager.wait()
    }
    pub fn wait_timeout(&self, dur: Duration) -> bool {
        self.stop_manager.wait_timeout(dur)
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
}

impl Drop for Sdl {
    fn drop(&mut self) {
        self.stop();
    }
}

fn build_peer_route_view(
    current_device: CurrentDeviceInfo,
    global_channel_type: crate::data_plane::use_channel_type::UseChannelType,
    peers: &[PeerInfo],
    active_peers: &[Ipv4Addr],
    route_entries: Vec<(
        Ipv4Addr,
        Vec<RouteState>,
        Option<crate::data_plane::route_table::DirectRouteSelection>,
    )>,
    relay_lookup: impl Fn(
        &PeerInfo,
    ) -> Option<crate::data_plane::gateway_session::SelectedRelayEndpoint>,
) -> Vec<PeerRouteViewEntry> {
    let peer_map: HashMap<Ipv4Addr, &PeerInfo> =
        peers.iter().map(|peer| (peer.virtual_ip(), peer)).collect();
    let mut by_peer: HashMap<
        Ipv4Addr,
        (
            Vec<RouteState>,
            Option<crate::data_plane::route_table::DirectRouteSelection>,
        ),
    > = HashMap::with_capacity(route_entries.len() + active_peers.len());
    for (peer_ip, routes, selected) in route_entries {
        if current_device.is_control_vip(&peer_ip) {
            continue;
        }
        by_peer.insert(peer_ip, (routes, selected));
    }

    // Only authorized peers with existing routes OR active traffic qualify
    // for a synthesized gateway-relay row (§5).
    for &peer_ip in active_peers {
        if current_device.is_control_vip(&peer_ip)
            || current_device.is_gateway_vip(&peer_ip)
            || !peer_map.contains_key(&peer_ip)
        {
            continue;
        }
        by_peer.entry(peer_ip).or_insert_with(|| (Vec::new(), None));
    }

    let mut out = Vec::with_capacity(by_peer.len());
    for (peer_ip, (mut routes, selected_direct)) in by_peer {
        if peer_ip == current_device.virtual_gateway {
            for state in &mut routes {
                state.active = false;
                state.selection_reason = None;
            }
            out.push(PeerRouteViewEntry {
                peer_ip,
                routes,
                active_relay: None,
            });
            continue;
        }

        let peer_info = peer_map.get(&peer_ip).copied();
        let effective_channel = crate::data_plane::runtime::resolve_effective_channel_type(
            global_channel_type,
            peer_info.map(|p| p.preferred_channel_mode),
        );
        let decision = crate::data_plane::runtime::select_payload_path(
            false,
            effective_channel,
            selected_direct.map(|sel| sel.route),
        );
        let mut active_relay = None;
        match decision {
            Some(crate::data_plane::runtime::PayloadPath::P2pUdp(_)) => {}
            Some(crate::data_plane::runtime::PayloadPath::GatewayRelay) => {
                for state in &mut routes {
                    state.active = false;
                    state.selection_reason = None;
                }
                if let Some(peer) = peer_info {
                    if let Some(relay) = relay_lookup(peer) {
                        if let Some(existing) = routes.iter_mut().find(|r| {
                            r.kind == crate::data_plane::route_state::RouteKind::GatewayRelay
                                && r.endpoint == relay.endpoint
                        }) {
                            existing.active = true;
                            existing.selection_reason =
                                Some(crate::data_plane::route_state::SelectionReason::GatewayRelay);
                        } else {
                            active_relay = Some(relay);
                        }
                    }
                }
            }
            None => {
                for state in &mut routes {
                    state.active = false;
                    state.selection_reason = None;
                }
            }
        }

        out.push(PeerRouteViewEntry {
            peer_ip,
            routes,
            active_relay,
        });
    }
    out.sort_by_key(|entry| entry.peer_ip);
    out
}

fn is_peer_rendezvous_unreachable(
    control_online: bool,
    direct_path_count: usize,
    rendezvous_status: &str,
) -> bool {
    !control_online
        && direct_path_count == 0
        && matches!(
            rendezvous_status,
            "no_reachable_gateway" | "rendezvous_budget_exhausted"
        )
}

#[cfg(test)]
mod tests {
    use super::is_peer_rendezvous_unreachable;

    #[test]
    fn peer_rendezvous_unreachable_suppresses_online_for_both_no_gateway_and_budget_exhausted() {
        assert!(is_peer_rendezvous_unreachable(
            false,
            0,
            "no_reachable_gateway"
        ));
        assert!(is_peer_rendezvous_unreachable(
            false,
            0,
            "rendezvous_budget_exhausted"
        ));
        assert!(!is_peer_rendezvous_unreachable(false, 0, "discovering"));
        assert!(!is_peer_rendezvous_unreachable(false, 0, "ready"));
        assert!(!is_peer_rendezvous_unreachable(
            true,
            0,
            "rendezvous_budget_exhausted"
        ));
        assert!(!is_peer_rendezvous_unreachable(
            false,
            1,
            "no_reachable_gateway"
        ));
    }

    #[test]
    fn route_view_handles_relay_fallback_p2p_only_forced_relay_and_idle_member_filtering() {
        use super::build_peer_route_view;
        use crate::core::PeerInfo;
        use crate::data_plane::gateway_session::SelectedRelayEndpoint;
        use crate::data_plane::route::Route;
        use crate::data_plane::route_table::RouteTable;
        use crate::data_plane::use_channel_type::UseChannelType;
        use crate::handle::CurrentDeviceInfo;
        use crate::proto::message::ChannelMode;
        use crate::transport::{ConnectProtocol, TransportEndpoint};
        use std::net::Ipv4Addr;
        use std::time::{Duration, Instant};

        let gw_vip = Ipv4Addr::new(10, 26, 0, 1);
        let dev = CurrentDeviceInfo::new(
            Ipv4Addr::new(10, 26, 0, 99),
            Ipv4Addr::new(255, 255, 255, 0),
            gw_vip,
        );
        let stale = Duration::from_secs(30);
        let now = Instant::now();
        let sample_relay = SelectedRelayEndpoint {
            endpoint: TransportEndpoint::new(
                ConnectProtocol::UDP,
                "198.51.100.1:29901".parse().unwrap(),
            ),
            gateway_id: "gw-1".into(),
            channel_name: "udp".into(),
        };

        let mk_peer = |idx: u8, mode: ChannelMode| {
            PeerInfo::new(
                Ipv4Addr::new(10, 26, 0, idx),
                format!("peer-{idx}"),
                0,
                format!("dev-{idx}"),
                vec![idx; 32],
                vec![],
                mode,
                false,
                false,
                false,
            )
        };

        // 50 idle peers with no routes must NOT produce synthesized relay rows.
        let mut peers: Vec<PeerInfo> = (10u8..60u8)
            .map(|idx| mk_peer(idx, ChannelMode::CHANNEL_MODE_AUTO))
            .collect();
        peers.push(mk_peer(2, ChannelMode::CHANNEL_MODE_AUTO));
        peers.push(mk_peer(3, ChannelMode::CHANNEL_MODE_RELAY));

        let table = RouteTable::new(UseChannelType::Auto, false);
        table.activate_peer_at(&Ipv4Addr::new(10, 26, 0, 2), stale, now);
        table.add_route_at(
            Ipv4Addr::new(10, 26, 0, 3),
            Route::new(
                TransportEndpoint::new(ConnectProtocol::UDP, "192.168.1.3:29873".parse().unwrap()),
                1,
                5,
            ),
            now,
        );

        let view = build_peer_route_view(
            dev,
            table.use_channel_type(),
            &peers,
            &table.active_peers_at(stale, now),
            table.snapshot_route_states_at(gw_vip, stale, now),
            |_| Some(sample_relay.clone()),
        );
        assert_eq!(view.len(), 2);
        assert_eq!(view[0].peer_ip, Ipv4Addr::new(10, 26, 0, 2));
        assert!(view[0].routes.is_empty());
        assert_eq!(view[0].active_relay, Some(sample_relay.clone()));
        assert_eq!(view[1].peer_ip, Ipv4Addr::new(10, 26, 0, 3));
        assert_eq!(view[1].routes.len(), 1);
        assert!(!view[1].routes[0].active);
        assert_eq!(view[1].active_relay, Some(sample_relay.clone()));

        // Unavailable relay -> NO row marked Active.
        let view_none = build_peer_route_view(
            dev,
            table.use_channel_type(),
            &peers,
            &table.active_peers_at(stale, now),
            table.snapshot_route_states_at(gw_vip, stale, now),
            |_| None,
        );
        for entry in &view_none {
            assert!(entry.active_relay.is_none());
            assert!(entry.routes.iter().all(|r| !r.active));
        }

        // Direct-only mode without direct route -> NO Active row.
        let p2p_table = RouteTable::new(UseChannelType::P2p, false);
        p2p_table.activate_peer_at(&Ipv4Addr::new(10, 26, 0, 2), stale, now);
        let view_p2p = build_peer_route_view(
            dev,
            p2p_table.use_channel_type(),
            &peers,
            &p2p_table.active_peers_at(stale, now),
            p2p_table.snapshot_route_states_at(gw_vip, stale, now),
            |_| Some(sample_relay.clone()),
        );
        assert_eq!(view_p2p.len(), 1);
        assert!(view_p2p[0].active_relay.is_none());
        assert!(view_p2p[0].routes.is_empty());
    }
}
