use sdl::core::Sdl;
use sdl::data_plane::gateway_session::{GatewayErrorKind, GatewaySessionSummary};
use sdl::data_plane::route::Route;
use sdl::data_plane::route_state::RouteKind;
use sdl::data_plane::use_channel_type::UseChannelType;
use sdl::transport::ConnectProtocol;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::command::entity::{
    DeviceItem, GatewayItem, Info, PeerTrafficItem, RouteItem, TrafficSummary, TransportTrafficItem,
};

pub mod client;
pub mod entity;
pub(crate) mod ipc;
pub mod server;
pub mod service_state;

fn gateway_grant_state_label(summary: &GatewaySessionSummary) -> String {
    if !summary.configured {
        "not-configured".to_string()
    } else {
        summary.grant_state.as_str().to_string()
    }
}

fn gateway_status_label(summary: &GatewaySessionSummary) -> &'static str {
    if !summary.configured {
        return "not-configured";
    }
    if !summary.authenticated
        && summary.last_gateway_error_kind == Some(GatewayErrorKind::AuthRejected)
    {
        return "auth-rejected";
    }
    if !summary.authenticated
        && summary.last_gateway_error_kind == Some(GatewayErrorKind::ConnectTimeout)
    {
        return "unreachable";
    }
    if summary.reauth_required {
        return "reauth-required";
    }
    if summary.authenticated {
        if summary.active {
            return "connected";
        }
        return "standby";
    }
    if summary.consecutive_send_failures > 0 {
        return "reconnecting";
    }
    "connecting"
}

fn gateway_auth_rejection_summary(
    summaries: &[GatewaySessionSummary],
) -> (u32, u32, Option<String>) {
    let configured_gateway_count = summaries
        .iter()
        .filter(|summary| summary.configured)
        .count() as u32;
    let rejected_gateways: Vec<&GatewaySessionSummary> = summaries
        .iter()
        .filter(|summary| {
            !summary.authenticated
                && summary.last_gateway_error_kind == Some(GatewayErrorKind::AuthRejected)
        })
        .collect();
    let gateway_auth_rejected_count = rejected_gateways.len() as u32;
    let detail = if gateway_auth_rejected_count == 0 {
        None
    } else {
        let reasons: BTreeSet<&str> = rejected_gateways
            .iter()
            .filter_map(|summary| summary.last_gateway_error.as_deref())
            .collect();
        let reasons = reasons.into_iter().collect::<Vec<_>>().join(", ");
        if gateway_auth_rejected_count == configured_gateway_count {
            Some(format!(
                "all {configured_gateway_count} configured gateways rejected authentication: {reasons}; run `sdl gateway` for details"
            ))
        } else {
            Some(format!(
                "{gateway_auth_rejected_count} of {configured_gateway_count} configured gateways rejected authentication: {reasons}; run `sdl gateway` for details"
            ))
        }
    };
    (
        configured_gateway_count,
        gateway_auth_rejected_count,
        detail,
    )
}

fn data_plane_status(
    gateway_summary: &GatewaySessionSummary,
    configured_gateway_count: u32,
    gateway_auth_rejected_count: u32,
    has_p2p_route: bool,
) -> &'static str {
    // A direct route cannot provide the initial recovery path: it must first
    // fall back to a gateway while its P2P liveness is re-established.  Do not
    // let a stale P2P route hide the fact that every configured gateway has
    // rejected this client.
    if configured_gateway_count > 0 && gateway_auth_rejected_count == configured_gateway_count {
        return "gateway-auth-rejected";
    }
    if gateway_summary.authenticated {
        if gateway_summary.relay_health
            == sdl::data_plane::gateway_session::GatewayRelayHealth::Unreachable
        {
            return "gateway-unreachable";
        }
        return "gateway-available";
    }
    if gateway_summary.configured && gateway_summary.last_gateway_error_kind.is_some() {
        return "gateway-unavailable";
    }
    if has_p2p_route {
        return "p2p-available";
    }
    "limited"
}

const TRAFFIC_RATE_WINDOW_SECS: usize = 5;

pub fn command_route(vnt: &Sdl) -> Vec<RouteItem> {
    let route_entries = vnt.route_view_snapshot();
    let current_device = vnt.current_device();
    let server_addr = vnt.config().server_address_str.clone();
    let gateway_summary = vnt.gateway_session_summary();
    let peer_names: std::collections::HashMap<Ipv4Addr, String> = vnt
        .device_list()
        .into_iter()
        .map(|peer| (peer.virtual_ip(), peer.name().to_string()))
        .collect();
    let mut route_list = Vec::with_capacity(route_entries.len());
    let mut has_gateway_route = false;
    for entry in route_entries {
        let destination = entry.peer_ip;
        if current_device.is_control_vip(&destination) {
            continue;
        }
        let is_gateway_row = destination == current_device.virtual_gateway;
        if is_gateway_row {
            has_gateway_route = true;
        }
        for route in entry.routes {
            let next_hop = vnt
                .peer_for_endpoint(&route.endpoint)
                .map_or(String::new(), |v| v.to_string());
            let metric = route.metric.to_string();
            let rt = if is_gateway_row {
                gateway_probe_rt(&gateway_summary)
            } else if route.rt < 0 {
                "".to_string()
            } else {
                route.rt.to_string()
            };
            let interface = match route.kind {
                RouteKind::GatewayRelay => gateway_relay_interface(
                    &gateway_summary,
                    route.endpoint.protocol,
                    route.endpoint.addr,
                    &server_addr,
                ),
                RouteKind::P2p | RouteKind::Relay => {
                    route_interface(route.endpoint.protocol, route.endpoint.addr, &server_addr)
                }
            };

            let item = RouteItem {
                name: route_name(destination, current_device.virtual_gateway, &peer_names),
                destination: destination.to_string(),
                next_hop,
                metric,
                rt,
                interface,
                path_class: Some(route.path_class.as_str().to_string()),
                active: if is_gateway_row {
                    None
                } else {
                    Some(route.active)
                },
                rtt_last_us: if is_gateway_row {
                    None
                } else {
                    route.rtt_last_us
                },
                srtt_us: if is_gateway_row {
                    None
                } else {
                    route.srtt_us
                },
                sample_age_ms: if is_gateway_row {
                    None
                } else {
                    route.sample_age_ms
                },
                selection_reason: if is_gateway_row {
                    None
                } else {
                    route
                        .selection_reason
                        .map(|reason| reason.as_str().to_string())
                },
            };
            route_list.push(item);
        }
        if let Some(relay) = entry.active_relay {
            let channel = if relay.channel_name.is_empty() {
                match relay.endpoint.protocol {
                    ConnectProtocol::UDP => "udp".to_string(),
                    ConnectProtocol::TCP => "tcp".to_string(),
                    ConnectProtocol::QUIC => "quic".to_string(),
                    ConnectProtocol::WS => "ws".to_string(),
                    ConnectProtocol::WSS => "wss".to_string(),
                }
            } else {
                relay.channel_name
            };
            route_list.push(RouteItem {
                name: route_name(destination, current_device.virtual_gateway, &peer_names),
                destination: destination.to_string(),
                next_hop: current_device.virtual_gateway.to_string(),
                metric: "2".to_string(),
                rt: "-".to_string(),
                interface: format!("{}@{}", channel, relay.endpoint.addr),
                path_class: Some("gateway-relay".to_string()),
                active: Some(true),
                rtt_last_us: None,
                srtt_us: None,
                sample_age_ms: None,
                selection_reason: Some("gateway_relay".to_string()),
            });
        }
    }
    if !has_gateway_route
        && gateway_summary.configured
        && !current_device.virtual_gateway.is_unspecified()
    {
        route_list.push(build_gateway_route_item(
            current_device.virtual_gateway,
            &gateway_summary,
            &peer_names,
            &server_addr,
        ));
    }
    route_list
}

fn build_gateway_route_item(
    gateway_vip: Ipv4Addr,
    gateway_summary: &GatewaySessionSummary,
    peer_names: &std::collections::HashMap<Ipv4Addr, String>,
    server_addr: &str,
) -> RouteItem {
    let fallback_addr = gateway_summary
        .endpoint
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    RouteItem {
        name: route_name(gateway_vip, gateway_vip, peer_names),
        destination: gateway_vip.to_string(),
        next_hop: String::new(),
        metric: "2".to_string(),
        rt: gateway_probe_rt(gateway_summary),
        interface: gateway_relay_interface(
            gateway_summary,
            ConnectProtocol::QUIC,
            fallback_addr,
            server_addr,
        ),
        path_class: Some("gateway-relay".to_string()),
        active: None,
        rtt_last_us: None,
        srtt_us: None,
        sample_age_ms: None,
        selection_reason: None,
    }
}

fn route_name(
    destination: Ipv4Addr,
    gateway_vip: Ipv4Addr,
    peer_names: &std::collections::HashMap<Ipv4Addr, String>,
) -> String {
    if destination == gateway_vip {
        return "gateway".to_string();
    }
    peer_names.get(&destination).cloned().unwrap_or_default()
}

fn gateway_probe_rt(summary: &GatewaySessionSummary) -> String {
    summary
        .last_probe_rtt_ms
        .map_or_else(String::new, |rt| rt.to_string())
}

fn route_interface(
    protocol: ConnectProtocol,
    addr: std::net::SocketAddr,
    server_addr: &str,
) -> String {
    match protocol {
        ConnectProtocol::UDP => addr.to_string(),
        ConnectProtocol::TCP => format!("tcp@{}", addr),
        ConnectProtocol::QUIC => format!("quic@{}", addr),
        ConnectProtocol::WS | ConnectProtocol::WSS => server_addr.to_string(),
    }
}

fn gateway_relay_interface(
    gateway_summary: &GatewaySessionSummary,
    fallback_protocol: ConnectProtocol,
    fallback_addr: std::net::SocketAddr,
    server_addr: &str,
) -> String {
    if let Some(endpoint) = gateway_summary.endpoint {
        let channel = if gateway_summary.channel_name.is_empty() {
            match fallback_protocol {
                ConnectProtocol::UDP => "udp".to_string(),
                ConnectProtocol::TCP => "tcp".to_string(),
                ConnectProtocol::QUIC => "quic".to_string(),
                ConnectProtocol::WS => "ws".to_string(),
                ConnectProtocol::WSS => "wss".to_string(),
            }
        } else {
            gateway_summary.channel_name.clone()
        };
        return format!("{}@{}", channel, endpoint);
    }
    route_interface(fallback_protocol, fallback_addr, server_addr)
}

pub fn command_list(sdl: &Sdl) -> Vec<DeviceItem> {
    let info = sdl.current_device();
    let device_list = sdl.device_list();
    let up_rates = sdl
        .up_rate_by_peer(TRAFFIC_RATE_WINDOW_SECS)
        .unwrap_or_default();
    let down_rates = sdl
        .down_rate_by_peer(TRAFFIC_RATE_WINDOW_SECS)
        .unwrap_or_default();
    let up_connection_speeds = sdl.up_active_speed_by_peer().unwrap_or_default();
    let down_connection_speeds = sdl.down_active_speed_by_peer().unwrap_or_default();
    let mut list = Vec::new();
    for peer in device_list {
        let name = peer.name().to_string();
        let peer_virtual_ip = peer.virtual_ip();
        let virtual_ip = peer_virtual_ip.to_string();
        let (nat_type, public_ips, local_ip, ipv6) =
            if let Some(nat_info) = sdl.peer_nat_info(&peer_virtual_ip) {
                let nat_type = format!("{:?}", nat_info.nat_type);
                let public_ips: Vec<String> =
                    nat_info.public_ips.iter().map(|v| v.to_string()).collect();
                let public_ips = public_ips.join(",");
                let local_ip = nat_info
                    .local_ipv4()
                    .map(|v| v.to_string())
                    .unwrap_or("None".to_string());
                let ipv6 = nat_info
                    .ipv6()
                    .map(|v| v.to_string())
                    .unwrap_or("None".to_string());
                (nat_type, public_ips, local_ip, ipv6)
            } else {
                (
                    "".to_string(),
                    "".to_string(),
                    "".to_string(),
                    "".to_string(),
                )
            };
        let route = sdl.route(&peer_virtual_ip);
        let peer_active = sdl.is_peer_active(&peer_virtual_ip);
        let next_hop_is_gateway = route
            .as_ref()
            .and_then(|route| sdl.peer_for_endpoint(&route.endpoint))
            .is_some_and(|next_hop| info.is_gateway_vip(&next_hop));
        let last_path = route_path_label(route.as_ref(), next_hop_is_gateway).unwrap_or_default();
        let (nat_traversal_type, rt) = device_path_label(route, next_hop_is_gateway, peer_active);
        let status = if sdl.is_manifest_authority_enabled() {
            sdl.peer_local_reachability_status(peer_virtual_ip)
                .as_str()
                .to_string()
        } else if sdl.peer_rendezvous_unreachable(peer_virtual_ip) {
            "Unknown".to_string()
        } else {
            format!("{:?}", peer.status())
        };
        let relay_health = sdl.peer_relay_health_summary(peer_virtual_ip);
        let item = DeviceItem {
            name,
            virtual_ip,
            nat_type,
            public_ips,
            local_ip,
            ipv6,
            nat_traversal_type,
            last_path,
            rendezvous_status: sdl.peer_rendezvous_status(peer_virtual_ip).to_string(),
            rt,
            up_rate: up_rates.get(&peer_virtual_ip).copied().unwrap_or_default(),
            down_rate: down_rates
                .get(&peer_virtual_ip)
                .copied()
                .unwrap_or_default(),
            up_connection_speed: up_connection_speeds
                .get(&peer_virtual_ip)
                .copied()
                .unwrap_or_default(),
            down_connection_speed: down_connection_speeds
                .get(&peer_virtual_ip)
                .copied()
                .unwrap_or_default(),
            last_relay_receive_unix_ms: relay_health.last_relay_receive_unix_ms,
            last_relay_probe_unix_ms: relay_health.last_probe_unix_ms,
            relay_probe_failures: relay_health.consecutive_probe_failures,
            status,
        };
        list.push(item);
    }
    list
}

fn device_path_label(
    route: Option<Route>,
    next_hop_is_gateway: bool,
    peer_active: bool,
) -> (String, String) {
    if !peer_active {
        return ("idle".to_string(), String::new());
    }
    let Some(route) = route else {
        // Gateway relay remains an on-demand fallback. Without a peer-specific
        // route, it becomes active only after the first payload uses that path.
        return ("gateway-relay".to_string(), String::new());
    };
    let path = route_path_label(Some(&route), next_hop_is_gateway)
        .expect("a supplied route always has a path label");
    let rt = (route.rt >= 0)
        .then(|| route.rt.to_string())
        .unwrap_or_default();
    (path, rt)
}

fn route_path_label(route: Option<&Route>, next_hop_is_gateway: bool) -> Option<String> {
    route.map(|route| {
        if route.is_p2p() {
            if route.is_udp() {
                "udp-p2p".to_string()
            } else {
                format!("{}-p2p", route.protocol_name())
            }
        } else if next_hop_is_gateway {
            "gateway-relay".to_string()
        } else {
            "client-relay".to_string()
        }
    })
}

pub fn command_info(sdl: &Sdl) -> Info {
    command_info_from_state(sdl, service_state::read_service_state().unwrap_or_default())
}

pub(crate) fn command_info_from_state(
    sdl: &Sdl,
    service_state: service_state::LocalServiceState,
) -> Info {
    let config = sdl.config();
    let current_device = sdl.current_device();
    let gateway_summary = sdl.gateway_session_summary();
    let gateway_summaries = sdl.gateway_session_summaries();
    let (configured_gateway_count, gateway_auth_rejected_count, gateway_auth_status_detail) =
        gateway_auth_rejection_summary(&gateway_summaries);
    let nat_info = sdl.nat_info();
    let name = config.name.clone();
    let runtime_name = sdl.name().to_string();
    let restart_required = runtime_name != name;
    let virtual_ip = current_device.virtual_ip().to_string();
    let virtual_gateway = current_device.virtual_gateway().to_string();
    let virtual_netmask = current_device.virtual_netmask.to_string();
    let gateway_session_status = if gateway_auth_rejected_count > 0
        && gateway_auth_rejected_count == configured_gateway_count
    {
        "auth-rejected".to_string()
    } else {
        gateway_status_label(&gateway_summary).to_string()
    };
    let gateway_endpoint = gateway_summary
        .endpoint
        .map(|endpoint| endpoint.to_string())
        .unwrap_or_default();
    let gateway_channel = if gateway_summary.configured {
        gateway_summary.channel_name.clone()
    } else {
        String::new()
    };
    let gateway_grant_state = gateway_grant_state_label(&gateway_summary);
    let connect_status = format!("{:?}", sdl.connection_status());
    let has_p2p_route = sdl
        .route_states()
        .into_iter()
        .any(|(_, routes)| routes.into_iter().any(|route| route.kind == RouteKind::P2p));
    let data_plane_status = data_plane_status(
        &gateway_summary,
        configured_gateway_count,
        gateway_auth_rejected_count,
        has_p2p_route,
    )
    .to_string();
    let channel_policy = match sdl.use_channel_type() {
        UseChannelType::Relay => "relay".to_string(),
        UseChannelType::P2p => "p2p".to_string(),
        UseChannelType::Auto => "auto".to_string(),
    };
    let (auth_status, auth_detail) = describe_auth_state(&service_state);
    let nat_type = format!("{:?}", nat_info.nat_type);
    let mut public_udp_endpoints = Vec::new();
    for endpoint in &nat_info.public_udp_endpoints {
        let endpoint = endpoint.to_string();
        if !public_udp_endpoints.contains(&endpoint) {
            public_udp_endpoints.push(endpoint);
        }
    }
    let public_ips: Vec<String> = nat_info.public_ips.iter().map(|v| v.to_string()).collect();
    let public_ips = public_ips.join(",");
    let local_addr = nat_info
        .local_ipv4()
        .map(|v| v.to_string())
        .unwrap_or("None".to_string());
    let ipv6_addr = nat_info
        .ipv6()
        .map(|v| v.to_string())
        .unwrap_or("None".to_string());
    #[cfg(feature = "port_mapping")]
    let port_mapping_list = sdl.config().port_mapping_list.clone();
    #[cfg(not(feature = "port_mapping"))]
    let port_mapping_list = vec![];
    let udp_listen_addr = nat_info
        .local_udp_ports
        .iter()
        .map(|port| format!("0.0.0.0:{}", port))
        .collect();
    let sync_status = sdl.control_sync_status_snapshot();
    let sync_stats = Some(sdl.manifest_sync_stats_snapshot().to_json_value());
    let clock_diag = sdl.clock_diagnostics_snapshot();
    let earliest_source = sync_status
        .earliest_hard_deadline_source
        .map(|s| s.as_str().to_string());
    let earliest_impact = sync_status
        .earliest_hard_deadline_impact
        .map(|s| s.as_str().to_string());
    let upgrade_required_detail = sdl.upgrade_required_status();
    let upgrade_required = Some(upgrade_required_detail.is_some());
    Info {
        control_traffic: Some(sdl.control_traffic_snapshot()),
        manifest_shadow: sdl.manifest_shadow_snapshot(),
        control_sync_mode: Some(sync_status.control_sync_mode.to_string()),
        control_connection_state: Some(sync_status.control_connection_state.to_string()),
        last_control_sync_unix_ms: Some(sync_status.last_control_sync_unix_ms),
        next_control_sync_unix_ms: Some(sync_status.next_control_sync_unix_ms),
        control_checkins_total: Some(sync_status.control_checkins_total),
        control_connected_ms_total: Some(sync_status.control_connected_ms_total),
        manifest_expires_at_unix_ms: Some(sync_status.manifest_expires_at_unix_ms),
        member_authorized_until_unix_ms: Some(sync_status.member_authorized_until_unix_ms),
        earliest_gateway_ticket_hard_expire_unix_ms: Some(
            sync_status.earliest_gateway_ticket_hard_expire_unix_ms,
        ),
        earliest_hard_deadline_unix_ms: Some(sync_status.earliest_hard_deadline_unix_ms),
        earliest_hard_deadline_source: earliest_source,
        earliest_hard_deadline_impact: earliest_impact,
        manifest_sync_stats: sync_stats,
        clock_status: Some(clock_diag.status.as_str().to_string()),
        clock_offset_ms: Some(clock_diag.offset_ms),
        clock_source: Some(clock_diag.source.as_str().to_string()),
        clock_anchor_age_secs: clock_diag.anchor_age_secs,
        upgrade_required,
        upgrade_required_detail,
        name,
        runtime_name,
        runtime_status: runtime_status_label(&service_state),
        restart_required,
        device_id: config.device_id.clone(),
        virtual_ip,
        virtual_gateway,
        virtual_netmask,
        gateway_session_status,
        gateway_grant_state,
        gateway_endpoint,
        gateway_channel,
        gateway_relay_health: gateway_summary.relay_health.as_str().to_string(),
        gateway_last_probe_rtt_ms: gateway_summary.last_probe_rtt_ms,
        gateway_probe_failures: gateway_summary.consecutive_probe_failures,
        gateway_relay_send_failures: gateway_summary.relay_send_failures_total,
        gateway_last_error: gateway_summary.last_gateway_error.clone(),
        gateway_last_error_kind: gateway_summary
            .last_gateway_error_kind
            .map(GatewayErrorKind::as_str)
            .map(str::to_string),
        gateway_last_error_at_unix_ms: gateway_summary.last_gateway_error_unix_ms,
        gateway_error_count: gateway_summary.consecutive_gateway_errors,
        gateway_auth_rejected_count,
        gateway_configured_count: configured_gateway_count,
        gateway_auth_status_detail,
        connect_status,
        data_plane_status,
        auth_pending: service_state.auth_pending,
        auth_status,
        auth_detail,
        channel_policy,
        last_error: service_state.last_error,
        nat_type,
        public_udp_endpoints,
        public_ips,
        local_addr,
        ipv6_addr,
        port_mapping_list,
        udp_listen_addr,
    }
}

pub(crate) fn runtime_status_label(service_state: &service_state::LocalServiceState) -> String {
    if service_state.runtime_starting {
        "starting".to_string()
    } else if service_state.runtime_running {
        if service_state.runtime_suspended {
            "suspended".to_string()
        } else {
            "running".to_string()
        }
    } else {
        "stopped".to_string()
    }
}

pub(crate) fn describe_auth_state(
    service_state: &service_state::LocalServiceState,
) -> (String, Option<String>) {
    let authenticated_identity = match (
        service_state.authenticated_user_id.as_deref(),
        service_state.authenticated_group.as_deref(),
    ) {
        (Some(user_id), Some(group)) => {
            Some(format!("last authenticated as {} in {}", user_id, group))
        }
        (Some(user_id), None) => Some(format!("last authenticated as {}", user_id)),
        _ => None,
    };
    if service_state.auth_pending {
        let auth_message = service_state.auth_message.clone();
        let status = auth_message
            .as_deref()
            .map(classify_auth_status)
            .unwrap_or("auth-required")
            .to_string();
        let detail = match (auth_message, authenticated_identity) {
            (Some(message), Some(identity)) => Some(format!("{message}; {identity}")),
            (Some(message), None) => Some(message),
            (None, Some(identity)) => Some(identity),
            (None, None) => None,
        };
        return (status, detail);
    }
    if let Some(identity) = authenticated_identity {
        return ("authenticated".to_string(), Some(identity));
    }
    ("unknown".to_string(), None)
}

fn classify_auth_status(message: &str) -> &'static str {
    let message = message.to_ascii_lowercase();
    if message.contains("auth_expired") || message.contains("reauth_required") {
        "reauth-required"
    } else if message.contains("auth check failed")
        || message.contains("not_auth")
        || message.contains("device_key_mismatch")
    {
        "auth-required"
    } else {
        "auth-pending"
    }
}

pub fn command_gateway(sdl: &Sdl) -> Vec<GatewayItem> {
    let transport_up_rates = sdl
        .up_rate_by_transport(TRAFFIC_RATE_WINDOW_SECS)
        .unwrap_or_default();
    let transport_down_rates = sdl
        .down_rate_by_transport(TRAFFIC_RATE_WINDOW_SECS)
        .unwrap_or_default();
    let transport_up_connection_speeds = sdl.up_active_speed_by_transport().unwrap_or_default();
    let transport_down_connection_speeds = sdl.down_active_speed_by_transport().unwrap_or_default();
    sdl.gateway_session_summaries()
        .into_iter()
        .enumerate()
        .map(|(index, summary)| {
            let grant_state = gateway_grant_state_label(&summary);
            let status = gateway_status_label(&summary).to_string();
            let (up_rate, down_rate, up_connection_speed, down_connection_speed) = summary
                .endpoint
                .map(|endpoint| {
                    (
                        transport_up_rates
                            .get(&endpoint.ip())
                            .copied()
                            .unwrap_or_default(),
                        transport_down_rates
                            .get(&endpoint.ip())
                            .copied()
                            .unwrap_or_default(),
                        transport_up_connection_speeds
                            .get(&endpoint.ip())
                            .copied()
                            .unwrap_or_default(),
                        transport_down_connection_speeds
                            .get(&endpoint.ip())
                            .copied()
                            .unwrap_or_default(),
                    )
                })
                .unwrap_or_else(|| {
                    if summary.active {
                        (
                            sdl.gateway_up_rate(TRAFFIC_RATE_WINDOW_SECS),
                            sdl.gateway_down_rate(TRAFFIC_RATE_WINDOW_SECS),
                            sdl.gateway_up_active_speed(),
                            sdl.gateway_down_active_speed(),
                        )
                    } else {
                        (0, 0, 0, 0)
                    }
                });
            GatewayItem {
                gateway_id: if summary.gateway_id.is_empty() {
                    format!("gateway-{}", index + 1)
                } else {
                    summary.gateway_id
                },
                endpoint: summary
                    .endpoint
                    .map(|endpoint| endpoint.to_string())
                    .unwrap_or_default(),
                channel: summary.channel_name,
                status,
                grant_state,
                relay_health: summary.relay_health.as_str().to_string(),
                last_probe_rtt_ms: summary.last_probe_rtt_ms,
                probe_failures: summary.consecutive_probe_failures,
                relay_send_failures: summary.relay_send_failures_total,
                last_error: summary.last_gateway_error,
                last_error_kind: summary
                    .last_gateway_error_kind
                    .map(GatewayErrorKind::as_str)
                    .map(str::to_string),
                last_error_at_unix_ms: summary.last_gateway_error_unix_ms,
                error_count: summary.consecutive_gateway_errors,
                rt_ms: summary.rt_ms.map(|rt| rt.to_string()).unwrap_or_default(),
                up_rate,
                down_rate,
                up_connection_speed,
                down_connection_speed,
                active: summary.active,
            }
        })
        .collect()
}

pub fn command_traffic(sdl: &Sdl) -> TrafficSummary {
    let disable_stats = !sdl.config().enable_traffic;
    if disable_stats {
        return TrafficSummary {
            disable_stats: true,
            ..Default::default()
        };
    }
    let gateway_vip = sdl.current_device().virtual_gateway;
    let gateway_summary = sdl.gateway_session_summary();
    let devices = sdl.device_list();
    let device_names: HashMap<Ipv4Addr, String> = devices
        .iter()
        .map(|device| (device.virtual_ip(), device.name().to_string()))
        .collect();
    let device_statuses: HashMap<Ipv4Addr, String> = devices
        .iter()
        .map(|device| (device.virtual_ip(), format!("{:?}", device.status())))
        .collect();
    let peer_up_total = sdl.logical_up_stream();
    let peer_down_total = sdl.logical_down_stream();
    let (_, up_map) = sdl.up_stream_by_peer().unwrap_or_default();
    let (_, down_map) = sdl.down_stream_by_peer().unwrap_or_default();
    let up_rates = sdl
        .up_rate_by_peer(TRAFFIC_RATE_WINDOW_SECS)
        .unwrap_or_default();
    let down_rates = sdl
        .down_rate_by_peer(TRAFFIC_RATE_WINDOW_SECS)
        .unwrap_or_default();
    let mut vips = BTreeSet::new();
    vips.extend(
        device_names
            .keys()
            .copied()
            .filter(|vip| *vip != gateway_vip),
    );
    vips.extend(up_map.keys().copied());
    vips.extend(down_map.keys().copied());
    let mut peer_items: Vec<PeerTrafficItem> = vips
        .into_iter()
        .map(|vip| PeerTrafficItem {
            name: device_names.get(&vip).cloned().unwrap_or_default(),
            virtual_ip: vip.to_string(),
            status: device_statuses
                .get(&vip)
                .cloned()
                .unwrap_or_else(|| "Unknown".to_string()),
            up_total: up_map.get(&vip).copied().unwrap_or_default(),
            down_total: down_map.get(&vip).copied().unwrap_or_default(),
            up_rate: up_rates.get(&vip).copied().unwrap_or_default(),
            down_rate: down_rates.get(&vip).copied().unwrap_or_default(),
        })
        .collect();
    if !gateway_vip.is_unspecified() || gateway_summary.configured {
        peer_items.push(PeerTrafficItem {
            name: "gateways".to_string(),
            virtual_ip: gateway_vip.to_string(),
            status: if !gateway_summary.configured {
                "not-configured".to_string()
            } else if gateway_summary.authenticated {
                "connected".to_string()
            } else {
                "disconnected".to_string()
            },
            up_total: sdl.gateway_up_stream(),
            down_total: sdl.gateway_down_stream(),
            up_rate: sdl.gateway_up_rate(TRAFFIC_RATE_WINDOW_SECS),
            down_rate: sdl.gateway_down_rate(TRAFFIC_RATE_WINDOW_SECS),
        });
    }
    let transport_up_total = sdl.transport_up_stream();
    let transport_down_total = sdl.transport_down_stream();
    let (_, transport_up_map) = sdl.up_stream_by_transport().unwrap_or_default();
    let (_, transport_down_map) = sdl.down_stream_by_transport().unwrap_or_default();
    let transport_up_rates = sdl
        .up_rate_by_transport(TRAFFIC_RATE_WINDOW_SECS)
        .unwrap_or_default();
    let transport_down_rates = sdl
        .down_rate_by_transport(TRAFFIC_RATE_WINDOW_SECS)
        .unwrap_or_default();
    let mut transport_ips = BTreeSet::<IpAddr>::new();
    transport_ips.extend(transport_up_map.keys().copied());
    transport_ips.extend(transport_down_map.keys().copied());
    let transport_items = transport_ips
        .into_iter()
        .map(|remote_ip| TransportTrafficItem {
            remote_ip: remote_ip.to_string(),
            up_total: transport_up_map
                .get(&remote_ip)
                .copied()
                .unwrap_or_default(),
            down_total: transport_down_map
                .get(&remote_ip)
                .copied()
                .unwrap_or_default(),
            up_rate: transport_up_rates
                .get(&remote_ip)
                .copied()
                .unwrap_or_default(),
            down_rate: transport_down_rates
                .get(&remote_ip)
                .copied()
                .unwrap_or_default(),
        })
        .collect();
    TrafficSummary {
        disable_stats,
        peer_up_total,
        peer_down_total,
        peer_items,
        transport_up_total,
        transport_down_total,
        transport_items,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        data_plane_status, device_path_label, gateway_auth_rejection_summary, gateway_probe_rt,
        gateway_status_label, route_name, route_path_label, GatewayErrorKind,
        GatewaySessionSummary,
    };
    use sdl::data_plane::route::Route;
    use sdl::transport::{ConnectProtocol, TransportEndpoint};
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    #[test]
    fn gateway_status_reports_auth_rejection_before_reconnect_state() {
        let summary = GatewaySessionSummary {
            configured: true,
            last_gateway_error: Some("ticket_client_clock_skew".to_string()),
            last_gateway_error_kind: Some(GatewayErrorKind::AuthRejected),
            consecutive_send_failures: 2,
            ..Default::default()
        };
        assert_eq!(gateway_status_label(&summary), "auth-rejected");
    }

    #[test]
    fn gateway_status_reports_unanswered_connection_timeout() {
        let summary = GatewaySessionSummary {
            configured: true,
            last_gateway_error_kind: Some(GatewayErrorKind::ConnectTimeout),
            ..Default::default()
        };
        assert_eq!(gateway_status_label(&summary), "unreachable");
    }

    #[test]
    fn gateway_status_summarizes_all_authentication_rejections() {
        let rejected = GatewaySessionSummary {
            configured: true,
            last_gateway_error: Some("ticket_client_clock_skew".to_string()),
            last_gateway_error_kind: Some(GatewayErrorKind::AuthRejected),
            ..Default::default()
        };
        let (configured, rejected_count, detail) =
            gateway_auth_rejection_summary(&[rejected.clone(), rejected]);
        assert_eq!((configured, rejected_count), (2, 2));
        assert_eq!(
            detail.as_deref(),
            Some(
                "all 2 configured gateways rejected authentication: ticket_client_clock_skew; run `sdl gateway` for details"
            )
        );
    }

    #[test]
    fn all_gateway_auth_rejections_override_a_stale_p2p_route() {
        let summary = GatewaySessionSummary {
            configured: true,
            last_gateway_error_kind: Some(GatewayErrorKind::AuthRejected),
            ..Default::default()
        };
        assert_eq!(
            data_plane_status(&summary, 2, 2, true),
            "gateway-auth-rejected"
        );
    }

    #[test]
    fn gateway_connection_failure_overrides_a_stale_p2p_route() {
        let summary = GatewaySessionSummary {
            configured: true,
            last_gateway_error_kind: Some(GatewayErrorKind::ConnectTimeout),
            ..Default::default()
        };
        assert_eq!(
            data_plane_status(&summary, 1, 0, true),
            "gateway-unavailable"
        );
    }

    #[test]
    fn gateway_route_uses_only_gateway_probe_rtt() {
        let mut summary = GatewaySessionSummary::default();
        assert_eq!(gateway_probe_rt(&summary), "");
        summary.last_probe_rtt_ms = Some(85);
        assert_eq!(gateway_probe_rt(&summary), "85");
    }

    #[test]
    fn route_name_prefers_peer_and_special_labels() {
        let mut peer_names = HashMap::new();
        peer_names.insert(Ipv4Addr::new(10, 26, 0, 3), "aliyun-hk".to_string());
        assert_eq!(
            route_name(
                Ipv4Addr::new(10, 26, 0, 1),
                Ipv4Addr::new(10, 26, 0, 1),
                &peer_names
            ),
            "gateway"
        );
        assert_eq!(
            route_name(
                Ipv4Addr::new(10, 26, 0, 3),
                Ipv4Addr::new(10, 26, 0, 1),
                &peer_names
            ),
            "aliyun-hk"
        );
    }

    #[test]
    fn device_path_label_marks_missing_peer_route_idle() {
        assert_eq!(
            device_path_label(None, false, false),
            ("idle".to_string(), String::new())
        );
    }

    #[test]
    fn device_path_label_reports_active_route_less_peer_as_gateway_relay() {
        assert_eq!(
            device_path_label(None, false, true),
            ("gateway-relay".to_string(), String::new())
        );
    }

    #[test]
    fn device_path_label_describes_known_routes() {
        let p2p = Route::new(
            TransportEndpoint::new(
                ConnectProtocol::UDP,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3000)),
            ),
            1,
            12,
        );
        assert_eq!(
            device_path_label(Some(p2p), false, true),
            ("udp-p2p".to_string(), "12".to_string())
        );

        let relay = Route::new(
            TransportEndpoint::new(
                ConnectProtocol::UDP,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3001)),
            ),
            2,
            -1,
        );
        assert_eq!(
            device_path_label(Some(relay), true, true),
            ("gateway-relay".to_string(), String::new())
        );
    }

    #[test]
    fn last_path_label_retains_route_when_peer_is_idle() {
        let p2p = Route::new(
            TransportEndpoint::new(
                ConnectProtocol::UDP,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3002)),
            ),
            1,
            12,
        );
        assert_eq!(
            device_path_label(Some(p2p), false, false),
            ("idle".to_string(), String::new())
        );
        assert_eq!(
            route_path_label(Some(&p2p), false),
            Some("udp-p2p".to_string())
        );
        assert_eq!(route_path_label(None, false), None);
    }
}
