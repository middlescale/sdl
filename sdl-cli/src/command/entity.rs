use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[derive(Serialize, Deserialize, Debug)]
pub struct Info {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_traffic: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_shadow: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_sync_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_connection_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_control_sync_unix_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_control_sync_unix_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_checkins_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_connected_ms_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_expires_at_unix_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_authorized_until_unix_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_gateway_ticket_hard_expire_unix_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_hard_deadline_unix_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_hard_deadline_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_hard_deadline_impact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sync_stats: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_offset_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_anchor_age_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_required_detail: Option<String>,
    pub name: String,
    pub runtime_name: String,
    pub runtime_status: String,
    pub restart_required: bool,
    pub device_id: String,
    pub virtual_ip: String,
    pub virtual_gateway: String,
    pub virtual_netmask: String,
    pub gateway_session_status: String,
    pub gateway_grant_state: String,
    pub gateway_endpoint: String,
    pub gateway_channel: String,
    pub gateway_relay_health: String,
    pub gateway_last_probe_rtt_ms: Option<i64>,
    pub gateway_probe_failures: u32,
    pub gateway_relay_send_failures: u64,
    pub gateway_last_error: Option<String>,
    pub gateway_last_error_kind: Option<String>,
    pub gateway_last_error_at_unix_ms: i64,
    pub gateway_error_count: u32,
    pub gateway_auth_rejected_count: u32,
    pub gateway_configured_count: u32,
    pub gateway_auth_status_detail: Option<String>,
    pub connect_status: String,
    pub data_plane_status: String,
    pub auth_pending: bool,
    pub auth_status: String,
    pub auth_detail: Option<String>,
    pub channel_policy: String,
    pub last_error: Option<String>,
    pub nat_type: String,
    /// STUN-observed public UDP mappings, including the externally visible
    /// port used for P2P hole punching.
    #[serde(default)]
    pub public_udp_endpoints: Vec<String>,
    pub public_ips: String,
    pub local_addr: String,
    pub ipv6_addr: String,
    pub port_mapping_list: Vec<(bool, SocketAddr, String)>,
    pub udp_listen_addr: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct GatewayItem {
    pub gateway_id: String,
    pub endpoint: String,
    pub channel: String,
    pub status: String,
    pub grant_state: String,
    pub relay_health: String,
    pub last_probe_rtt_ms: Option<i64>,
    pub probe_failures: u32,
    pub relay_send_failures: u64,
    pub last_error: Option<String>,
    pub last_error_kind: Option<String>,
    pub last_error_at_unix_ms: i64,
    pub error_count: u32,
    pub rt_ms: String,
    #[serde(default)]
    pub up_rate: u64,
    #[serde(default)]
    pub down_rate: u64,
    #[serde(default)]
    pub up_connection_speed: u64,
    #[serde(default)]
    pub down_connection_speed: u64,
    pub active: bool,
}

#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct ExitNodeStatus {
    pub enabled: bool,
    pub advertised: bool,
    pub local_ready: bool,
    pub egress_interface: String,
    #[serde(default)]
    pub client_active: bool,
    #[serde(default)]
    pub client_requested: bool,
    #[serde(default)]
    pub client_route_status: String,
    #[serde(default)]
    pub client_route_error: Option<String>,
    pub selected_identity: String,
    pub selected_name: String,
    pub selected_virtual_ip: String,
    pub selected_usable: bool,
    pub note: String,
}

#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct ExitNodeItem {
    pub name: String,
    pub device_id: String,
    pub virtual_ip: String,
    pub status: String,
    pub approved: bool,
    pub usable: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RouteItem {
    pub name: String,
    pub destination: String,
    pub next_hop: String,
    pub metric: String,
    pub rt: String,
    pub interface: String,
    #[serde(default)]
    pub path_class: Option<String>,
    #[serde(default)]
    pub active: Option<bool>,
    #[serde(default)]
    pub rtt_last_us: Option<u64>,
    #[serde(default)]
    pub srtt_us: Option<u64>,
    #[serde(default)]
    pub sample_age_ms: Option<u64>,
    #[serde(default)]
    pub selection_reason: Option<String>,
}

#[cfg(test)]
mod route_item_tests {
    use super::RouteItem;

    #[derive(serde::Deserialize, Debug, PartialEq, Eq)]
    struct LegacyRouteItem {
        name: String,
        destination: String,
        next_hop: String,
        metric: String,
        rt: String,
        interface: String,
    }

    #[test]
    fn route_item_bidirectional_ipc_compatibility() {
        // Old daemon payload without new fields -> new CLI gets None (not false!).
        let legacy_json = r#"{"name":"p1","destination":"10.26.0.2","next_hop":"10.26.0.2","metric":"1","rt":"12","interface":"192.168.1.2:29873"}"#;
        let parsed: RouteItem = serde_json::from_str(legacy_json).expect("parse legacy RouteItem");
        assert_eq!(parsed.destination, "10.26.0.2");
        assert_eq!(parsed.path_class, None);
        assert_eq!(parsed.active, None);
        assert_eq!(parsed.rtt_last_us, None);
        assert_eq!(parsed.srtt_us, None);
        assert_eq!(parsed.sample_age_ms, None);
        assert_eq!(parsed.selection_reason, None);

        // New daemon payload -> old CLI ignores unknown fields cleanly and
        // preserves original field names and String types.
        let modern = RouteItem {
            name: "p1".into(),
            destination: "10.26.0.2".into(),
            next_hop: "10.26.0.2".into(),
            metric: "1".into(),
            rt: "12".into(),
            interface: "192.168.1.2:29873".into(),
            path_class: Some("lan".into()),
            active: Some(true),
            rtt_last_us: Some(12_340),
            srtt_us: Some(12_100),
            sample_age_ms: Some(450),
            selection_reason: Some("lan_first".into()),
        };
        let encoded = serde_json::to_string(&modern).expect("serialize modern RouteItem");
        let legacy_parsed: LegacyRouteItem =
            serde_json::from_str(&encoded).expect("old CLI parses new RouteItem");
        assert_eq!(legacy_parsed.rt, "12");
        assert_eq!(legacy_parsed.interface, "192.168.1.2:29873");
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct DeviceItem {
    pub name: String,
    pub virtual_ip: String,
    pub nat_type: String,
    pub public_ips: String,
    pub local_ip: String,
    pub ipv6: String,
    pub nat_traversal_type: String,
    /// Most recently maintained route, independent of the peer activity
    /// label. Empty when no peer-specific route is known.
    #[serde(default)]
    pub last_path: String,
    #[serde(default)]
    pub rendezvous_status: String,
    pub rt: String,
    #[serde(default)]
    pub up_rate: u64,
    #[serde(default)]
    pub down_rate: u64,
    #[serde(default)]
    pub up_connection_speed: u64,
    #[serde(default)]
    pub down_connection_speed: u64,
    #[serde(default)]
    pub last_relay_receive_unix_ms: i64,
    #[serde(default)]
    pub last_relay_probe_unix_ms: i64,
    #[serde(default)]
    pub relay_probe_failures: u32,
    #[serde(default)]
    pub last_seen_age_secs: Option<u64>,
    #[serde(default)]
    pub last_seen_unix_ms: Option<i64>,
    pub status: String,
}

#[cfg(test)]
mod device_item_tests {
    use super::DeviceItem;

    #[derive(serde::Deserialize, Debug, PartialEq, Eq)]
    struct LegacyDeviceItem {
        name: String,
        virtual_ip: String,
        status: String,
    }

    #[test]
    fn device_item_last_seen_fields_are_backwards_compatible() {
        let old_payload = r#"{
            "name": "peer-a",
            "virtual_ip": "10.26.0.2",
            "nat_type": "Cone",
            "public_ips": "",
            "local_ip": "None",
            "ipv6": "None",
            "nat_traversal_type": "idle",
            "rt": "",
            "status": "Unknown"
        }"#;
        let parsed: DeviceItem =
            serde_json::from_str(old_payload).expect("new CLI parses old DeviceItem");
        assert_eq!(parsed.last_seen_age_secs, None);
        assert_eq!(parsed.last_seen_unix_ms, None);

        let new_item = DeviceItem {
            last_seen_age_secs: Some(125),
            last_seen_unix_ms: Some(1_798_800_000_000),
            ..parsed
        };
        let encoded = serde_json::to_string(&new_item).expect("serialize new DeviceItem");
        let legacy: LegacyDeviceItem =
            serde_json::from_str(&encoded).expect("old CLI parses new DeviceItem");
        assert_eq!(legacy.name, "peer-a");
        assert_eq!(legacy.status, "Unknown");
    }
}

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct PeerTrafficItem {
    pub name: String,
    pub virtual_ip: String,
    pub status: String,
    pub up_total: u64,
    pub down_total: u64,
    pub up_rate: u64,
    pub down_rate: u64,
}

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct TransportTrafficItem {
    pub remote_ip: String,
    pub up_total: u64,
    pub down_total: u64,
    pub up_rate: u64,
    pub down_rate: u64,
}

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct TrafficSummary {
    pub disable_stats: bool,
    pub peer_up_total: u64,
    pub peer_down_total: u64,
    pub peer_items: Vec<PeerTrafficItem>,
    pub transport_up_total: u64,
    pub transport_down_total: u64,
    pub transport_items: Vec<TransportTrafficItem>,
}
