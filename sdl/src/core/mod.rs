use crate::cipher::CipherModel;
use crate::compression::Compressor;
use crate::data_plane::use_channel_type::UseChannelType;
use crate::nat::punch::PunchModel;
use crate::transport::control_addr::parse_control_address;
use crate::transport::socket::LocalInterface;
use crate::transport::ConnectProtocol;
use crate::util::{address_choose, dns_query_all};
use anyhow::anyhow;
pub use bootstrap::{PeerRouteViewEntry, Sdl};
pub(crate) use exit_node_route::ExitNodeRoute;
pub use identity::PeerIdentity;
pub use peer::{PeerInfo, PeerStatus, PeerTable};
pub(crate) use runtime::SdlRuntime;
pub use runtime::{ExitNodeLocalState, RenameRequestOutcome};
use std::net::{Ipv4Addr, SocketAddr};

mod bootstrap;
mod exit_node_route;
mod identity;
mod peer;
pub mod reachability;
pub(crate) mod runtime;

pub const PUB_STUN: [&str; 4] = [
    "stun.miwifi.com",
    "stun.chat.bilibili.com",
    "stun.hitv.com",
    "stun.cdnbye.com",
];

pub fn normalize_default_device_name(hostname: &str) -> String {
    let trimmed = hostname.trim().trim_matches('.');
    if trimmed.is_empty() {
        return "UnknownName".to_string();
    }
    let first_label = trimmed.split('.').next().unwrap_or(trimmed).trim();
    if first_label.is_empty() {
        trimmed.to_string()
    } else {
        first_label.to_string()
    }
}

pub fn default_device_name() -> String {
    let hostname = std::env::var("HOSTNAME")
        .unwrap_or_else(|_| gethostname::gethostname().to_string_lossy().into_owned());
    normalize_default_device_name(&hostname)
}

#[derive(Clone, Debug)]
pub struct Config {
    pub token: String,
    pub device_id: String,
    pub name: String,
    pub server_address: SocketAddr,
    pub server_address_str: String,
    pub stun_server: Vec<String>,
    pub mtu: Option<u32>,
    pub protocol: ConnectProtocol,
    pub ip: Option<Ipv4Addr>,
    pub cipher_model: CipherModel,
    pub punch_model: PunchModel,
    pub ports: Option<Vec<u16>>,
    pub latency_first: bool,
    pub p2p_heartbeat_interval_sec: u64,
    pub p2p_route_idle_timeout_sec: u64,
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    pub device_name: Option<String>,
    pub use_channel_type: UseChannelType,
    //控制丢包率
    pub packet_loss_rate: Option<f64>,
    pub packet_delay: u32,
    // 端口映射
    #[cfg(feature = "port_mapping")]
    pub port_mapping_list: Vec<(bool, SocketAddr, String)>,
    pub compressor: Compressor,
    pub enable_traffic: bool,
    pub local_ipv4: Option<Ipv4Addr>,
    pub local_interface: LocalInterface,
    pub auth_user_id: Option<String>,
    pub auth_group: Option<String>,
    pub auth_ticket: Option<String>,
}

impl Config {
    pub fn with_defaults(
        device_id: String,
        token: String,
        server_address_str: String,
        ip: Option<Ipv4Addr>,
        ports: Option<Vec<u16>>,
        nic: Option<String>,
    ) -> anyhow::Result<Self> {
        let name = default_device_name();
        Config::new(
            token,
            device_id,
            name,
            server_address_str,
            PUB_STUN.iter().map(|s| s.to_string()).collect(),
            None,
            ip,
            CipherModel::default_runtime()?,
            PunchModel::All,
            ports,
            false,
            10,
            30,
            nic,
            UseChannelType::Auto,
            None,
            0,
            vec![],
            Compressor::None,
            false,
            None,
            None,
            None,
            None,
        )
    }

    pub fn new(
        token: String,
        device_id: String,
        name: String,
        server_address_str: String,
        mut stun_server: Vec<String>,
        mtu: Option<u32>,
        ip: Option<Ipv4Addr>,
        cipher_model: CipherModel,
        punch_model: PunchModel,
        ports: Option<Vec<u16>>,
        latency_first: bool,
        p2p_heartbeat_interval_sec: u64,
        p2p_route_idle_timeout_sec: u64,
        device_name: Option<String>,
        use_channel_type: UseChannelType,
        packet_loss_rate: Option<f64>,
        packet_delay: u32,
        // 例如 [udp:127.0.0.1:80->10.26.0.10:8080,tcp:127.0.0.1:80->10.26.0.10:8080]
        port_mapping_list: Vec<String>,
        compressor: Compressor,
        enable_traffic: bool,
        local_dev: Option<String>,
        auth_user_id: Option<String>,
        auth_group: Option<String>,
        auth_ticket: Option<String>,
    ) -> anyhow::Result<Self> {
        for x in stun_server.iter_mut() {
            if !x.contains(":") {
                x.push_str(":3478");
            }
        }
        if token.is_empty() || token.len() > 128 {
            return Err(anyhow!("token too long"));
        }
        if device_id.is_empty() || device_id.len() > 128 {
            return Err(anyhow!("device_id too long"));
        }
        if name.is_empty() || name.len() > 128 {
            return Err(anyhow!("name too long"));
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(device_name) = device_name.as_deref() {
            crate::tun_device::create::validate_tun_name(device_name)?;
        }
        if !cipher_model.is_runtime_supported() {
            return Err(anyhow!(
                "unsupported runtime cipher model '{}', only aes_gcm is allowed",
                cipher_model
            ));
        }
        if p2p_heartbeat_interval_sec == 0 {
            return Err(anyhow!("p2p_heartbeat_interval_sec must be greater than 0"));
        }
        if p2p_route_idle_timeout_sec == 0 {
            return Err(anyhow!("p2p_route_idle_timeout_sec must be greater than 0"));
        }
        if p2p_route_idle_timeout_sec <= p2p_heartbeat_interval_sec {
            return Err(anyhow!(
                "p2p_route_idle_timeout_sec must be greater than p2p_heartbeat_interval_sec"
            ));
        }
        let server_address_str = server_address_str.trim().to_string();
        let _query_dns = true;
        let protocol = ConnectProtocol::QUIC;
        if server_address_str.starts_with("udp://")
            || server_address_str.starts_with("tcp://")
            || server_address_str.starts_with("ws://")
            || server_address_str.starts_with("wss://")
            || server_address_str.starts_with("http://")
        {
            Err(anyhow!(
                "sdl-control connection must use https://host[:port]/control"
            ))?;
        }
        let control_addr = parse_control_address(&server_address_str)?;
        #[cfg(not(feature = "quic"))]
        {
            let _ = protocol;
            let _ = control_addr;
            Err(anyhow!("Quic not supported"))?;
        }

        let mut server_address = "0.0.0.0:0".parse().unwrap();
        if _query_dns {
            match dns_query_all(control_addr.authority()).and_then(address_choose) {
                Ok(addr) => server_address = addr,
                Err(err) => {
                    if crate::control::manifest_authority::ManifestAuthorityState::load_from_env()
                        .pinned_scope()
                        .is_some()
                    {
                        log::warn!(
                            "control address {} unresolved during startup ({}); proceeding with deferred resolution for offline cold start",
                            control_addr.authority(),
                            err
                        );
                    } else {
                        return Err(err);
                    }
                }
            }
        }
        #[cfg(feature = "port_mapping")]
        let port_mapping_list = crate::port_mapping::convert(port_mapping_list)?;
        #[cfg(not(feature = "port_mapping"))]
        let _ = port_mapping_list;
        let (local_interface, local_ipv4) = if let Some(local_dev) = local_dev {
            let (default_interface, ip) = crate::transport::socket::get_interface(local_dev)?;
            log::info!("default_interface = {:?} local_ip= {ip}", default_interface);
            (default_interface, Some(ip))
        } else {
            (LocalInterface::default(), None)
        };
        Ok(Self {
            token,
            device_id,
            name,
            server_address,
            server_address_str,
            stun_server,
            mtu,
            protocol,
            ip,
            cipher_model,
            punch_model,
            ports,
            latency_first,
            p2p_heartbeat_interval_sec,
            p2p_route_idle_timeout_sec,
            #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
            device_name,
            use_channel_type,
            packet_loss_rate,
            packet_delay,
            #[cfg(feature = "port_mapping")]
            port_mapping_list,
            compressor,
            enable_traffic,
            local_ipv4,
            local_interface,
            auth_user_id,
            auth_group,
            auth_ticket,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_default_device_name;

    #[test]
    fn normalize_default_device_name_truncates_fqdn() {
        assert_eq!(
            normalize_default_device_name("HuangdeMac-mini.local"),
            "HuangdeMac-mini"
        );
        assert_eq!(
            normalize_default_device_name("node1.example.internal"),
            "node1"
        );
    }

    #[test]
    fn normalize_default_device_name_handles_plain_and_empty_names() {
        assert_eq!(normalize_default_device_name("plain-host"), "plain-host");
        assert_eq!(normalize_default_device_name(""), "UnknownName");
        assert_eq!(normalize_default_device_name(".local"), "local");
    }
}
