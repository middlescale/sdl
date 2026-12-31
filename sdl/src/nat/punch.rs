use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::ops::{Div, Mul};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use std::{io, thread};

use crossbeam_utils::atomic::AtomicCell;
use rand::prelude::SliceRandom;
use rand::Rng;

use crate::data_plane::route_manager::RouteManager;
use crate::handle::CurrentDeviceInfo;
use crate::nat::{is_ipv4_global, NatTest};
use crate::proto::message::{PunchNatModel, PunchNatType};
use crate::transport::udp_channel::UdpChannel;
use crate::util::PeerProbeTracker;

// A peer can advertise STUN mappings created through a different path from its
// SDL listener. Keep the fan-out bounded while also probing the peer's known
// public IP on its listener port.
const MAX_PUBLIC_LISTENER_ENDPOINTS: usize = 8;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum PunchModel {
    All,
    IPv4,
    IPv6,
    IPv4Udp,
    IPv6Udp,
}

impl PunchModel {
    pub fn use_udp(&self) -> bool {
        true
    }
    pub fn use_ipv6(&self) -> bool {
        self == &PunchModel::All || self == &PunchModel::IPv6 || self == &PunchModel::IPv6Udp
    }
    pub fn use_ipv4(&self) -> bool {
        self == &PunchModel::All || self == &PunchModel::IPv4 || self == &PunchModel::IPv4Udp
    }
}

impl FromStr for PunchModel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().trim() {
            "ipv4" => Ok(PunchModel::IPv4),
            "ipv6" => Ok(PunchModel::IPv6),
            "ipv4-udp" => Ok(PunchModel::IPv4Udp),
            "ipv6-udp" => Ok(PunchModel::IPv6Udp),
            "all" => Ok(PunchModel::All),
            _ => Err(format!(
                "not match '{}', enum: ipv4/ipv4-udp/ipv6/ipv6-udp/all",
                s
            )),
        }
    }
}

impl Default for PunchModel {
    fn default() -> Self {
        PunchModel::All
    }
}
impl From<PunchModel> for PunchNatModel {
    fn from(value: PunchModel) -> Self {
        match value {
            PunchModel::All => PunchNatModel::All,
            PunchModel::IPv4 => PunchNatModel::IPv4,
            PunchModel::IPv6 => PunchNatModel::IPv6,
            PunchModel::IPv4Udp => PunchNatModel::IPv4Udp,
            PunchModel::IPv6Udp => PunchNatModel::IPv6Udp,
        }
    }
}

impl Into<PunchModel> for PunchNatModel {
    fn into(self) -> PunchModel {
        match self {
            PunchNatModel::All => PunchModel::All,
            PunchNatModel::IPv4 => PunchModel::IPv4,
            PunchNatModel::IPv6 => PunchModel::IPv6,
            PunchNatModel::IPv4Udp => PunchModel::IPv4Udp,
            PunchNatModel::IPv6Udp => PunchModel::IPv6Udp,
        }
    }
}

#[derive(Clone, Debug)]
pub struct NatInfo {
    pub public_ips: Vec<Ipv4Addr>,
    pub public_ports: Vec<u16>,
    pub public_udp_endpoints: Vec<SocketAddr>,
    pub public_port_range: u16,
    pub nat_type: NatType,
    pub(crate) local_ipv4: Option<Ipv4Addr>,
    pub(crate) ipv6: Option<Ipv6Addr>,
    pub local_udp_ports: Vec<u16>,
    pub punch_model: PunchModel,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum NatType {
    Symmetric,
    Cone,
}

impl NatType {
    pub fn is_cone(&self) -> bool {
        self == &NatType::Cone
    }
}
impl From<NatType> for PunchNatType {
    fn from(value: NatType) -> Self {
        match value {
            NatType::Symmetric => PunchNatType::Symmetric,
            NatType::Cone => PunchNatType::Cone,
        }
    }
}

impl Into<NatType> for PunchNatType {
    fn into(self) -> NatType {
        match self {
            PunchNatType::Symmetric => NatType::Symmetric,
            PunchNatType::Cone => NatType::Cone,
        }
    }
}

impl NatInfo {
    pub fn new(
        mut public_ips: Vec<Ipv4Addr>,
        public_ports: Vec<u16>,
        mut public_udp_endpoints: Vec<SocketAddr>,
        public_port_range: u16,
        mut local_ipv4: Option<Ipv4Addr>,
        mut ipv6: Option<Ipv6Addr>,
        local_udp_ports: Vec<u16>,
        mut nat_type: NatType,
        punch_model: PunchModel,
    ) -> Self {
        public_ips.retain(|ip| {
            !ip.is_multicast()
                && !ip.is_broadcast()
                && !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_private()
        });
        if public_ips.len() > 1 {
            nat_type = NatType::Symmetric;
        }
        public_udp_endpoints.retain(|addr| match addr {
            SocketAddr::V4(addr) => is_ipv4_global(addr.ip()) && addr.port() != 0,
            SocketAddr::V6(addr) => {
                !addr.ip().is_multicast()
                    && !addr.ip().is_unspecified()
                    && !addr.ip().is_loopback()
                    && addr.port() != 0
            }
        });
        for addr in &public_udp_endpoints {
            match addr {
                SocketAddr::V4(addr) => {
                    if !public_ips.contains(addr.ip()) {
                        public_ips.push(*addr.ip());
                    }
                }
                SocketAddr::V6(addr) => {
                    if ipv6.is_none() {
                        ipv6 = Some(*addr.ip());
                    }
                }
            }
        }
        if let Some(ip) = local_ipv4 {
            if ip.is_multicast() || ip.is_broadcast() || ip.is_unspecified() || ip.is_loopback() {
                local_ipv4 = None
            }
        }
        if let Some(ip) = ipv6 {
            if ip.is_multicast() || ip.is_unspecified() || ip.is_loopback() {
                ipv6 = None
            }
        }
        Self {
            public_ips,
            public_ports,
            public_udp_endpoints,
            public_port_range,
            local_ipv4,
            ipv6,
            local_udp_ports,
            nat_type,
            punch_model,
        }
    }
    pub fn update_addr(&mut self, ip: Ipv4Addr, port: u16) -> bool {
        const MAX_RECENT_PUBLIC_UDP_ENDPOINTS: usize = 4;
        let mut updated = false;
        if port != 0 {
            if let Some(public_port) = self.public_ports.get_mut(0) {
                if *public_port != port {
                    updated = true;
                    log::info!("端口变化={}:{}", ip, port)
                }
                *public_port = port;
            } else {
                self.public_ports.push(port);
                updated = true;
            }
            if is_ipv4_global(&ip) {
                let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
                if self.public_udp_endpoints.first().copied() != Some(addr) {
                    self.public_udp_endpoints
                        .retain(|existing| existing != &addr);
                    self.public_udp_endpoints.insert(0, addr);
                    if self.nat_type.is_cone() {
                        self.public_udp_endpoints.retain(|existing| {
                            matches!(existing, SocketAddr::V6(_)) || existing == &addr
                        });
                    } else if self.public_udp_endpoints.len() > MAX_RECENT_PUBLIC_UDP_ENDPOINTS {
                        self.public_udp_endpoints
                            .truncate(MAX_RECENT_PUBLIC_UDP_ENDPOINTS);
                    }
                    updated = true;
                }
            }
        }
        if is_ipv4_global(&ip) {
            if !self.public_ips.contains(&ip) {
                self.public_ips.insert(0, ip);
                updated = true;
                log::info!("ip变化={},{:?}", ip, self.public_ips)
            }
        }
        updated
    }
    pub fn local_ipv4(&self) -> Option<Ipv4Addr> {
        self.local_ipv4
    }
    pub fn ipv6(&self) -> Option<Ipv6Addr> {
        self.ipv6
    }
    pub fn local_udp_ipv4addr(&self) -> Option<SocketAddr> {
        let port = *self.local_udp_ports.first()?;
        if let Some(local_ipv4) = self.local_ipv4 {
            Some(SocketAddr::V4(SocketAddrV4::new(local_ipv4, port)))
        } else {
            None
        }
    }
    pub fn local_udp_ipv6addr(&self) -> Option<SocketAddr> {
        let port = *self.local_udp_ports.first()?;
        if let Some(ipv6) = self.ipv6 {
            Some(SocketAddr::V6(SocketAddrV6::new(ipv6, port, 0, 0)))
        } else {
            None
        }
    }
    pub fn local_udp_endpoints(&self) -> Vec<SocketAddr> {
        let mut endpoints = Vec::with_capacity(self.local_udp_ports.len() * 2);
        for port in &self.local_udp_ports {
            if *port == 0 {
                continue;
            }
            if let Some(local_ipv4) = self.local_ipv4 {
                endpoints.push(SocketAddr::V4(SocketAddrV4::new(local_ipv4, *port)));
            }
            if let Some(ipv6) = self.ipv6 {
                endpoints.push(SocketAddr::V6(SocketAddrV6::new(ipv6, *port, 0, 0)));
            }
        }
        endpoints
    }
}

#[derive(Clone)]
pub struct Punch {
    udp_channel: UdpChannel,
    route_manager: RouteManager,
    port_vec: Vec<u16>,
    port_index: HashMap<Ipv4Addr, usize>,
    punch_model: PunchModel,
    nat_test: NatTest,
    current_device: Arc<AtomicCell<CurrentDeviceInfo>>,
    peer_probe_tracker: Arc<PeerProbeTracker>,
}

impl Punch {
    pub fn new(
        udp_channel: UdpChannel,
        route_manager: RouteManager,
        punch_model: PunchModel,
        nat_test: NatTest,
        current_device: Arc<AtomicCell<CurrentDeviceInfo>>,
        peer_probe_tracker: Arc<PeerProbeTracker>,
    ) -> Self {
        let mut port_vec: Vec<u16> = (1..65535).collect();
        port_vec.push(65535);
        let mut rng = rand::thread_rng();
        port_vec.shuffle(&mut rng);
        Punch {
            udp_channel,
            route_manager,
            port_vec,
            port_index: HashMap::new(),
            punch_model,
            nat_test,
            current_device,
            peer_probe_tracker,
        }
    }
}

impl Punch {
    pub fn punch(
        &mut self,
        buf: &[u8],
        id: Ipv4Addr,
        nat_info: NatInfo,
        count: usize,
    ) -> io::Result<bool> {
        self.punch_cancellable(buf, id, nat_info, count, &|| false)
    }

    pub fn punch_cancellable(
        &mut self,
        buf: &[u8],
        id: Ipv4Addr,
        mut nat_info: NatInfo,
        count: usize,
        should_cancel: &dyn Fn() -> bool,
    ) -> io::Result<bool> {
        if should_cancel() {
            return Ok(false);
        }
        let already_has_direct = self.route_manager.has_enough_direct_paths(&id);
        let device_info = self.current_device.load();
        let mut sent = false;

        nat_info
            .public_ips
            .retain(|ip| is_ipv4_global(ip) && device_info.not_in_network(*ip));
        nat_info.public_ports.retain(|port| *port != 0);
        nat_info.local_udp_ports.retain(|port| *port != 0);

        nat_info.local_ipv4 = nat_info
            .local_ipv4
            .filter(|ip| device_info.not_in_network(*ip));
        if !self.punch_model.use_udp() || !nat_info.punch_model.use_udp() {
            return Ok(false);
        }
        // Even when a direct path already exists (e.g. Routed while LAN just
        // recovered or arrived in a simultaneous punch), still probe any
        // newly advertised explicit endpoint that is not yet in route_manager.
        for addr in ordered_punch_probe_endpoints(&nat_info, self.punch_model, nat_info.punch_model)
        {
            if should_cancel() {
                return Ok(sent);
            }
            if self.nat_test.is_local_address(false, addr) {
                continue;
            }
            if already_has_direct
                && self.route_manager.has_direct_path(
                    &id,
                    &crate::transport::TransportEndpoint::new(
                        crate::transport::ConnectProtocol::UDP,
                        addr,
                    ),
                )
            {
                continue;
            }
            self.peer_probe_tracker.record_punch_probe(id, addr);
            sent = true;
            let rs = self.udp_channel.send_to(buf, addr);
            log::info!("发送到打洞地址:{:?},rs={:?} {}", addr, rs, id);
            thread::sleep(Duration::from_millis(3));
        }
        if self.route_manager.has_enough_direct_paths(&id) {
            if !sent {
                log::info!("已打洞成功,无需打洞:{:?}", id);
            }
            return Ok(sent);
        }
        if should_cancel() || !self.punch_model.use_ipv4() || !nat_info.punch_model.use_ipv4() {
            return Ok(sent);
        }

        match nat_info.nat_type {
            NatType::Symmetric => {
                // 假设对方绑定n个端口，通过NAT对外映射出n个 公网ip:公网端口，自己随机尝试k次的情况下
                // 猜中的概率 p = 1-((65535-n)/65535)*((65535-n-1)/(65535-1))*...*((65535-n-k+1)/(65535-k+1))
                // n取76，k取600，猜中的概率就超过50%了
                // 前提 自己是锥形网络，否则猜中了也通信不了

                //预测范围内最多发送max_k1个包
                let max_k1 = 60;
                //全局最多发送max_k2个包
                let mut max_k2: usize = rand::thread_rng().gen_range(600..800);
                if count > 2 {
                    //递减探测规模
                    max_k2 = max_k2.mul(2).div(count).max(max_k1 as usize);
                }
                let port = nat_info.public_ports.get(0).map(|e| *e).unwrap_or(0);
                if port > 0 && nat_info.public_port_range < max_k1 * 3 {
                    //端口变化不大时，在预测的范围内随机发送
                    let min_port = if port > nat_info.public_port_range {
                        port - nat_info.public_port_range
                    } else {
                        1
                    };
                    let (max_port, overflow) = port.overflowing_add(nat_info.public_port_range);
                    let max_port = if overflow { 65535 } else { max_port };
                    let span = max_port.saturating_sub(min_port).saturating_add(1);
                    let k = if span > max_k1 {
                        max_k1 as usize
                    } else {
                        span as usize
                    };
                    let mut nums: Vec<u16> = (min_port..=max_port).collect();
                    nums.shuffle(&mut rand::thread_rng());
                    let sent_k1 = self.punch_symmetric(
                        id,
                        &nums[..k],
                        buf,
                        &nat_info.public_ips,
                        max_k1 as usize,
                        should_cancel,
                    )?;
                    if sent_k1 > 0 && !nat_info.public_ips.is_empty() {
                        sent = true;
                    }
                    if should_cancel() {
                        return Ok(sent);
                    }
                }
                let start = *self.port_index.entry(id).or_insert(0);
                let mut end = start + max_k2;
                if end > self.port_vec.len() {
                    end = self.port_vec.len();
                }
                let progressed = self.punch_symmetric(
                    id,
                    &self.port_vec[start..end],
                    buf,
                    &nat_info.public_ips,
                    max_k2,
                    should_cancel,
                )?;
                let mut index = start + progressed;
                if progressed > 0 && !nat_info.public_ips.is_empty() {
                    sent = true;
                }
                if index >= self.port_vec.len() {
                    index = 0
                }
                self.port_index.insert(id, index);
            }
            NatType::Cone => {
                let is_cone = self.nat_test.nat_info().nat_type.is_cone();
                for port in nat_info
                    .public_ports
                    .iter()
                    .copied()
                    .filter(|port| *port != 0)
                {
                    if should_cancel() {
                        return Ok(sent);
                    }
                    for ip in &nat_info.public_ips {
                        if should_cancel() {
                            return Ok(sent);
                        }
                        if ip.is_unspecified() {
                            continue;
                        }
                        let addr = SocketAddr::V4(SocketAddrV4::new(*ip, port));
                        self.peer_probe_tracker.record_punch_probe(id, addr);
                        sent = true;
                        self.udp_channel.send_to(buf, addr)?;
                        thread::sleep(Duration::from_millis(2));
                    }
                    if !is_cone {
                        // 单端口模型下，对称侧只需要从当前绑定端口发送一遍
                        break;
                    }
                }
            }
        }
        Ok(sent)
    }

    fn punch_symmetric(
        &self,
        peer_ip: Ipv4Addr,
        ports: &[u16],
        buf: &[u8],
        ips: &Vec<Ipv4Addr>,
        max: usize,
        should_cancel: &dyn Fn() -> bool,
    ) -> io::Result<usize> {
        let mut count = 0;
        for (index, port) in ports.iter().enumerate() {
            if should_cancel() {
                return Ok(index);
            }
            for pub_ip in ips {
                if should_cancel() {
                    return Ok(index);
                }
                count += 1;
                if count == max {
                    return Ok(index);
                }
                let addr = SocketAddr::V4(SocketAddrV4::new(*pub_ip, *port));
                self.peer_probe_tracker.record_punch_probe(peer_ip, addr);
                self.udp_channel.send_to(buf, addr)?;
                thread::sleep(Duration::from_millis(3));
            }
        }
        Ok(ports.len())
    }
}

fn ordered_punch_probe_endpoints(
    nat_info: &NatInfo,
    local_punch_model: PunchModel,
    peer_punch_model: PunchModel,
) -> Vec<SocketAddr> {
    let mut endpoints = Vec::new();
    if local_punch_model.use_ipv4() && peer_punch_model.use_ipv4() {
        if let Some(addr) = nat_info.local_udp_ipv4addr() {
            endpoints.push(addr);
        }
    }
    if local_punch_model.use_ipv6() && peer_punch_model.use_ipv6() {
        if let Some(addr) = nat_info.local_udp_ipv6addr() {
            if !endpoints.contains(&addr) {
                endpoints.push(addr);
            }
        }
    }
    for addr in &nat_info.public_udp_endpoints {
        let allowed = match addr {
            SocketAddr::V4(_) => local_punch_model.use_ipv4() && peer_punch_model.use_ipv4(),
            SocketAddr::V6(_) => local_punch_model.use_ipv6() && peer_punch_model.use_ipv6(),
        };
        if allowed && !endpoints.contains(addr) {
            endpoints.push(*addr);
        }
    }
    // STUN mappings are normally the best candidates, but a cloud NAT can map
    // them differently from the SDL listener. In that case the peer may still
    // be reachable at its advertised public IP and listener port. Try those
    // compatibility candidates after explicit mappings, without allowing a
    // large IP/port cartesian product.
    if local_punch_model.use_ipv4() && peer_punch_model.use_ipv4() {
        let mut listener_candidates = 0;
        for ip in &nat_info.public_ips {
            if !is_ipv4_global(ip) {
                continue;
            }
            for port in &nat_info.local_udp_ports {
                if *port == 0 {
                    continue;
                }
                let addr = SocketAddr::V4(SocketAddrV4::new(*ip, *port));
                if !endpoints.contains(&addr) {
                    endpoints.push(addr);
                    listener_candidates += 1;
                    if listener_candidates >= MAX_PUBLIC_LISTENER_ENDPOINTS {
                        return endpoints;
                    }
                }
            }
        }
    }
    endpoints
}

#[cfg(test)]
mod tests {
    use super::{ordered_punch_probe_endpoints, NatInfo, NatType, PunchModel};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    #[test]
    fn explicit_probe_endpoints_prioritize_local_ipv4() {
        let shared_ipv6 = "2409:8a55:30dd:5124:4c71:69a7:f266:3444"
            .parse::<Ipv6Addr>()
            .unwrap();
        let nat_info = NatInfo::new(
            vec![Ipv4Addr::new(223, 74, 148, 93)],
            vec![14699],
            vec![
                SocketAddr::V6(SocketAddrV6::new(shared_ipv6, 51425, 0, 0)),
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(223, 74, 148, 93), 14699)),
            ],
            0,
            Some(Ipv4Addr::new(192, 168, 31, 5)),
            Some(shared_ipv6),
            vec![51425],
            NatType::Cone,
            PunchModel::All,
        );

        let endpoints = ordered_punch_probe_endpoints(&nat_info, PunchModel::All, PunchModel::All);

        assert_eq!(
            endpoints.first().copied(),
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(192, 168, 31, 5),
                51425
            )))
        );
        assert_eq!(
            endpoints.get(1).copied(),
            Some(SocketAddr::V6(SocketAddrV6::new(shared_ipv6, 51425, 0, 0)))
        );
    }

    #[test]
    fn probe_endpoints_include_public_listener_port_after_stun_mappings() {
        let public_ip = Ipv4Addr::new(129, 204, 44, 203);
        let nat_info = NatInfo::new(
            vec![public_ip],
            vec![53209, 53208],
            vec![
                SocketAddr::V4(SocketAddrV4::new(public_ip, 53209)),
                SocketAddr::V4(SocketAddrV4::new(public_ip, 53208)),
            ],
            0,
            Some(Ipv4Addr::new(10, 1, 0, 10)),
            None,
            vec![29873],
            NatType::Cone,
            PunchModel::IPv4Udp,
        );

        let endpoints =
            ordered_punch_probe_endpoints(&nat_info, PunchModel::IPv4Udp, PunchModel::IPv4Udp);

        assert_eq!(
            endpoints,
            vec![
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, 10), 29873)),
                SocketAddr::V4(SocketAddrV4::new(public_ip, 53209)),
                SocketAddr::V4(SocketAddrV4::new(public_ip, 53208)),
                SocketAddr::V4(SocketAddrV4::new(public_ip, 29873)),
            ]
        );
    }

    #[test]
    fn update_addr_prioritizes_latest_live_endpoint_and_bounds_history() {
        let public_ip = Ipv4Addr::new(129, 204, 44, 203);
        let shared_ipv6 = "2409:8a55:30dd:5124:4c71:69a7:f266:3444"
            .parse::<Ipv6Addr>()
            .unwrap();
        let v6_ep = SocketAddr::V6(SocketAddrV6::new(shared_ipv6, 51425, 0, 0));

        // Cone NAT keeps only the freshest IPv4 mapping + existing IPv6.
        let mut cone = NatInfo::new(
            vec![public_ip],
            vec![40001],
            vec![SocketAddr::V4(SocketAddrV4::new(public_ip, 40001)), v6_ep],
            0,
            None,
            Some(shared_ipv6),
            vec![51425],
            NatType::Cone,
            PunchModel::All,
        );
        assert!(cone.update_addr(public_ip, 40002));
        assert_eq!(cone.public_ports, vec![40002]);
        assert_eq!(
            cone.public_udp_endpoints,
            vec![SocketAddr::V4(SocketAddrV4::new(public_ip, 40002)), v6_ep,]
        );

        // Symmetric NAT keeps freshest at index 0 and bounds history to 4.
        let mut sym = NatInfo::new(
            vec![public_ip],
            Vec::new(),
            Vec::new(),
            10,
            None,
            None,
            vec![51425],
            NatType::Symmetric,
            PunchModel::IPv4Udp,
        );
        for port in [50001, 50002, 50003, 50004, 50005] {
            assert!(sym.update_addr(public_ip, port));
        }
        assert_eq!(sym.public_ports, vec![50005]);
        assert_eq!(
            sym.public_udp_endpoints,
            vec![
                SocketAddr::V4(SocketAddrV4::new(public_ip, 50005)),
                SocketAddr::V4(SocketAddrV4::new(public_ip, 50004)),
                SocketAddr::V4(SocketAddrV4::new(public_ip, 50003)),
                SocketAddr::V4(SocketAddrV4::new(public_ip, 50002)),
            ]
        );
    }

    #[test]
    fn punch_probes_missing_lan_candidate_when_routed_path_already_exists() {
        use std::sync::Arc;
        use crossbeam_utils::atomic::AtomicCell;
        use crate::core::Config;
        use crate::data_plane::route::Route;
        use crate::data_plane::route_manager::RouteManager;
        use crate::data_plane::route_table::RouteTable;
        use crate::data_plane::stats::DataPlaneStats;
        use crate::data_plane::use_channel_type::UseChannelType;
        use crate::nat::NatTest;
        use crate::transport::udp_channel::UdpChannel;
        use crate::transport::{ConnectProtocol, TransportEndpoint};
        use crate::util::PeerProbeTracker;

        let config = Config::with_defaults(
            "dev-punch-mp".into(),
            "sales.ms.net".into(),
            "https://127.0.0.1:4242/control".into(),
            None,
            None,
            None,
        )
        .unwrap();
        let udp_channel = UdpChannel::bind(&config, DataPlaneStats::new(false)).unwrap();
        let local_port = udp_channel.local_udp_port().unwrap();
        let nat_test = NatTest::new(
            vec![],
            config.local_interface,
            udp_channel.clone(),
            Some(Ipv4Addr::new(10, 99, 10, 11)),
            None,
            vec![local_port],
            false,
            PunchModel::IPv4Udp,
        );
        let peer_ip = Ipv4Addr::new(10, 26, 0, 2);
        let current_device = Arc::new(AtomicCell::new(super::CurrentDeviceInfo::new(
            Ipv4Addr::new(10, 26, 0, 1),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(10, 26, 0, 1),
        )));
        let probe_tracker = Arc::new(PeerProbeTracker::new(64));
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let route_manager = RouteManager::new_detached(table);

        let routed_addr: SocketAddr = "198.16.242.12:29873".parse().unwrap();
        let lan_addr: SocketAddr = "10.99.10.12:29873".parse().unwrap();
        // Peer already has an active Routed path.
        route_manager.add_path_if_absent(
            peer_ip,
            Route::with_default_rt(TransportEndpoint::new(ConnectProtocol::UDP, routed_addr), 1),
        );

        let mut punch = super::Punch::new(
            udp_channel,
            route_manager,
            PunchModel::IPv4Udp,
            nat_test,
            current_device,
            probe_tracker.clone(),
        );
        // Peer advertises both LAN and Routed (even as Symmetric NAT).
        let peer_nat = NatInfo::new(
            vec![Ipv4Addr::new(198, 16, 242, 12)],
            vec![29873],
            vec![routed_addr],
            10,
            Some(Ipv4Addr::new(10, 99, 10, 12)),
            None,
            vec![29873],
            NatType::Symmetric,
            PunchModel::IPv4Udp,
        );

        let sent = punch
            .punch_cancellable(&[1, 2, 3, 4], peer_ip, peer_nat, 0, &|| false)
            .unwrap();
        assert!(sent, "missing LAN endpoint must still be probed");
        // LAN probe was recorded, existing Routed endpoint was skipped (not re-probed),
        // and Symmetric random spraying was NOT triggered.
        assert!(probe_tracker.match_punch_response(peer_ip, lan_addr));
        assert!(!probe_tracker.match_punch_response(peer_ip, routed_addr));
    }
}
