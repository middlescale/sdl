use std::net::Ipv4Addr;

use crate::data_plane::route::Route;
use crate::transport::TransportEndpoint;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RouteKind {
    P2p,
    GatewayRelay,
    Relay,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum PathClass {
    Lan,
    Routed,
    Unknown,
    GatewayRelay,
}

impl PathClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::Routed => "routed",
            Self::Unknown => "unknown",
            Self::GatewayRelay => "gateway-relay",
        }
    }

    pub fn is_lan(self) -> bool {
        self == Self::Lan
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SelectionReason {
    LanFirst,
    LanPreempt,
    LowestSrtt,
    HysteresisHold,
    HysteresisSwitch,
    Failover,
    GatewayRelay,
}

impl SelectionReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LanFirst => "lan_first",
            Self::LanPreempt => "lan_preempt",
            Self::LowestSrtt => "lowest_srtt",
            Self::HysteresisHold => "hysteresis_hold",
            Self::HysteresisSwitch => "hysteresis_switch",
            Self::Failover => "failover",
            Self::GatewayRelay => "gateway_relay",
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RouteState {
    pub peer_ip: Ipv4Addr,
    pub endpoint: TransportEndpoint,
    pub kind: RouteKind,
    pub metric: u8,
    pub rt: i64,
    pub path_class: PathClass,
    pub active: bool,
    pub rtt_last_us: Option<u64>,
    pub srtt_us: Option<u64>,
    pub sample_age_ms: Option<u64>,
    pub selection_reason: Option<SelectionReason>,
}

impl RouteState {
    pub fn from_route(peer_ip: Ipv4Addr, route: Route, virtual_gateway: Ipv4Addr) -> Self {
        let kind = if route.kind == RouteKind::Relay && peer_ip == virtual_gateway {
            RouteKind::GatewayRelay
        } else {
            route.kind
        };
        let path_class = if kind == RouteKind::GatewayRelay {
            PathClass::GatewayRelay
        } else {
            route.path_class
        };
        Self {
            peer_ip,
            endpoint: route.endpoint,
            kind,
            metric: route.metric,
            rt: route.rt,
            path_class,
            active: false,
            rtt_last_us: route.rtt_last_us,
            srtt_us: route.srtt_us,
            sample_age_ms: route.sample_age_ms,
            selection_reason: None,
        }
    }

    pub fn with_active(mut self, active: bool, reason: Option<SelectionReason>) -> Self {
        self.active = active;
        self.selection_reason = if active { reason } else { None };
        self
    }

    pub fn route(&self) -> Route {
        let mut route = Route::with_kind(self.endpoint, self.kind, self.metric, self.rt);
        route.path_class = self.path_class;
        route.rtt_last_us = self.rtt_last_us;
        route.srtt_us = self.srtt_us;
        route.sample_age_ms = self.sample_age_ms;
        route
    }

    pub fn is_p2p(&self) -> bool {
        self.kind == RouteKind::P2p
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::ConnectProtocol;

    #[test]
    fn route_state_round_trip_preserves_endpoint_and_route_metrics() {
        let peer_ip = Ipv4Addr::new(10, 26, 0, 2);
        let gateway_ip = Ipv4Addr::new(10, 26, 0, 1);
        let endpoint = TransportEndpoint::new(ConnectProtocol::UDP, ([127, 0, 0, 1], 29873).into());
        let state = RouteState::from_route(peer_ip, Route::new(endpoint, 1, 42), gateway_ip);

        assert_eq!(state.endpoint, endpoint);
        assert_eq!(state.peer_ip, peer_ip);
        assert_eq!(state.kind, RouteKind::P2p);
        assert_eq!(state.path_class, PathClass::Unknown);
        assert_eq!(state.rtt_last_us, Some(42_000));
        assert_eq!(state.srtt_us, Some(42_000));
        let route = state.route();
        assert_eq!(route.endpoint, endpoint);
        assert_eq!(route.metric, 1);
        assert_eq!(route.rt, 42);
    }
}
