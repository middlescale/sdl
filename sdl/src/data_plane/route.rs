use std::net::IpAddr;

use super::route_state::{PathClass, RouteKind};
use crate::transport::{ConnectProtocol, TransportEndpoint};

#[derive(Copy, Clone, Debug)]
pub struct Route {
    pub endpoint: TransportEndpoint,
    pub kind: RouteKind,
    pub metric: u8,
    pub rt: i64,
    pub loss_rate: Option<f32>,
    pub rtt_last_us: Option<u64>,
    pub srtt_us: Option<u64>,
    pub sample_age_ms: Option<u64>,
    pub path_class: PathClass,
}

pub(crate) const DEFAULT_RT: i64 = 9999;

/// Deterministic total ordering key for endpoints so tie-breaking never
/// depends on HashMap iteration or Pong arrival order.
pub(crate) fn canonical_endpoint_key(endpoint: TransportEndpoint) -> (u8, u8, [u8; 16], u16) {
    let proto_rank = match endpoint.protocol {
        ConnectProtocol::UDP => 0,
        ConnectProtocol::TCP => 1,
        ConnectProtocol::QUIC => 2,
        ConnectProtocol::WS => 3,
        ConnectProtocol::WSS => 4,
    };
    let (family_rank, ip_bytes) = match endpoint.addr.ip() {
        IpAddr::V4(v4) => {
            let mut buf = [0u8; 16];
            buf[..4].copy_from_slice(&v4.octets());
            (0u8, buf)
        }
        IpAddr::V6(v6) => (1u8, v6.octets()),
    };
    (proto_rank, family_rank, ip_bytes, endpoint.addr.port())
}

impl Route {
    pub fn new(endpoint: TransportEndpoint, metric: u8, rt: i64) -> Self {
        let kind = if metric == 1 {
            RouteKind::P2p
        } else {
            RouteKind::Relay
        };
        Self::with_kind(endpoint, kind, metric, rt)
    }

    pub fn with_kind(endpoint: TransportEndpoint, kind: RouteKind, metric: u8, rt: i64) -> Self {
        // Gateway-forwarded control packets can retain their original TTL.
        let metric = if kind == RouteKind::GatewayRelay {
            metric.max(2)
        } else {
            metric
        };
        let measured_us = if rt >= 0 && rt != DEFAULT_RT {
            Some((rt as u64).saturating_mul(1000))
        } else {
            None
        };
        let path_class = if kind == RouteKind::GatewayRelay {
            PathClass::GatewayRelay
        } else {
            PathClass::Unknown
        };
        Self {
            endpoint,
            kind,
            metric,
            rt,
            loss_rate: None,
            rtt_last_us: measured_us,
            srtt_us: measured_us,
            sample_age_ms: None,
            path_class,
        }
    }

    pub fn with_default_rt(endpoint: TransportEndpoint, metric: u8) -> Self {
        Self::new(endpoint, metric, DEFAULT_RT)
    }

    pub fn with_loss_rate(mut self, loss_rate: Option<f32>) -> Self {
        self.loss_rate = loss_rate;
        self
    }

    pub fn is_p2p(&self) -> bool {
        self.kind == RouteKind::P2p
    }

    pub fn has_measured_rt(&self) -> bool {
        self.rt >= 0 && self.rt != DEFAULT_RT && self.srtt_us.is_some()
    }

    pub fn is_udp(&self) -> bool {
        self.endpoint.protocol.is_udp()
    }

    /// Returns a short name for the transport protocol (e.g. "Udp", "Tcp", "Quic").
    pub fn protocol_name(&self) -> String {
        format!("{:?}", self.endpoint.protocol)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::ConnectProtocol;

    #[test]
    fn route_constructor_preserves_endpoint_and_measurements() {
        let endpoint = TransportEndpoint::new(ConnectProtocol::UDP, ([127, 0, 0, 1], 29873).into());
        let route = Route::new(endpoint, 1, 42);

        assert_eq!(route.endpoint, endpoint);
        assert_eq!(route.metric, 1);
        assert_eq!(route.rt, 42);
        assert_eq!(route.rtt_last_us, Some(42_000));
        assert_eq!(route.srtt_us, Some(42_000));
        assert!(route.is_p2p());
        assert!(route.is_udp());
        assert!(route.has_measured_rt());
        assert_eq!(route.loss_rate, None);
        assert_eq!(route.with_loss_rate(Some(0.2)).loss_rate, Some(0.2));
    }

    #[test]
    fn explicit_route_kind_does_not_depend_on_metric() {
        let endpoint = TransportEndpoint::new(ConnectProtocol::UDP, ([127, 0, 0, 1], 29873).into());
        let relay = Route::with_kind(endpoint, RouteKind::GatewayRelay, 1, 42);
        assert!(!relay.is_p2p());
        assert_eq!(relay.metric, 2);
        assert_eq!(relay.path_class, PathClass::GatewayRelay);
        assert!(Route::with_kind(endpoint, RouteKind::P2p, 2, 42).is_p2p());
    }

    #[test]
    fn default_rtt_does_not_mark_endpoint_as_measured() {
        let endpoint = TransportEndpoint::new(ConnectProtocol::QUIC, ([127, 0, 0, 1], 443).into());
        let route = Route::with_default_rt(endpoint, 2);

        assert_eq!(route.endpoint, endpoint);
        assert_eq!(route.rt, DEFAULT_RT);
        assert_eq!(route.rtt_last_us, None);
        assert_eq!(route.srtt_us, None);
        assert!(!route.has_measured_rt());
        assert!(!route.is_p2p());
        assert!(!route.is_udp());
        assert_eq!(route.protocol_name(), "QUIC");
    }
}
