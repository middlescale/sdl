use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::OnceLock;
use std::thread;
use std::time::Instant;

use crate::core::SdlRuntime;
use crate::handle::callback::SdlCallback;
use crate::handle::recv_data::client::ClientPacketHandler;
use crate::handle::recv_data::server::ServerPacketHandler;
use crate::handle::{CurrentDeviceInfo, SELF_IP};
use crate::protocol::{service_packet, NetPacket, Protocol, HEAD_LEN};
use crate::transport::TransportEndpoint;
use crate::tun_device::TunDeviceWriter;

mod client;
mod server;

static STALE_PACKET_DROP_COUNT: AtomicU64 = AtomicU64::new(0);
static STALE_PACKET_DROP_LOG_LIMITER: OnceLock<crate::util::limit::ConcurrentRateLimiter> =
    OnceLock::new();

/// Set by the receive callback, never inferred from the packet or endpoint.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PacketIngress {
    DirectUdp,
    Control,
    // GatewaySession accepts only its bootstrap ACK before authentication.
    Gateway,
}

impl PacketIngress {
    fn permits(
        self,
        protocol: Protocol,
        transport_protocol: u8,
        gateway_source: bool,
        server_packet: bool,
    ) -> bool {
        let gateway_ack = protocol == Protocol::Service
            && service_packet::Protocol::from(transport_protocol)
                == service_packet::Protocol::GatewayConnectAck;
        let gateway_manifest_hint = protocol == Protocol::Service
            && service_packet::Protocol::from(transport_protocol)
                == service_packet::Protocol::GatewayManifestHint;
        match self {
            Self::DirectUdp => {
                !gateway_source && !server_packet && !gateway_ack && !gateway_manifest_hint
            }
            Self::Control => server_packet && !gateway_ack && !gateway_manifest_hint,
            Self::Gateway => {
                gateway_ack
                    || (gateway_manifest_hint && gateway_source)
                    || matches!(protocol, Protocol::Control | Protocol::IpTurn)
            }
        }
    }
}

fn log_sampled_stale_drop(head: &[u8], route_addr: std::net::SocketAddr) {
    let count = STALE_PACKET_DROP_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if STALE_PACKET_DROP_LOG_LIMITER
        .get_or_init(|| crate::util::limit::ConcurrentRateLimiter::new(1, 1))
        .try_acquire()
    {
        let sampled = STALE_PACKET_DROP_COUNT.swap(0, Ordering::Relaxed);
        let total = sampled.max(count);
        log::warn!(
            "dropping stale packets (sample head={:?}, addr={}, count={})",
            head,
            route_addr,
            total
        );
    }
}

#[derive(Clone)]
pub(crate) struct RecvDataHandler<Call> {
    runtime: Arc<SdlRuntime>,
    client: ClientPacketHandler,
    server: ServerPacketHandler<Call>,
}

impl<Call: SdlCallback> RecvDataHandler<Call> {
    pub(crate) fn handle(
        &self,
        buf: &mut [u8],
        extend: &mut [u8],
        endpoint: TransportEndpoint,
        ingress: PacketIngress,
    ) {
        let recv_at = Instant::now();
        if buf.len() < HEAD_LEN {
            return;
        }
        //判断stun响应包
        if ingress == PacketIngress::DirectUdp {
            if let Ok(rs) = self.runtime.nat_test.recv_data(endpoint.addr, buf) {
                if rs {
                    if self
                        .runtime
                        .control_session
                        .supports_udp_endpoint_report_v1()
                    {
                        self.runtime.control_session.report_client_status();
                    }
                    return;
                }
            }
        }
        if let Err(e) = self.handle0(buf, extend, endpoint, ingress, recv_at) {
            log::error!(
                "[{}]-{:?}-{:?}",
                thread::current().name().unwrap_or(""),
                endpoint.addr,
                e
            );
        }
    }

    pub(crate) fn new(runtime: Arc<SdlRuntime>, device: TunDeviceWriter, callback: Call) -> Self {
        let server = ServerPacketHandler::new(runtime.clone(), device.clone(), callback);
        let client = ClientPacketHandler::new(runtime.clone(), device);
        Self {
            runtime,
            client,
            server,
        }
    }

    pub(crate) fn start_offline_cold_start_if_pinned(&self, stop_manager: crate::util::StopManager) {
        self.server.start_offline_cold_start_if_pinned(stop_manager);
    }

    fn handle0(
        &self,
        buf: &mut [u8],
        extend: &mut [u8],
        endpoint: TransportEndpoint,
        ingress: PacketIngress,
        recv_at: Instant,
    ) -> anyhow::Result<()> {
        let net_packet = NetPacket::new(buf)?;

        if net_packet.ttl() == 0 || net_packet.origin_ttl() < net_packet.ttl() {
            log_sampled_stale_drop(net_packet.head(), endpoint.addr);
            return Ok(());
        }
        let current_device = self.runtime.state.current_device.load();
        // Clients terminate overlay packets; transit traffic belongs on a gateway.
        if !is_local_destination(net_packet.destination(), &current_device) {
            return Ok(());
        }
        let server_packet = is_control_or_service_packet(&net_packet, &current_device);
        if !ingress.permits(
            net_packet.protocol(),
            net_packet.transport_protocol(),
            current_device.is_gateway_vip(&net_packet.source()),
            server_packet,
        ) {
            return Ok(());
        }
        self.runtime
            .control_session
            .traffic
            .record_receive(ingress, &net_packet);
        let extend = NetPacket::unchecked(extend);
        if server_packet {
            self.server
                .handle(net_packet, extend, endpoint, &current_device)
        } else {
            self.client
                .handle(net_packet, extend, endpoint, &current_device, ingress, recv_at)
        }
    }
}

fn is_local_destination(dest: Ipv4Addr, current_device: &CurrentDeviceInfo) -> bool {
    dest == current_device.virtual_ip
        || dest.is_broadcast()
        || dest.is_multicast()
        || dest == SELF_IP
        || dest.is_unspecified()
        || dest == current_device.broadcast_ip
}

fn is_control_or_service_packet<B: AsRef<[u8]>>(
    net_packet: &NetPacket<B>,
    current_device: &CurrentDeviceInfo,
) -> bool {
    match net_packet.protocol() {
        Protocol::Service | Protocol::Error => true,
        Protocol::Control => {
            current_device.is_control_vip(&net_packet.source())
                || current_device.is_gateway_vip(&net_packet.source())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_dispatch_accepts_local_destinations_but_rejects_transit_unicast() {
        let local_ip = Ipv4Addr::new(10, 26, 0, 3);
        let gateway_ip = Ipv4Addr::new(10, 26, 0, 1);
        let device = CurrentDeviceInfo::new(local_ip, Ipv4Addr::new(255, 255, 255, 0), gateway_ip);
        for dest in [
            local_ip,
            Ipv4Addr::BROADCAST,
            device.broadcast_ip,
            Ipv4Addr::new(224, 0, 0, 251),
            SELF_IP,
            Ipv4Addr::UNSPECIFIED,
        ] {
            assert!(
                is_local_destination(dest, &device),
                "local destination: {dest}"
            );
        }
        for dest in [gateway_ip, Ipv4Addr::new(10, 26, 0, 5)] {
            assert!(
                !is_local_destination(dest, &device),
                "transit destination: {dest}"
            );
        }
    }

    #[test]
    fn gateway_payload_requires_gateway_ingress() {
        assert!(!PacketIngress::DirectUdp.permits(Protocol::IpTurn, 0, true, false));
        assert!(!PacketIngress::Control.permits(Protocol::IpTurn, 0, true, false));
        assert!(PacketIngress::Gateway.permits(Protocol::IpTurn, 0, true, false));
        assert!(PacketIngress::DirectUdp.permits(Protocol::IpTurn, 0, false, false));
    }

    #[test]
    fn gateway_ack_and_control_service_messages_require_their_own_ingress() {
        let ack = service_packet::Protocol::GatewayConnectAck.into();
        let registration = service_packet::Protocol::RegistrationResponse.into();
        assert!(PacketIngress::Gateway.permits(Protocol::Service, ack, true, true));
        assert!(!PacketIngress::DirectUdp.permits(Protocol::Service, ack, true, true));
        assert!(!PacketIngress::Control.permits(Protocol::Service, ack, true, true));
        assert!(!PacketIngress::Gateway.permits(Protocol::Service, registration, true, true));
        assert!(!PacketIngress::DirectUdp.permits(Protocol::Service, registration, false, true));
        assert!(PacketIngress::Control.permits(Protocol::Service, registration, false, true));
    }

    #[test]
    fn gateway_manifest_hint_strictly_requires_gateway_ingress_and_gateway_source() {
        let hint = service_packet::Protocol::GatewayManifestHint.into();
        // Accepted ONLY when ingress == Gateway AND source == virtual_gateway.
        assert!(PacketIngress::Gateway.permits(Protocol::Service, hint, true, true));
        // Rejected from DirectUdp, Control, or non-virtual_gateway Peer VIP!
        assert!(!PacketIngress::Gateway.permits(Protocol::Service, hint, false, true));
        assert!(!PacketIngress::Gateway.permits(Protocol::Service, hint, false, false));
        assert!(!PacketIngress::DirectUdp.permits(Protocol::Service, hint, true, true));
        assert!(!PacketIngress::DirectUdp.permits(Protocol::Service, hint, false, false));
        assert!(!PacketIngress::Control.permits(Protocol::Service, hint, true, true));
        assert!(!PacketIngress::Control.permits(Protocol::Service, hint, false, true));
    }
}

pub trait PacketHandler {
    fn handle(
        &self,
        net_packet: NetPacket<&mut [u8]>,
        extend: NetPacket<&mut [u8]>,
        endpoint: TransportEndpoint,
        current_device: &CurrentDeviceInfo,
    ) -> anyhow::Result<()>;
}
