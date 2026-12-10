use anyhow::anyhow;
use std::net::Ipv4Addr;

use protobuf::Message;

use crate::handle::{CONTROL_VIP, SELF_IP};
use crate::proto::message::{
    DeviceAuthProof, DeviceAuthRequest, DeviceRenameRequest, RegistrationRequest,
};
use crate::protocol::{service_packet, NetPacket, Protocol, MAX_TTL};

/// 注册数据
pub fn registration_request_packet(
    token: String,
    device_id: String,
    device_pub_key: Vec<u8>,
    online_kx_pub: Vec<u8>,
    registration_signature: Vec<u8>,
    name: String,
    ip: Option<Ipv4Addr>,
    is_fast: bool,
    allow_ip_change: bool,
) -> anyhow::Result<NetPacket<Vec<u8>>> {
    let mut request = RegistrationRequest::new();
    request.token = token;
    request.device_id = device_id;
    request.device_pub_key = device_pub_key;
    request.online_kx_pub = online_kx_pub;
    request.registration_signature = registration_signature;
    request.name = name;
    if let Some(ip) = ip {
        request.virtual_ip = ip.into();
    }
    request.allow_ip_change = allow_ip_change;
    request.is_fast = is_fast;
    request.version = crate::build_version_string();
    let bytes = request
        .write_to_bytes()
        .map_err(|e| anyhow!("RegistrationRequest {:?}", e))?;
    let buf = vec![0u8; 12 + bytes.len()];
    let mut net_packet = NetPacket::new(buf)?;
    net_packet.set_destination(CONTROL_VIP);
    net_packet.set_source(SELF_IP);
    net_packet.set_default_version();
    net_packet.set_protocol(Protocol::Service);
    net_packet.set_transport_protocol(service_packet::Protocol::RegistrationRequest.into());
    net_packet.set_initial_ttl(MAX_TTL);
    net_packet.set_payload(&bytes)?;
    Ok(net_packet)
}

pub fn device_auth_request_packet(
    user_id: String,
    group: String,
    device_id: String,
    ticket: String,
    device_pub_key: Vec<u8>,
) -> anyhow::Result<NetPacket<Vec<u8>>> {
    let mut request = DeviceAuthRequest::new();
    request.user_id = user_id;
    request.group = group;
    request.device_id = device_id;
    request.ticket = ticket;
    request.device_pub_key = device_pub_key;
    let bytes = request
        .write_to_bytes()
        .map_err(|e| anyhow!("DeviceAuthRequest {:?}", e))?;
    let buf = vec![0u8; 12 + bytes.len()];
    let mut net_packet = NetPacket::new(buf)?;
    net_packet.set_destination(CONTROL_VIP);
    net_packet.set_source(SELF_IP);
    net_packet.set_default_version();
    net_packet.set_protocol(Protocol::Service);
    net_packet.set_transport_protocol(service_packet::Protocol::DeviceAuthRequest.into());
    net_packet.set_initial_ttl(MAX_TTL);
    net_packet.set_payload(&bytes)?;
    Ok(net_packet)
}

pub fn device_auth_proof_packet(
    challenge_id: String,
    device_id: String,
    device_pub_key: Vec<u8>,
    signature: Vec<u8>,
) -> anyhow::Result<NetPacket<Vec<u8>>> {
    let mut request = DeviceAuthProof::new();
    request.challenge_id = challenge_id;
    request.device_id = device_id;
    request.device_pub_key = device_pub_key;
    request.signature = signature;
    let bytes = request
        .write_to_bytes()
        .map_err(|e| anyhow!("DeviceAuthProof {:?}", e))?;
    let buf = vec![0u8; 12 + bytes.len()];
    let mut net_packet = NetPacket::new(buf)?;
    net_packet.set_destination(CONTROL_VIP);
    net_packet.set_source(SELF_IP);
    net_packet.set_default_version();
    net_packet.set_protocol(Protocol::Service);
    net_packet.set_transport_protocol(service_packet::Protocol::DeviceAuthProof.into());
    net_packet.set_initial_ttl(MAX_TTL);
    net_packet.set_payload(&bytes)?;
    Ok(net_packet)
}

pub fn device_rename_request_packet(
    request_id: u64,
    source_ip: Ipv4Addr,
    device_id: String,
    new_name: String,
) -> anyhow::Result<NetPacket<Vec<u8>>> {
    let mut request = DeviceRenameRequest::new();
    request.request_id = request_id;
    request.device_id = device_id;
    request.new_name = new_name;
    let bytes = request
        .write_to_bytes()
        .map_err(|e| anyhow!("DeviceRenameRequest {:?}", e))?;
    let buf = vec![0u8; 12 + bytes.len()];
    let mut net_packet = NetPacket::new(buf)?;
    net_packet.set_destination(CONTROL_VIP);
    net_packet.set_source(source_ip);
    net_packet.set_default_version();
    net_packet.set_protocol(Protocol::Service);
    net_packet.set_transport_protocol(service_packet::Protocol::DeviceRenameRequest.into());
    net_packet.set_initial_ttl(MAX_TTL);
    net_packet.set_payload(&bytes)?;
    Ok(net_packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::message::RegistrationRequest;
    use protobuf::Message;

    #[test]
    fn device_rename_request_uses_registered_virtual_ip_as_source() {
        let source_ip = Ipv4Addr::new(10, 26, 0, 3);
        let packet = device_rename_request_packet(
            7,
            source_ip,
            "dev-1".to_string(),
            "renamed-node".to_string(),
        )
        .unwrap();

        assert_eq!(packet.source(), source_ip);
        assert_eq!(packet.destination(), CONTROL_VIP);
    }

    #[test]
    fn registration_request_sets_allow_ip_change_and_virtual_ip() {
        let virtual_ip = Ipv4Addr::new(10, 26, 0, 3);
        let packet = registration_request_packet(
            "sales.ms.net".to_string(),
            "dev-1".to_string(),
            vec![1, 2, 3],
            vec![4, 5, 6],
            vec![7; 64],
            "node-1".to_string(),
            Some(virtual_ip),
            false,
            true,
        )
        .unwrap();

        let request = RegistrationRequest::parse_from_bytes(packet.payload()).unwrap();
        assert_eq!(Ipv4Addr::from(request.virtual_ip), virtual_ip);
        assert_eq!(request.registration_signature, vec![7; 64]);
        assert!(request.allow_ip_change);
        assert!(!request.is_fast);
    }

    #[test]
    fn registration_request_defaults_allow_ip_change_to_false() {
        let packet = registration_request_packet(
            "sales.ms.net".to_string(),
            "dev-1".to_string(),
            vec![1, 2, 3],
            vec![4, 5, 6],
            vec![8; 64],
            "node-1".to_string(),
            None,
            false,
            false,
        )
        .unwrap();

        let request = RegistrationRequest::parse_from_bytes(packet.payload()).unwrap();
        assert_eq!(request.virtual_ip, 0);
        assert_eq!(request.registration_signature, vec![8; 64]);
        assert!(!request.allow_ip_change);
    }
}
