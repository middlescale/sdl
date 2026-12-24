//! Phase 3 Client `ObservedAddr` (`MOA1`) wire codec for real P2P UDP socket probing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub(crate) const CAPABILITY_GATEWAY_OBSERVED_ADDR_V1: &str = "gateway_observed_addr_v1";
pub(crate) const OBSERVED_ADDR_MAGIC: [u8; 4] = *b"MOA1";
pub(crate) const OBSERVED_ADDR_VERSION: u8 = 1;
pub(crate) const OBSERVED_ADDR_MSG_REQUEST: u8 = 1;
pub(crate) const OBSERVED_ADDR_MSG_RESPONSE: u8 = 2;
pub(crate) const OBSERVED_ADDR_REQUEST_LEN: usize = 64;
pub(crate) const OBSERVED_ADDR_RESPONSE_LEN: usize = 52;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ObservedAddrResponse {
    pub tx_id: [u8; 16],
    pub observed: SocketAddr,
    pub server_unix_ms: i64,
}

pub(crate) fn encode_observed_addr_request(
    tx_id: [u8; 16],
    instance_hint: Option<[u8; 16]>,
) -> [u8; OBSERVED_ADDR_REQUEST_LEN] {
    let mut out = [0u8; OBSERVED_ADDR_REQUEST_LEN];
    out[0..4].copy_from_slice(&OBSERVED_ADDR_MAGIC);
    out[4] = OBSERVED_ADDR_VERSION;
    out[5] = OBSERVED_ADDR_MSG_REQUEST;
    out[8..24].copy_from_slice(&tx_id);
    if let Some(inst) = instance_hint {
        out[24..40].copy_from_slice(&inst);
    }
    out
}

pub(crate) fn looks_like_observed_addr_response(buf: &[u8]) -> bool {
    buf.len() == OBSERVED_ADDR_RESPONSE_LEN
        && buf[0..4] == OBSERVED_ADDR_MAGIC
        && buf[4] == OBSERVED_ADDR_VERSION
        && buf[5] == OBSERVED_ADDR_MSG_RESPONSE
}

pub(crate) fn decode_observed_addr_response(buf: &[u8]) -> Result<ObservedAddrResponse, &'static str> {
    if buf.len() != OBSERVED_ADDR_RESPONSE_LEN {
        return Err("invalid_observed_addr_response_len");
    }
    if buf[0..4] != OBSERVED_ADDR_MAGIC {
        return Err("invalid_observed_addr_magic");
    }
    if buf[4] != OBSERVED_ADDR_VERSION {
        return Err("unsupported_observed_addr_version");
    }
    if buf[5] != OBSERVED_ADDR_MSG_RESPONSE {
        return Err("invalid_observed_addr_msg_type");
    }
    let mut tx_id = [0u8; 16];
    tx_id.copy_from_slice(&buf[8..24]);
    let ip = match buf[6] {
        4 => IpAddr::V4(Ipv4Addr::new(buf[24], buf[25], buf[26], buf[27])),
        6 => {
            let octets: [u8; 16] = buf[24..40].try_into().unwrap();
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return Err("invalid_observed_addr_family"),
    };
    let port = u16::from_be_bytes([buf[40], buf[41]]);
    if port == 0 {
        return Err("zero_observed_addr_port");
    }
    let server_unix_ms = i64::from_be_bytes(buf[42..50].try_into().unwrap());
    Ok(ObservedAddrResponse {
        tx_id,
        observed: SocketAddr::new(ip, port),
        server_unix_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_response_framing_strictly_validated() {
        let tx = [0x9au8; 16];
        let inst = [0x11u8; 16];
        let req = encode_observed_addr_request(tx, Some(inst));
        assert_eq!(req.len(), OBSERVED_ADDR_REQUEST_LEN);
        assert_eq!(&req[0..4], b"MOA1");
        assert_eq!(req[4], 1);
        assert_eq!(req[5], 1);
        assert_eq!(&req[8..24], &tx);
        assert_eq!(&req[24..40], &inst);

        let mut resp = [0u8; OBSERVED_ADDR_RESPONSE_LEN];
        resp[0..4].copy_from_slice(b"MOA1");
        resp[4] = 1;
        resp[5] = 2;
        resp[6] = 4;
        resp[8..24].copy_from_slice(&tx);
        resp[24..28].copy_from_slice(&[198, 16, 10, 5]);
        resp[40..42].copy_from_slice(&45678u16.to_be_bytes());
        resp[42..50].copy_from_slice(&1_760_000_000_000i64.to_be_bytes());

        let parsed = decode_observed_addr_response(&resp).unwrap();
        assert_eq!(parsed.tx_id, tx);
        assert_eq!(parsed.observed, "198.16.10.5:45678".parse().unwrap());

        assert!(decode_observed_addr_response(&resp[..51]).is_err());
        let mut zero_port = resp;
        zero_port[40..42].copy_from_slice(&0u16.to_be_bytes());
        assert!(decode_observed_addr_response(&zero_port).is_err());
    }
}
