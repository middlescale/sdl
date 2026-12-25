use std::net::Ipv4Addr;
use std::{fmt, io};

#[derive(Eq, PartialEq, Copy, Clone, Debug)]
pub enum Protocol {
    /// ping请求
    /*
         0                                            15                                              31
         0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5  6  7  8  9  0  1
        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
        |              time                          |                    echo                        |
        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    */
    Ping,
    /*
         0                                            15                                              31
         0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5  6  7  8  9  0  1
        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
        |              time                          |                    echo                        |
        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    */
    Pong,
    /// 打洞请求
    PunchRequest,
    /// 打洞响应
    PunchResponse,
    ///获取对端看到的地址
    AddrRequest,
    AddrResponse,
    /// Phase 2 SIGMA-I 受限对端认证握手与 §6.3 单向快照补齐分片
    PeerHandshakeInit,
    PeerHandshakeResp,
    PeerHandshakeConfirm,
    PeerManifestChunk,
    PeerHandshakeAck,
    /// Phase 3 端到端加密自主打洞协调（仅 BusinessAuthorized 会话解密后处理）
    PeerPunchOffer,
    PeerPunchAnswer,
    PeerPunchCancel,
    /// Phase 4 已认证 Peer 间按需签名快照同步（仅 BusinessAuthorized 会话解密后处理）
    PeerManifestSyncRequest,
    PeerManifestSyncChunk,
    Unknown(u8),
}

impl From<u8> for Protocol {
    fn from(value: u8) -> Self {
        match value {
            1 => Protocol::Ping,
            2 => Protocol::Pong,
            3 => Protocol::PunchRequest,
            4 => Protocol::PunchResponse,
            5 => Protocol::AddrRequest,
            6 => Protocol::AddrResponse,
            7 => Protocol::PeerHandshakeInit,
            8 => Protocol::PeerHandshakeResp,
            9 => Protocol::PeerHandshakeConfirm,
            10 => Protocol::PeerManifestChunk,
            11 => Protocol::PeerHandshakeAck,
            12 => Protocol::PeerPunchOffer,
            13 => Protocol::PeerPunchAnswer,
            14 => Protocol::PeerPunchCancel,
            15 => Protocol::PeerManifestSyncRequest,
            16 => Protocol::PeerManifestSyncChunk,
            val => Protocol::Unknown(val),
        }
    }
}

impl Into<u8> for Protocol {
    fn into(self) -> u8 {
        match self {
            Protocol::Ping => 1,
            Protocol::Pong => 2,
            Protocol::PunchRequest => 3,
            Protocol::PunchResponse => 4,
            Protocol::AddrRequest => 5,
            Protocol::AddrResponse => 6,
            Protocol::PeerHandshakeInit => 7,
            Protocol::PeerHandshakeResp => 8,
            Protocol::PeerHandshakeConfirm => 9,
            Protocol::PeerManifestChunk => 10,
            Protocol::PeerHandshakeAck => 11,
            Protocol::PeerPunchOffer => 12,
            Protocol::PeerPunchAnswer => 13,
            Protocol::PeerPunchCancel => 14,
            Protocol::PeerManifestSyncRequest => 15,
            Protocol::PeerManifestSyncChunk => 16,
            Protocol::Unknown(val) => val,
        }
    }
}

pub enum ControlPacket<B> {
    PingPacket(PingPacket<B>),
    PongPacket(PongPacket<B>),
    PunchRequest,
    PunchResponse,
    AddrRequest,
    AddrResponse(AddrPacket<B>),
    PeerPunchOffer(B),
    PeerPunchAnswer(B),
    PeerPunchCancel(B),
    PeerManifestSyncRequest(B),
    PeerManifestSyncChunk(B),
}

impl<B: AsRef<[u8]>> ControlPacket<B> {
    pub fn new(protocol: u8, buffer: B) -> io::Result<ControlPacket<B>> {
        match Protocol::from(protocol) {
            Protocol::Ping => Ok(ControlPacket::PingPacket(PingPacket::new(buffer)?)),
            Protocol::Pong => Ok(ControlPacket::PongPacket(PongPacket::new(buffer)?)),
            Protocol::PunchRequest => Ok(ControlPacket::PunchRequest),
            Protocol::PunchResponse => Ok(ControlPacket::PunchResponse),
            Protocol::AddrRequest => Ok(ControlPacket::AddrRequest),
            Protocol::AddrResponse => Ok(ControlPacket::AddrResponse(AddrPacket::new(buffer)?)),
            Protocol::PeerPunchOffer => Ok(ControlPacket::PeerPunchOffer(buffer)),
            Protocol::PeerPunchAnswer => Ok(ControlPacket::PeerPunchAnswer(buffer)),
            Protocol::PeerPunchCancel => Ok(ControlPacket::PeerPunchCancel(buffer)),
            Protocol::PeerManifestSyncRequest => Ok(ControlPacket::PeerManifestSyncRequest(buffer)),
            Protocol::PeerManifestSyncChunk => Ok(ControlPacket::PeerManifestSyncChunk(buffer)),
            Protocol::PeerHandshakeInit
            | Protocol::PeerHandshakeResp
            | Protocol::PeerHandshakeConfirm
            | Protocol::PeerManifestChunk
            | Protocol::PeerHandshakeAck
            | Protocol::Unknown(_) => Err(io::Error::new(io::ErrorKind::InvalidData, "Unsupported")),
        }
    }
}

pub const PING_MANIFEST_HINT_MAGIC: &[u8; 4] = b"MMH1";
pub const PING_MANIFEST_HINT_SUFFIX_LEN: usize = 20;

/// 网络探针
pub struct PingPacket<B> {
    buffer: B,
}

pub type PongPacket<B> = PingPacket<B>;

impl<B: AsRef<[u8]>> PingPacket<B> {
    pub fn new(buffer: B) -> io::Result<PingPacket<B>> {
        let len = buffer.as_ref().len();
        if len < 4 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "len < 4"));
        }
        Ok(PingPacket { buffer })
    }
}

impl<B: AsRef<[u8]>> PingPacket<B> {
    pub fn time(&self) -> u16 {
        u16::from_be_bytes(self.buffer.as_ref()[..2].try_into().unwrap())
    }
    pub fn epoch(&self) -> u16 {
        u16::from_be_bytes(self.buffer.as_ref()[2..4].try_into().unwrap())
    }
    /// Reads the optional Phase 4 `MMH1` 20-byte `(revision, issuance_seq)`
    /// manifest summary suffix appended after the legacy 4-byte ping header.
    pub fn manifest_hint(&self) -> Option<(u64, u64)> {
        let buf = self.buffer.as_ref();
        if buf.len() < 4 + PING_MANIFEST_HINT_SUFFIX_LEN {
            return None;
        }
        if &buf[4..8] != PING_MANIFEST_HINT_MAGIC {
            return None;
        }
        let revision = u64::from_be_bytes(buf[8..16].try_into().ok()?);
        let issuance_seq = u64::from_be_bytes(buf[16..24].try_into().ok()?);
        Some((revision, issuance_seq))
    }
}

impl<B: AsRef<[u8]> + AsMut<[u8]>> PingPacket<B> {
    pub fn set_time(&mut self, time: u16) {
        self.buffer.as_mut()[..2].copy_from_slice(&time.to_be_bytes())
    }
    pub fn set_epoch(&mut self, epoch: u16) {
        self.buffer.as_mut()[2..4].copy_from_slice(&epoch.to_be_bytes())
    }
    pub fn set_manifest_hint(&mut self, revision: u64, issuance_seq: u64) {
        let buf = self.buffer.as_mut();
        if buf.len() < 4 + PING_MANIFEST_HINT_SUFFIX_LEN {
            return;
        }
        buf[4..8].copy_from_slice(PING_MANIFEST_HINT_MAGIC);
        buf[8..16].copy_from_slice(&revision.to_be_bytes());
        buf[16..24].copy_from_slice(&issuance_seq.to_be_bytes());
    }
}

impl<B: AsRef<[u8]>> fmt::Debug for PingPacket<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PingPacket")
            .field("time", &self.time())
            .field("epoch", &self.epoch())
            .finish()
    }
}

pub struct AddrPacket<B> {
    buffer: B,
}

impl<B: AsRef<[u8]>> AddrPacket<B> {
    pub fn new(buffer: B) -> io::Result<AddrPacket<B>> {
        let len = buffer.as_ref().len();
        if len < 6 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "len < 6"));
        }
        Ok(AddrPacket { buffer })
    }
    pub fn ipv4(&self) -> Ipv4Addr {
        let buf = self.buffer.as_ref();
        Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3])
    }
    pub fn port(&self) -> u16 {
        u16::from_be_bytes(self.buffer.as_ref()[4..6].try_into().unwrap())
    }
}

impl<B: AsRef<[u8]> + AsMut<[u8]>> AddrPacket<B> {
    pub fn set_ipv4(&mut self, ip: Ipv4Addr) {
        self.buffer.as_mut()[..4].copy_from_slice(&ip.octets())
    }
    pub fn set_port(&mut self, port: u16) {
        self.buffer.as_mut()[4..6].copy_from_slice(&port.to_be_bytes())
    }
}

impl<B: AsRef<[u8]>> fmt::Debug for AddrPacket<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddrPacket")
            .field("ipv4", &self.ipv4())
            .field("port", &self.port())
            .finish()
    }
}
