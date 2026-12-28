#[derive(Eq, PartialEq, Copy, Clone, Debug)]
pub enum Protocol {
    /// 注册请求
    RegistrationRequest,
    /// 注册响应
    RegistrationResponse,
    /// 拉取设备列表
    PullDeviceList,
    /// 推送设备列表
    PushDeviceList,
    /// 和服务端握手
    HandshakeRequest,
    HandshakeResponse,
    /// 客户端上报状态
    ClientStatusInfo,
    // Permanently retired protocol numbers (Phase 5 P5-03): NEVER reuse.
    ReservedRetiredPunchRequest,
    ReservedRetiredPunchAck,
    ReservedRetiredPunchStart,
    ReservedRetiredPunchResult,
    ReservedRetiredPunchCancel,
    DeviceAuthRequest,
    DeviceAuthAck,
    DeviceAuthChallenge,
    DeviceAuthProof,
    DeviceRenameRequest,
    DeviceRenameResponse,
    DebugCollectRequest,
    DebugCollectResponse,
    DebugWatchStartRequest,
    DebugWatchStartResponse,
    DebugWatchStopRequest,
    DebugWatchStopResponse,
    DebugWatchEvent,
    ReservedRetiredGatewayReportRequest,
    ReservedRetiredGatewayReportAck,
    GatewayConnectHello,
    GatewayConnectAck,
    RefreshGatewayGrantRequest,
    RefreshGatewayGrantResponse,
    DnsQueryRequest,
    DnsQueryResponse,
    ManifestShadowPull,
    ManifestShadowResponse,
    GatewayMgmtHello,
    GatewayMgmtChallenge,
    GatewayMgmtAuth,
    GatewayMgmtWelcome,
    GatewayMgmtHeartbeat,
    GatewayMgmtHeartbeatAck,
    GatewayMgmtRevocationBatch,
    GatewayMgmtRevocationAck,
    GatewayMgmtManifestHint,
    GatewayManifestHint,
    GatewayMgmtManifestHintBatch,
    Unknown(u8),
}

impl From<u8> for Protocol {
    fn from(value: u8) -> Self {
        match value {
            1 => Self::RegistrationRequest,
            2 => Self::RegistrationResponse,
            3 => Self::PullDeviceList,
            4 => Self::PushDeviceList,
            5 => Self::HandshakeRequest,
            6 => Self::HandshakeResponse,
            9 => Self::ClientStatusInfo,
            10 => Self::ReservedRetiredPunchRequest,
            11 => Self::ReservedRetiredPunchAck,
            12 => Self::ReservedRetiredPunchStart,
            13 => Self::ReservedRetiredPunchResult,
            14 => Self::ReservedRetiredPunchCancel,
            15 => Self::DeviceAuthRequest,
            16 => Self::DeviceAuthAck,
            23 => Self::DeviceAuthChallenge,
            24 => Self::DeviceAuthProof,
            27 => Self::DeviceRenameRequest,
            28 => Self::DeviceRenameResponse,
            29 => Self::DebugCollectRequest,
            30 => Self::DebugCollectResponse,
            31 => Self::DebugWatchStartRequest,
            32 => Self::DebugWatchStartResponse,
            33 => Self::DebugWatchStopRequest,
            34 => Self::DebugWatchStopResponse,
            35 => Self::DebugWatchEvent,
            17 => Self::ReservedRetiredGatewayReportRequest,
            18 => Self::ReservedRetiredGatewayReportAck,
            19 => Self::GatewayConnectHello,
            20 => Self::GatewayConnectAck,
            21 => Self::RefreshGatewayGrantRequest,
            22 => Self::RefreshGatewayGrantResponse,
            25 => Self::DnsQueryRequest,
            26 => Self::DnsQueryResponse,
            36 => Self::ManifestShadowPull,
            37 => Self::ManifestShadowResponse,
            38 => Self::GatewayMgmtHello,
            39 => Self::GatewayMgmtChallenge,
            40 => Self::GatewayMgmtAuth,
            41 => Self::GatewayMgmtWelcome,
            42 => Self::GatewayMgmtHeartbeat,
            43 => Self::GatewayMgmtHeartbeatAck,
            44 => Self::GatewayMgmtRevocationBatch,
            45 => Self::GatewayMgmtRevocationAck,
            46 => Self::GatewayMgmtManifestHint,
            47 => Self::GatewayManifestHint,
            48 => Self::GatewayMgmtManifestHintBatch,
            val => Self::Unknown(val),
        }
    }
}

impl Into<u8> for Protocol {
    fn into(self) -> u8 {
        match self {
            Self::RegistrationRequest => 1,
            Self::RegistrationResponse => 2,
            Self::PullDeviceList => 3,
            Self::PushDeviceList => 4,
            Self::HandshakeRequest => 5,
            Self::HandshakeResponse => 6,
            Self::ClientStatusInfo => 9,
            Self::ReservedRetiredPunchRequest => 10,
            Self::ReservedRetiredPunchAck => 11,
            Self::ReservedRetiredPunchStart => 12,
            Self::ReservedRetiredPunchResult => 13,
            Self::ReservedRetiredPunchCancel => 14,
            Self::DeviceAuthRequest => 15,
            Self::DeviceAuthAck => 16,
            Self::DeviceAuthChallenge => 23,
            Self::DeviceAuthProof => 24,
            Self::DeviceRenameRequest => 27,
            Self::DeviceRenameResponse => 28,
            Self::DebugCollectRequest => 29,
            Self::DebugCollectResponse => 30,
            Self::DebugWatchStartRequest => 31,
            Self::DebugWatchStartResponse => 32,
            Self::DebugWatchStopRequest => 33,
            Self::DebugWatchStopResponse => 34,
            Self::DebugWatchEvent => 35,
            Self::ReservedRetiredGatewayReportRequest => 17,
            Self::ReservedRetiredGatewayReportAck => 18,
            Self::GatewayConnectHello => 19,
            Self::GatewayConnectAck => 20,
            Self::RefreshGatewayGrantRequest => 21,
            Self::RefreshGatewayGrantResponse => 22,
            Self::DnsQueryRequest => 25,
            Self::DnsQueryResponse => 26,
            Self::ManifestShadowPull => 36,
            Self::ManifestShadowResponse => 37,
            Self::GatewayMgmtHello => 38,
            Self::GatewayMgmtChallenge => 39,
            Self::GatewayMgmtAuth => 40,
            Self::GatewayMgmtWelcome => 41,
            Self::GatewayMgmtHeartbeat => 42,
            Self::GatewayMgmtHeartbeatAck => 43,
            Self::GatewayMgmtRevocationBatch => 44,
            Self::GatewayMgmtRevocationAck => 45,
            Self::GatewayMgmtManifestHint => 46,
            Self::GatewayManifestHint => 47,
            Self::GatewayMgmtManifestHintBatch => 48,
            Self::Unknown(val) => val,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Protocol;

    #[test]
    fn retired_protocol_numbers_are_permanently_locked() {
        let retired = [
            (10u8, Protocol::ReservedRetiredPunchRequest),
            (11u8, Protocol::ReservedRetiredPunchAck),
            (12u8, Protocol::ReservedRetiredPunchStart),
            (13u8, Protocol::ReservedRetiredPunchResult),
            (14u8, Protocol::ReservedRetiredPunchCancel),
            (17u8, Protocol::ReservedRetiredGatewayReportRequest),
            (18u8, Protocol::ReservedRetiredGatewayReportAck),
        ];
        for (raw, expect) in retired {
            assert_eq!(Protocol::from(raw), expect);
            let back: u8 = expect.into();
            assert_eq!(back, raw);
        }
        let active = [
            (15u8, Protocol::DeviceAuthRequest),
            (16u8, Protocol::DeviceAuthAck),
            (23u8, Protocol::DeviceAuthChallenge),
            (24u8, Protocol::DeviceAuthProof),
            (27u8, Protocol::DeviceRenameRequest),
            (28u8, Protocol::DeviceRenameResponse),
            (29u8, Protocol::DebugCollectRequest),
            (30u8, Protocol::DebugCollectResponse),
            (31u8, Protocol::DebugWatchStartRequest),
            (32u8, Protocol::DebugWatchStartResponse),
            (33u8, Protocol::DebugWatchStopRequest),
            (34u8, Protocol::DebugWatchStopResponse),
            (35u8, Protocol::DebugWatchEvent),
            (21u8, Protocol::RefreshGatewayGrantRequest),
            (22u8, Protocol::RefreshGatewayGrantResponse),
            (25u8, Protocol::DnsQueryRequest),
            (26u8, Protocol::DnsQueryResponse),
            (36u8, Protocol::ManifestShadowPull),
            (37u8, Protocol::ManifestShadowResponse),
        ];
        for (raw, expect) in active {
            assert_eq!(Protocol::from(raw), expect);
            let back: u8 = expect.into();
            assert_eq!(back, raw);
            assert!(
                !retired.iter().any(|(r, _)| *r == raw),
                "active protocol {} collided with retired number",
                raw
            );
        }
    }

    #[test]
    fn unknown_protocol_passthrough() {
        let p = Protocol::from(200);
        assert_eq!(p, Protocol::Unknown(200));
        let back: u8 = p.into();
        assert_eq!(back, 200);
    }
}
