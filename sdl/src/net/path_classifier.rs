//! Native OS route classification for SDL-ARCH-005 (LAN-first path selection).
//!
//! Queries the operating system's real routing decision for a peer UDP endpoint
//! without spawning subprocesses and without blocking the packet hot path.
//!
//! Platform backends:
//! - Linux: `AF_NETLINK` (`NETLINK_ROUTE` / `RTM_GETROUTE` + `RTM_GETLINK`)
//! - macOS: `PF_ROUTE` (`RTM_GET`) + `getifaddrs`
//! - Windows: `GetBestRoute2` + `GetIfEntry2`
//! - Other targets: degrade safely to `PathClass::Unknown`.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use parking_lot::Mutex;

use crate::data_plane::route_state::PathClass;
use crate::data_plane::route_table::RouteTable;
use crate::transport::TransportEndpoint;
use crate::util::StopManager;

const CLASSIFIER_QUEUE_CAPACITY: usize = 64;

/// Actual egress socket constraint observed on the SDL UDP socket.
///
/// Crucially, `transport/socket/mod.rs` only applies `set_ip_unicast_if` to
/// IPv4-only sockets (not dual-stack IPv6 sockets), and macOS/Windows socket
/// options (`bind_device_by_index_v4` / `IP_UNICAST_IF`) only constrain IPv4.
/// This struct mirrors the real socket binding rather than fabricating an
/// IPv6 constraint from an IPv4 interface setting.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct SocketEgressConstraint {
    pub(crate) linux_bound_if_v4: Option<String>,
    pub(crate) bound_if_index_v4: Option<u32>,
    pub(crate) sdl_tun_name: Option<String>,
}

impl SocketEgressConstraint {
    pub(crate) fn for_address_family(&self, addr: SocketAddr) -> AddressEgressConstraint {
        match addr {
            SocketAddr::V4(_) => AddressEgressConstraint {
                linux_bound_if: self.linux_bound_if_v4.clone(),
                bound_if_index: self.bound_if_index_v4,
                ipv6_scope_id: 0,
                sdl_tun_name: self.sdl_tun_name.clone(),
            },
            SocketAddr::V6(v6) => AddressEgressConstraint {
                // Baseline bind_udp_ops / unix.rs / windows.rs never bind IPv6
                // sockets to an IPv4 interface option; respect real scope_id.
                linux_bound_if: None,
                bound_if_index: None,
                ipv6_scope_id: v6.scope_id(),
                sdl_tun_name: self.sdl_tun_name.clone(),
            },
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct AddressEgressConstraint {
    pub(crate) linux_bound_if: Option<String>,
    pub(crate) bound_if_index: Option<u32>,
    pub(crate) ipv6_scope_id: u32,
    pub(crate) sdl_tun_name: Option<String>,
}

pub(crate) type ClassifierFn =
    Arc<dyn Fn(SocketAddr, &AddressEgressConstraint) -> PathClass + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct InflightKey {
    endpoint: TransportEndpoint,
    constraint: AddressEgressConstraint,
    underlay_gen: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TargetRef {
    peer_ip: Ipv4Addr,
    path_id: u64,
}

struct InflightEntry {
    query_seq: u64,
    targets: Vec<TargetRef>,
}

struct ClassificationJob {
    key: InflightKey,
    query_seq: u64,
}

/// Asynchronous, deduplicated, bounded-concurrency route classifier worker.
/// Never acquires `RouteTable` locks while querying the OS, and never wakes
/// up when idle.
#[derive(Clone)]
pub(crate) struct PathClassificationWorker {
    route_table: Arc<RouteTable>,
    classifier: ClassifierFn,
    query_seq: Arc<AtomicU64>,
    /// Tracks ONLY queued (not-yet-started) jobs so an already-executing query
    /// never accepts newly recreated paths.
    queued: Arc<Mutex<HashMap<InflightKey, InflightEntry>>>,
    tx: Arc<Mutex<Option<SyncSender<ClassificationJob>>>>,
}

impl PathClassificationWorker {
    pub(crate) fn new(route_table: Arc<RouteTable>) -> Self {
        Self::with_classifier(route_table, Arc::new(classify_endpoint_os))
    }

    pub(crate) fn with_classifier(
        route_table: Arc<RouteTable>,
        classifier: ClassifierFn,
    ) -> Self {
        Self {
            route_table,
            classifier,
            query_seq: Arc::new(AtomicU64::new(1)),
            queued: Arc::new(Mutex::new(HashMap::new())),
            tx: Arc::new(Mutex::new(None)),
        }
    }

    pub(crate) fn start(&self, stop_manager: StopManager) -> anyhow::Result<()> {
        let (tx, rx) = mpsc::sync_channel::<ClassificationJob>(CLASSIFIER_QUEUE_CAPACITY);
        *self.tx.lock() = Some(tx);
        let clear_tx = self.tx.clone();
        let worker = stop_manager.add_listener("pathClassifier".into(), move || {
            clear_tx.lock().take();
        })?;
        let this = self.clone();
        thread::Builder::new()
            .name("pathClassifier".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    this.execute_job(job);
                }
                this.queued.lock().clear();
                worker.stop_self();
            })?;
        Ok(())
    }

    /// Enqueues an asynchronous classification lookup for `(peer_ip, endpoint,
    /// path_id)`. Duplicate requests for the same `(endpoint, constraint,
    /// underlay_gen)` are coalesced ONLY while still queued (never after
    /// execution begins) and NEVER across a recreated `path_id` for the same
    /// peer.
    pub(crate) fn enqueue(
        &self,
        peer_ip: Ipv4Addr,
        endpoint: TransportEndpoint,
        underlay_gen: u64,
        path_id: u64,
        egress: &SocketEgressConstraint,
    ) -> bool {
        let tx = {
            let guard = self.tx.lock();
            let Some(tx) = guard.as_ref() else {
                return false;
            };
            tx.clone()
        };
        let constraint = egress.for_address_family(endpoint.addr);
        let key = InflightKey {
            endpoint,
            constraint,
            underlay_gen,
        };
        let target = TargetRef { peer_ip, path_id };
        let new_job_seq = {
            let mut queued = self.queued.lock();
            if let Some(entry) = queued.get_mut(&key) {
                if entry.targets.contains(&target) {
                    return true;
                }
                let recreated_same_peer = entry.targets.iter().any(|t| t.peer_ip == peer_ip);
                if !recreated_same_peer {
                    entry.targets.push(target);
                    return true;
                }
                // Same peer recreated this endpoint with a brand-new path_id:
                // supersede the stale queued entry with a fresh query_started_at.
                let seq = self.query_seq.fetch_add(1, Ordering::Relaxed);
                *entry = InflightEntry {
                    query_seq: seq,
                    targets: vec![target],
                };
                seq
            } else {
                let seq = self.query_seq.fetch_add(1, Ordering::Relaxed);
                queued.insert(
                    key.clone(),
                    InflightEntry {
                        query_seq: seq,
                        targets: vec![target],
                    },
                );
                seq
            }
        };
        let job = ClassificationJob {
            key: key.clone(),
            query_seq: new_job_seq,
        };
        match tx.try_send(job) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                let mut queued = self.queued.lock();
                if queued.get(&key).is_some_and(|e| e.query_seq == new_job_seq) {
                    queued.remove(&key);
                }
                false
            }
        }
    }

    fn execute_job(&self, job: ClassificationJob) {
        // Detach targets BEFORE invoking the OS classifier so any path created
        // while this query runs cannot piggyback onto an older query_started_at.
        let targets = {
            let mut queued = self.queued.lock();
            match queued.get(&job.key) {
                Some(entry) if entry.query_seq == job.query_seq => {
                    queued.remove(&job.key).map(|e| e.targets).unwrap_or_default()
                }
                _ => return,
            }
        };
        if targets.is_empty() {
            return;
        }
        let query_started_at = Instant::now();
        let class = (self.classifier)(job.key.endpoint.addr, &job.key.constraint);
        let now = Instant::now();
        for target in targets {
            self.route_table.apply_classification_at(
                target.peer_ip,
                job.key.endpoint,
                job.key.underlay_gen,
                target.path_id,
                job.query_seq,
                query_started_at,
                class,
                now,
            );
        }
    }
}

/// Synchronous OS route classification entry point.
/// Always runs on a background worker thread, never on the packet hot path.
pub(crate) fn classify_endpoint_os(
    addr: SocketAddr,
    constraint: &AddressEgressConstraint,
) -> PathClass {
    let ip = addr.ip();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return PathClass::Unknown;
    }
    #[cfg(target_os = "linux")]
    {
        linux::classify_endpoint(addr, constraint)
    }
    #[cfg(target_os = "macos")]
    {
        macos::classify_endpoint(addr, constraint)
    }
    #[cfg(target_os = "windows")]
    {
        windows::classify_endpoint(addr, constraint)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = constraint;
        PathClass::Unknown
    }
}

fn is_known_tunnel_interface_name(name: &str, sdl_tun_name: Option<&str>) -> bool {
    if sdl_tun_name.is_some_and(|tun| !tun.is_empty() && tun.eq_ignore_ascii_case(name)) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    for prefix in [
        "lo",
        "tun",
        "tap",
        "utun",
        "wg",
        "tailscale",
        "ts",
        "zt",
        "ppp",
        "ipsec",
        "gif",
        "stf",
        "gre",
        "ipip",
        "sit",
        "ip6tnl",
        "vti",
        "xfrm",
        "mihomo",
        "clash",
        "sing-tun",
        "sdl-tun",
        "vtc",
        "wintun",
        "llw",
        "awdl",
        "anpi",
    ] {
        if lower == prefix || lower.starts_with(prefix) && lower[prefix.len()..].chars().next().is_some_and(|c| c.is_ascii_digit() || c == '-' || c == '_') {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{is_known_tunnel_interface_name, AddressEgressConstraint};
    use crate::data_plane::route_state::PathClass;
    use std::ffi::{CStr, CString};
    use std::mem;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::ptr;

    const NLMSG_ERROR: u16 = 2;
    const RTM_NEWLINK: u16 = 16;
    const RTM_GETLINK: u16 = 18;
    const RTM_NEWROUTE: u16 = 24;
    const RTM_GETROUTE: u16 = 26;
    const NLM_F_REQUEST: u16 = 0x01;
    const RTN_UNICAST: u8 = 1;
    const RTM_F_LOOKUP_TABLE: u32 = 0x1000;
    const RTA_DST: u16 = 1;
    const RTA_OIF: u16 = 4;
    const RTA_GATEWAY: u16 = 5;
    const RTA_PREFSRC: u16 = 7;
    const RTA_MULTIPATH: u16 = 9;
    const RTA_TABLE: u16 = 15;
    const RTA_VIA: u16 = 18;
    const IFLA_IFNAME: u16 = 3;
    const IFLA_LINKINFO: u16 = 18;
    const IFLA_INFO_KIND: u16 = 1;
    const ARPHRD_ETHER: u16 = 1;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NlMsgHdr {
        nlmsg_len: u32,
        nlmsg_type: u16,
        nlmsg_flags: u16,
        nlmsg_seq: u32,
        nlmsg_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RtMsg {
        rtm_family: u8,
        rtm_dst_len: u8,
        rtm_src_len: u8,
        rtm_tos: u8,
        rtm_table: u8,
        rtm_protocol: u8,
        rtm_scope: u8,
        rtm_type: u8,
        rtm_flags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IfInfoMsg {
        ifi_family: u8,
        ifi_pad: u8,
        ifi_type: u16,
        ifi_index: i32,
        ifi_flags: u32,
        ifi_change: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RtAttr {
        rta_len: u16,
        rta_type: u16,
    }

    fn nlmsg_align(len: usize) -> usize {
        (len + 3) & !3
    }

    fn push_rta(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
        let len = mem::size_of::<RtAttr>() + payload.len();
        let attr = RtAttr {
            rta_len: len as u16,
            rta_type,
        };
        let attr_bytes = unsafe {
            std::slice::from_raw_parts(&attr as *const RtAttr as *const u8, mem::size_of::<RtAttr>())
        };
        buf.extend_from_slice(attr_bytes);
        buf.extend_from_slice(payload);
        let pad = nlmsg_align(len) - len;
        buf.resize(buf.len() + pad, 0);
    }

    fn iter_rtattrs(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
        std::iter::from_fn(move || {
            let hdr_len = mem::size_of::<RtAttr>();
            if data.len() < hdr_len {
                return None;
            }
            let attr = unsafe { ptr::read_unaligned(data.as_ptr() as *const RtAttr) };
            let rta_len = attr.rta_len as usize;
            if rta_len < hdr_len || rta_len > data.len() {
                return None;
            }
            let payload = &data[hdr_len..rta_len];
            let step = nlmsg_align(rta_len).min(data.len());
            data = &data[step..];
            Some((attr.rta_type & 0x3fff, payload))
        })
    }

    struct NetlinkSocket {
        fd: libc::c_int,
    }

    impl NetlinkSocket {
        fn open() -> Option<Self> {
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    libc::NETLINK_ROUTE,
                )
            };
            if fd < 0 {
                return None;
            }
            let timeout = libc::timeval {
                tv_sec: 0,
                tv_usec: 500_000,
            };
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    &timeout as *const libc::timeval as *const libc::c_void,
                    mem::size_of::<libc::timeval>() as libc::socklen_t,
                );
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDTIMEO,
                    &timeout as *const libc::timeval as *const libc::c_void,
                    mem::size_of::<libc::timeval>() as libc::socklen_t,
                );
            }
            let mut local: libc::sockaddr_nl = unsafe { mem::zeroed() };
            local.nl_family = libc::AF_NETLINK as u16;
            let rc = unsafe {
                libc::bind(
                    fd,
                    &local as *const libc::sockaddr_nl as *const libc::sockaddr,
                    mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                unsafe { libc::close(fd) };
                return None;
            }
            Some(Self { fd })
        }

        fn request(&self, req: &[u8]) -> Option<Vec<u8>> {
            let sent = unsafe {
                libc::send(
                    self.fd,
                    req.as_ptr() as *const libc::c_void,
                    req.len(),
                    0,
                )
            };
            if sent as usize != req.len() {
                return None;
            }
            let mut resp = vec![0u8; 8192];
            let n = unsafe {
                libc::recv(
                    self.fd,
                    resp.as_mut_ptr() as *mut libc::c_void,
                    resp.len(),
                    0,
                )
            };
            if n <= 0 {
                return None;
            }
            resp.truncate(n as usize);
            Some(resp)
        }
    }

    impl Drop for NetlinkSocket {
        fn drop(&mut self) {
            unsafe { libc::close(self.fd) };
        }
    }

    fn is_local_host_ip(target: IpAddr) -> bool {
        let mut ifap: *mut libc::ifaddrs = ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
            return false;
        }
        let mut found = false;
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            if !ifa.ifa_addr.is_null() {
                let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
                match (target, family) {
                    (IpAddr::V4(v4), libc::AF_INET) => {
                        let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                        let local = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        if local == v4 {
                            found = true;
                            break;
                        }
                    }
                    (IpAddr::V6(v6), libc::AF_INET6) => {
                        let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                        let local = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        if local == v6 {
                            found = true;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }
        unsafe { libc::freeifaddrs(ifap) };
        found
    }

    fn is_physical_lan_interface(
        nl: &NetlinkSocket,
        oif: u32,
        sdl_tun_name: Option<&str>,
    ) -> Option<bool> {
        let mut req = Vec::with_capacity(64);
        let hdr = NlMsgHdr {
            nlmsg_len: (mem::size_of::<NlMsgHdr>() + mem::size_of::<IfInfoMsg>()) as u32,
            nlmsg_type: RTM_GETLINK,
            nlmsg_flags: NLM_F_REQUEST,
            nlmsg_seq: 2,
            nlmsg_pid: 0,
        };
        let ifm = IfInfoMsg {
            ifi_family: libc::AF_UNSPEC as u8,
            ifi_pad: 0,
            ifi_type: 0,
            ifi_index: oif as i32,
            ifi_flags: 0,
            ifi_change: 0,
        };
        unsafe {
            req.extend_from_slice(std::slice::from_raw_parts(
                &hdr as *const NlMsgHdr as *const u8,
                mem::size_of::<NlMsgHdr>(),
            ));
            req.extend_from_slice(std::slice::from_raw_parts(
                &ifm as *const IfInfoMsg as *const u8,
                mem::size_of::<IfInfoMsg>(),
            ));
        }
        let resp = nl.request(&req)?;
        if resp.len() < mem::size_of::<NlMsgHdr>() + mem::size_of::<IfInfoMsg>() {
            return None;
        }
        let rhdr = unsafe { ptr::read_unaligned(resp.as_ptr() as *const NlMsgHdr) };
        if rhdr.nlmsg_type != RTM_NEWLINK {
            return None;
        }
        let rifm = unsafe {
            ptr::read_unaligned(
                resp.as_ptr().add(mem::size_of::<NlMsgHdr>()) as *const IfInfoMsg
            )
        };
        let flags = rifm.ifi_flags as i32;
        if (flags & libc::IFF_UP) == 0
            || (flags & libc::IFF_LOOPBACK) != 0
            || (flags & libc::IFF_POINTOPOINT) != 0
        {
            return Some(false);
        }
        if rifm.ifi_type != ARPHRD_ETHER {
            return Some(false);
        }
        let attr_offset = nlmsg_align(mem::size_of::<NlMsgHdr>())
            + nlmsg_align(mem::size_of::<IfInfoMsg>());
        let attr_end = (rhdr.nlmsg_len as usize).min(resp.len());
        let mut ifname = None;
        let mut link_kind = None;
        if attr_offset < attr_end {
            for (rta_type, payload) in iter_rtattrs(&resp[attr_offset..attr_end]) {
                if rta_type == IFLA_IFNAME {
                    if let Ok(cstr) = CStr::from_bytes_until_nul(payload) {
                        if let Ok(s) = cstr.to_str() {
                            ifname = Some(s.to_string());
                        }
                    }
                } else if rta_type == IFLA_LINKINFO {
                    for (sub_type, sub_payload) in iter_rtattrs(payload) {
                        if sub_type == IFLA_INFO_KIND {
                            if let Ok(cstr) = CStr::from_bytes_until_nul(sub_payload) {
                                if let Ok(s) = cstr.to_str() {
                                    link_kind = Some(s.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(kind) = link_kind.as_deref() {
            if matches!(
                kind,
                "tun"
                    | "wireguard"
                    | "gre"
                    | "gretap"
                    | "ip6gre"
                    | "ip6gretap"
                    | "ipip"
                    | "sit"
                    | "ip6tnl"
                    | "vti"
                    | "vti6"
                    | "xfrm"
                    | "vxlan"
                    | "geneve"
                    | "l2tp"
                    | "erspan"
                    | "ip6erspan"
                    | "dummy"
            ) {
                return Some(false);
            }
        }
        if let Some(name) = ifname.as_deref() {
            if is_known_tunnel_interface_name(name, sdl_tun_name) {
                return Some(false);
            }
            if std::path::Path::new(&format!("/sys/class/net/{name}/tun_flags")).exists() {
                return Some(false);
            }
        }
        Some(true)
    }

    pub(super) fn classify_endpoint(
        addr: SocketAddr,
        constraint: &AddressEgressConstraint,
    ) -> PathClass {
        let dst_ip = addr.ip();
        if is_local_host_ip(dst_ip) {
            return PathClass::Unknown;
        }
        let Some(nl) = NetlinkSocket::open() else {
            return PathClass::Unknown;
        };

        let mut req = Vec::with_capacity(96);
        let (family, dst_len, dst_bytes): (u8, u8, Vec<u8>) = match dst_ip {
            IpAddr::V4(v4) => (libc::AF_INET as u8, 32, v4.octets().to_vec()),
            IpAddr::V6(v6) => (libc::AF_INET6 as u8, 128, v6.octets().to_vec()),
        };

        let mut oif_constraint: Option<u32> = None;
        if let Some(ifname) = constraint.linux_bound_if.as_deref() {
            let Ok(cname) = CString::new(ifname) else {
                return PathClass::Unknown;
            };
            let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
            if idx == 0 {
                return PathClass::Unknown;
            }
            oif_constraint = Some(idx);
        } else if constraint.ipv6_scope_id != 0 {
            oif_constraint = Some(constraint.ipv6_scope_id);
        }

        let hdr = NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: RTM_GETROUTE,
            nlmsg_flags: NLM_F_REQUEST,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        };
        let rtm = RtMsg {
            rtm_family: family,
            rtm_dst_len: dst_len,
            rtm_src_len: 0,
            rtm_tos: 0,
            rtm_table: 0,
            rtm_protocol: 0,
            rtm_scope: 0,
            rtm_type: 0,
            rtm_flags: RTM_F_LOOKUP_TABLE,
        };
        unsafe {
            req.extend_from_slice(std::slice::from_raw_parts(
                &hdr as *const NlMsgHdr as *const u8,
                mem::size_of::<NlMsgHdr>(),
            ));
            req.extend_from_slice(std::slice::from_raw_parts(
                &rtm as *const RtMsg as *const u8,
                mem::size_of::<RtMsg>(),
            ));
        }
        push_rta(&mut req, RTA_DST, &dst_bytes);
        if let Some(oif) = oif_constraint {
            push_rta(&mut req, RTA_OIF, &oif.to_ne_bytes());
        }
        let total_len = req.len() as u32;
        req[0..4].copy_from_slice(&total_len.to_ne_bytes());

        let Some(resp) = nl.request(&req) else {
            return PathClass::Unknown;
        };
        if resp.len() < mem::size_of::<NlMsgHdr>() {
            return PathClass::Unknown;
        }
        let rhdr = unsafe { ptr::read_unaligned(resp.as_ptr() as *const NlMsgHdr) };
        if rhdr.nlmsg_type == NLMSG_ERROR || rhdr.nlmsg_type != RTM_NEWROUTE {
            return PathClass::Unknown;
        }
        let rt_offset = nlmsg_align(mem::size_of::<NlMsgHdr>());
        if resp.len() < rt_offset + mem::size_of::<RtMsg>() {
            return PathClass::Unknown;
        }
        let rrtm = unsafe { ptr::read_unaligned(resp.as_ptr().add(rt_offset) as *const RtMsg) };
        if rrtm.rtm_type != RTN_UNICAST {
            return PathClass::Unknown;
        }

        let attr_offset = rt_offset + nlmsg_align(mem::size_of::<RtMsg>());
        let attr_end = (rhdr.nlmsg_len as usize).min(resp.len());
        let mut oif: Option<u32> = None;
        let mut gateway: Option<IpAddr> = None;
        let mut prefsrc: Option<IpAddr> = None;
        let mut table_attr: Option<u32> = None;
        let mut has_via = false;
        let mut has_multipath = false;

        if attr_offset < attr_end {
            for (rta_type, payload) in iter_rtattrs(&resp[attr_offset..attr_end]) {
                match rta_type {
                    RTA_OIF if payload.len() >= 4 => {
                        oif = Some(u32::from_ne_bytes([
                            payload[0], payload[1], payload[2], payload[3],
                        ]));
                    }
                    RTA_TABLE if payload.len() >= 4 => {
                        table_attr = Some(u32::from_ne_bytes([
                            payload[0], payload[1], payload[2], payload[3],
                        ]));
                    }
                    RTA_GATEWAY => match (family as i32, payload.len()) {
                        (libc::AF_INET, 4) => {
                            gateway = Some(IpAddr::V4(Ipv4Addr::new(
                                payload[0], payload[1], payload[2], payload[3],
                            )));
                        }
                        (libc::AF_INET6, 16) => {
                            let mut b = [0u8; 16];
                            b.copy_from_slice(payload);
                            gateway = Some(IpAddr::V6(Ipv6Addr::from(b)));
                        }
                        _ => {}
                    },
                    RTA_PREFSRC => match (family as i32, payload.len()) {
                        (libc::AF_INET, 4) => {
                            prefsrc = Some(IpAddr::V4(Ipv4Addr::new(
                                payload[0], payload[1], payload[2], payload[3],
                            )));
                        }
                        (libc::AF_INET6, 16) => {
                            let mut b = [0u8; 16];
                            b.copy_from_slice(payload);
                            prefsrc = Some(IpAddr::V6(Ipv6Addr::from(b)));
                        }
                        _ => {}
                    },
                    RTA_VIA => has_via = true,
                    RTA_MULTIPATH => has_multipath = true,
                    _ => {}
                }
            }
        }

        if has_multipath {
            return PathClass::Unknown;
        }
        // When RTA_OIF is specified and no FIB route matches on that device,
        // Linux synthesizes an unrouted fallback with table == 0. Reject it so
        // an unreachable bound interface is never misclassified as LAN.
        let effective_table = table_attr.unwrap_or(u32::from(rrtm.rtm_table));
        if effective_table == 0 {
            return PathClass::Unknown;
        }
        if prefsrc == Some(dst_ip) {
            return PathClass::Unknown;
        }
        let Some(oif) = oif else {
            return PathClass::Unknown;
        };
        if let Some(expected_oif) = oif_constraint {
            if oif != expected_oif {
                return PathClass::Unknown;
            }
        }
        let Some(is_physical) =
            is_physical_lan_interface(&nl, oif, constraint.sdl_tun_name.as_deref())
        else {
            return PathClass::Unknown;
        };
        if !is_physical {
            return PathClass::Unknown;
        }
        if has_via {
            return PathClass::Routed;
        }
        if let Some(gw) = gateway {
            if gw != dst_ip {
                return PathClass::Routed;
            }
        }
        PathClass::Lan
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{is_known_tunnel_interface_name, AddressEgressConstraint};
    use crate::data_plane::route_state::PathClass;
    use std::ffi::CStr;
    use std::mem;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::ptr;

    const RTM_VERSION: u8 = 5;
    const RTM_GET: u8 = 0x4;
    const RTA_DST: i32 = 0x1;
    const RTA_GATEWAY: i32 = 0x2;
    const RTA_IFP: i32 = 0x10;
    const RTF_UP: i32 = 0x1;
    const RTF_GATEWAY: i32 = 0x2;
    const RTF_REJECT: i32 = 0x8;
    const RTF_BLACKHOLE: i32 = 0x1000;
    const RTF_LOCAL: i32 = 0x200000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RtMetrics {
        rmx_locks: u32,
        rmx_mtu: u32,
        rmx_hopcount: u32,
        rmx_expire: i32,
        rmx_recvpipe: u32,
        rmx_sendpipe: u32,
        rmx_ssthresh: u32,
        rmx_rtt: u32,
        rmx_rttvar: u32,
        rmx_pksent: u32,
        rmx_state: u32,
        rmx_filler: [u32; 3],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RtMsgHdr {
        rtm_msglen: u16,
        rtm_version: u8,
        rtm_type: u8,
        rtm_index: u16,
        _pad: u16,
        rtm_flags: i32,
        rtm_addrs: i32,
        rtm_pid: libc::pid_t,
        rtm_seq: i32,
        rtm_errno: i32,
        rtm_use: i32,
        rtm_inits: u32,
        rtm_rmx: RtMetrics,
    }

    fn sa_roundup(sa_len: usize) -> usize {
        if sa_len == 0 {
            4
        } else {
            1 + ((sa_len - 1) | 3)
        }
    }

    fn is_local_host_ip_and_if_ok(
        target: IpAddr,
        oif_index: u32,
        sdl_tun_name: Option<&str>,
    ) -> Option<bool> {
        let mut name_buf = [0 as libc::c_char; libc::IFNAMSIZ];
        let name_ptr = unsafe { libc::if_indextoname(oif_index, name_buf.as_mut_ptr()) };
        if name_ptr.is_null() {
            return None;
        }
        let ifname = unsafe { CStr::from_ptr(name_ptr) }.to_str().ok()?;
        if is_known_tunnel_interface_name(ifname, sdl_tun_name) {
            return Some(false);
        }

        let mut ifap: *mut libc::ifaddrs = ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
            return None;
        }
        let mut target_is_local = false;
        let mut iface_flags: Option<u32> = None;
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            if !ifa.ifa_name.is_null() {
                if let Ok(cur_name) = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_str() {
                    if cur_name == ifname {
                        iface_flags = Some(ifa.ifa_flags);
                    }
                }
            }
            if !ifa.ifa_addr.is_null() {
                let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
                match (target, family) {
                    (IpAddr::V4(v4), libc::AF_INET) => {
                        let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                        if Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)) == v4 {
                            target_is_local = true;
                        }
                    }
                    (IpAddr::V6(v6), libc::AF_INET6) => {
                        let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                        if Ipv6Addr::from(sin6.sin6_addr.s6_addr) == v6 {
                            target_is_local = true;
                        }
                    }
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }
        unsafe { libc::freeifaddrs(ifap) };
        if target_is_local {
            return Some(false);
        }
        let flags = iface_flags? as i32;
        if (flags & libc::IFF_UP) == 0
            || (flags & libc::IFF_LOOPBACK) != 0
            || (flags & libc::IFF_POINTOPOINT) != 0
        {
            return Some(false);
        }
        Some(true)
    }

    pub(super) fn classify_endpoint(
        addr: SocketAddr,
        constraint: &AddressEgressConstraint,
    ) -> PathClass {
        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
        if fd < 0 {
            return PathClass::Unknown;
        }
        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: 500_000,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &timeout as *const libc::timeval as *const libc::c_void,
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let pid = unsafe { libc::getpid() };
        let seq = 1i32;

        let mut buf = Vec::with_capacity(256);
        let mut hdr: RtMsgHdr = unsafe { mem::zeroed() };
        hdr.rtm_version = RTM_VERSION;
        hdr.rtm_type = RTM_GET;
        hdr.rtm_flags = RTF_UP;
        hdr.rtm_addrs = RTA_DST | RTA_IFP;
        hdr.rtm_pid = pid;
        hdr.rtm_seq = seq;
        unsafe {
            buf.extend_from_slice(std::slice::from_raw_parts(
                &hdr as *const RtMsgHdr as *const u8,
                mem::size_of::<RtMsgHdr>(),
            ));
        }

        match addr {
            SocketAddr::V4(v4) => {
                let mut sin: libc::sockaddr_in = unsafe { mem::zeroed() };
                sin.sin_len = mem::size_of::<libc::sockaddr_in>() as u8;
                sin.sin_family = libc::AF_INET as u8;
                sin.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
                unsafe {
                    buf.extend_from_slice(std::slice::from_raw_parts(
                        &sin as *const libc::sockaddr_in as *const u8,
                        mem::size_of::<libc::sockaddr_in>(),
                    ));
                }
                let pad = sa_roundup(mem::size_of::<libc::sockaddr_in>())
                    - mem::size_of::<libc::sockaddr_in>();
                buf.resize(buf.len() + pad, 0);
            }
            SocketAddr::V6(v6) => {
                let mut sin6: libc::sockaddr_in6 = unsafe { mem::zeroed() };
                sin6.sin6_len = mem::size_of::<libc::sockaddr_in6>() as u8;
                sin6.sin6_family = libc::AF_INET6 as u8;
                let mut octets = v6.ip().octets();
                // KAME embedded scope ID for link-local IPv6 in PF_ROUTE.
                if octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80 && constraint.ipv6_scope_id != 0
                {
                    let scope_be = (constraint.ipv6_scope_id as u16).to_be_bytes();
                    octets[2] = scope_be[0];
                    octets[3] = scope_be[1];
                }
                sin6.sin6_addr.s6_addr = octets;
                unsafe {
                    buf.extend_from_slice(std::slice::from_raw_parts(
                        &sin6 as *const libc::sockaddr_in6 as *const u8,
                        mem::size_of::<libc::sockaddr_in6>(),
                    ));
                }
                let pad = sa_roundup(mem::size_of::<libc::sockaddr_in6>())
                    - mem::size_of::<libc::sockaddr_in6>();
                buf.resize(buf.len() + pad, 0);
            }
        }
        // Empty sockaddr_dl placeholder for RTA_IFP.
        let mut sdl: libc::sockaddr_dl = unsafe { mem::zeroed() };
        sdl.sdl_len = mem::size_of::<libc::sockaddr_dl>() as u8;
        sdl.sdl_family = libc::AF_LINK as u8;
        unsafe {
            buf.extend_from_slice(std::slice::from_raw_parts(
                &sdl as *const libc::sockaddr_dl as *const u8,
                mem::size_of::<libc::sockaddr_dl>(),
            ));
        }
        let pad = sa_roundup(mem::size_of::<libc::sockaddr_dl>())
            - mem::size_of::<libc::sockaddr_dl>();
        buf.resize(buf.len() + pad, 0);

        let msglen = buf.len() as u16;
        buf[0..2].copy_from_slice(&msglen.to_ne_bytes());

        let sent = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if sent as usize != buf.len() {
            unsafe { libc::close(fd) };
            return PathClass::Unknown;
        }

        let mut resp = vec![0u8; 2048];
        let mut matched_hdr = None;
        for _ in 0..8 {
            let n = unsafe { libc::read(fd, resp.as_mut_ptr() as *mut libc::c_void, resp.len()) };
            if n < mem::size_of::<RtMsgHdr>() as isize {
                break;
            }
            let rhdr = unsafe { ptr::read_unaligned(resp.as_ptr() as *const RtMsgHdr) };
            if rhdr.rtm_type == RTM_GET && rhdr.rtm_pid == pid && rhdr.rtm_seq == seq {
                matched_hdr = Some((rhdr, n as usize));
                break;
            }
        }
        unsafe { libc::close(fd) };

        let Some((rhdr, resp_len)) = matched_hdr else {
            return PathClass::Unknown;
        };
        if rhdr.rtm_errno != 0
            || (rhdr.rtm_flags & (RTF_LOCAL | RTF_BLACKHOLE | RTF_REJECT)) != 0
            || rhdr.rtm_index == 0
        {
            return PathClass::Unknown;
        }
        if let Some(bound_idx) = constraint.bound_if_index {
            if u32::from(rhdr.rtm_index) != bound_idx {
                return PathClass::Unknown;
            }
        }
        let Some(is_physical) = is_local_host_ip_and_if_ok(
            addr.ip(),
            u32::from(rhdr.rtm_index),
            constraint.sdl_tun_name.as_deref(),
        ) else {
            return PathClass::Unknown;
        };
        if !is_physical {
            return PathClass::Unknown;
        }
        if (rhdr.rtm_flags & RTF_GATEWAY) != 0 {
            // Check whether RTA_GATEWAY equals dst itself.
            let mut off = mem::size_of::<RtMsgHdr>();
            let mut bit = 1i32;
            while bit <= RTA_GATEWAY && off < resp_len {
                if (rhdr.rtm_addrs & bit) != 0 {
                    let sa_len = resp[off] as usize;
                    let sa_family = resp.get(off + 1).copied().unwrap_or(0) as i32;
                    if bit == RTA_GATEWAY {
                        if sa_family == libc::AF_INET
                            && off + mem::size_of::<libc::sockaddr_in>() <= resp_len
                        {
                            let sin = unsafe {
                                ptr::read_unaligned(
                                    resp.as_ptr().add(off) as *const libc::sockaddr_in
                                )
                            };
                            let gw = IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
                            if gw == addr.ip() {
                                return PathClass::Lan;
                            }
                        } else if sa_family == libc::AF_INET6
                            && off + mem::size_of::<libc::sockaddr_in6>() <= resp_len
                        {
                            let sin6 = unsafe {
                                ptr::read_unaligned(
                                    resp.as_ptr().add(off) as *const libc::sockaddr_in6
                                )
                            };
                            let gw = IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr));
                            if gw == addr.ip() {
                                return PathClass::Lan;
                            }
                        }
                        return PathClass::Routed;
                    }
                    off += sa_roundup(sa_len);
                }
                bit <<= 1;
            }
            return PathClass::Routed;
        }
        PathClass::Lan
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::{is_known_tunnel_interface_name, AddressEgressConstraint};
    use crate::data_plane::route_state::PathClass;
    use std::mem;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::ptr;
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetBestRoute2, GetIfEntry2, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKADDR_IN6_0, SOCKADDR_INET,
    };

    const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
    const IF_TYPE_IEEE80211: u32 = 71;
    const IF_TYPE_GIGABITETHERNET: u32 = 117;

    fn sockaddr_inet_from_addr(addr: SocketAddr) -> SOCKADDR_INET {
        let mut out: SOCKADDR_INET = unsafe { mem::zeroed() };
        match addr {
            SocketAddr::V4(v4) => {
                out.Ipv4 = SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: v4.port().to_be(),
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(v4.ip().octets()),
                        },
                    },
                    sin_zero: [0; 8],
                };
            }
            SocketAddr::V6(v6) => {
                out.Ipv6 = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: IN6_ADDR {
                        u: IN6_ADDR_0 {
                            Byte: v6.ip().octets(),
                        },
                    },
                    Anonymous: SOCKADDR_IN6_0 {
                        sin6_scope_id: v6.scope_id(),
                    },
                };
            }
        }
        out
    }

    fn ip_from_sockaddr_inet(sa: &SOCKADDR_INET) -> Option<IpAddr> {
        unsafe {
            match sa.si_family {
                AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                    sa.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                ))),
                AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(sa.Ipv6.sin6_addr.u.Byte))),
                _ => None,
            }
        }
    }

    fn utf16_z_to_string(slice: &[u16]) -> String {
        let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        String::from_utf16_lossy(&slice[..len])
    }

    pub(super) fn classify_endpoint(
        addr: SocketAddr,
        constraint: &AddressEgressConstraint,
    ) -> PathClass {
        let dst_sa = sockaddr_inet_from_addr(addr);
        let if_index = constraint.bound_if_index.unwrap_or(constraint.ipv6_scope_id);
        let mut best_route: MIB_IPFORWARD_ROW2 = unsafe { mem::zeroed() };
        let mut best_source: SOCKADDR_INET = unsafe { mem::zeroed() };
        let rc = unsafe {
            GetBestRoute2(
                ptr::null(),
                if_index,
                ptr::null(),
                &dst_sa,
                0,
                &mut best_route,
                &mut best_source,
            )
        };
        if rc != NO_ERROR {
            return PathClass::Unknown;
        }
        if ip_from_sockaddr_inet(&best_source) == Some(addr.ip()) {
            return PathClass::Unknown;
        }
        let mut if_row: MIB_IF_ROW2 = unsafe { mem::zeroed() };
        if_row.InterfaceLuid = best_route.InterfaceLuid;
        if unsafe { GetIfEntry2(&mut if_row) } != NO_ERROR {
            return PathClass::Unknown;
        }
        if !matches!(
            if_row.Type,
            IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211 | IF_TYPE_GIGABITETHERNET
        ) {
            return PathClass::Unknown;
        }
        let alias = utf16_z_to_string(&if_row.Alias);
        let desc = utf16_z_to_string(&if_row.Description);
        if is_known_tunnel_interface_name(&alias, constraint.sdl_tun_name.as_deref())
            || desc.to_ascii_lowercase().contains("wintun")
            || desc.to_ascii_lowercase().contains("wireguard")
            || desc.to_ascii_lowercase().contains("tap-windows")
        {
            return PathClass::Unknown;
        }
        match ip_from_sockaddr_inet(&best_route.NextHop) {
            Some(nh) if nh.is_unspecified() || nh == addr.ip() => PathClass::Lan,
            Some(_) => PathClass::Routed,
            None => PathClass::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_plane::route::Route;
    use crate::data_plane::use_channel_type::UseChannelType;
    use crate::transport::ConnectProtocol;
    use std::net::{Ipv6Addr, SocketAddrV4, SocketAddrV6};
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    #[test]
    fn egress_constraint_does_not_apply_ipv4_binding_to_ipv6() {
        let egress = SocketEgressConstraint {
            linux_bound_if_v4: Some("eth0".to_string()),
            bound_if_index_v4: Some(7),
            sdl_tun_name: Some("sdl-tun".to_string()),
        };
        let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 10), 29873));
        let v6 = SocketAddr::V6(SocketAddrV6::new(
            "fe80::1".parse::<Ipv6Addr>().unwrap(),
            29873,
            0,
            9,
        ));
        let c_v4 = egress.for_address_family(v4);
        assert_eq!(c_v4.linux_bound_if.as_deref(), Some("eth0"));
        assert_eq!(c_v4.bound_if_index, Some(7));
        assert_eq!(c_v4.ipv6_scope_id, 0);

        let c_v6 = egress.for_address_family(v6);
        assert_eq!(c_v6.linux_bound_if, None);
        assert_eq!(c_v6.bound_if_index, None);
        assert_eq!(c_v6.ipv6_scope_id, 9);
    }

    #[test]
    fn loopback_and_tunnel_names_are_never_classified_as_lan() {
        let c = AddressEgressConstraint::default();
        assert_eq!(
            classify_endpoint_os("127.0.0.1:29873".parse().unwrap(), &c),
            PathClass::Unknown
        );
        assert_eq!(
            classify_endpoint_os("[::1]:29873".parse().unwrap(), &c),
            PathClass::Unknown
        );
        assert!(is_known_tunnel_interface_name("utun3", None));
        assert!(is_known_tunnel_interface_name("wg0", None));
        assert!(is_known_tunnel_interface_name("tailscale0", None));
        assert!(is_known_tunnel_interface_name("tun0", None));
        assert!(is_known_tunnel_interface_name("my-sdl-if", Some("my-sdl-if")));
        assert!(!is_known_tunnel_interface_name("eth0", Some("sdl-tun")));
        assert!(!is_known_tunnel_interface_name("en0", Some("sdl-tun")));
        assert!(!is_known_tunnel_interface_name("veth1a2b", Some("sdl-tun")));
    }

    #[test]
    fn async_worker_deduplicates_queries_and_updates_route_table() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let vip = Ipv4Addr::new(10, 26, 0, 11);
        let ep = TransportEndpoint::new(
            ConnectProtocol::UDP,
            "192.168.1.99:29873".parse().unwrap(),
        );
        let now = Instant::now();
        let (_, path_id) = table.discover_direct_path_at(vip, Route::new(ep, 1, 10), now);
        let path_id = path_id.unwrap();
        let gen = table.underlay_generation();

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        let worker = PathClassificationWorker::with_classifier(
            table.clone(),
            Arc::new(move |_, _| {
                calls_ref.fetch_add(1, Ordering::Relaxed);
                thread::sleep(Duration::from_millis(20));
                PathClass::Lan
            }),
        );
        let stop = StopManager::new(|| {});
        worker.start(stop.clone()).unwrap();

        let egress = SocketEgressConstraint::default();
        assert!(worker.enqueue(vip, ep, gen, path_id, &egress));
        assert!(worker.enqueue(vip, ep, gen, path_id, &egress));

        for _ in 0..50 {
            if let Some(sel) = table.select_direct_route_at(&vip, Duration::from_secs(30), Instant::now()) {
                if sel.route.path_class == PathClass::Lan {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        stop.stop();
        assert!(stop.wait_timeout(Duration::from_secs(2)));

        assert_eq!(calls.load(Ordering::Relaxed), 1);
        let sel = table
            .select_direct_route_at(&vip, Duration::from_secs(30), Instant::now())
            .unwrap();
        assert_eq!(sel.route.path_class, PathClass::Lan);
    }

    #[test]
    fn recreated_path_never_inherits_inflight_classification_from_deleted_path() {
        use std::sync::Barrier;

        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let vip = Ipv4Addr::new(10, 26, 0, 12);
        let ep = TransportEndpoint::new(
            ConnectProtocol::UDP,
            "192.168.1.120:29873".parse().unwrap(),
        );
        let t0 = Instant::now();
        let (_, id1) = table.discover_direct_path_at(vip, Route::new(ep, 1, 10), t0);
        let id1 = id1.unwrap();
        let gen = table.underlay_generation();

        let entered_first = Arc::new(Barrier::new(2));
        let release_first = Arc::new(Barrier::new(2));
        let call_num = Arc::new(AtomicUsize::new(0));
        let ef = entered_first.clone();
        let rf = release_first.clone();
        let cn = call_num.clone();

        let worker = PathClassificationWorker::with_classifier(
            table.clone(),
            Arc::new(move |_, _| {
                let idx = cn.fetch_add(1, Ordering::SeqCst);
                if idx == 0 {
                    ef.wait();
                    rf.wait();
                    PathClass::Lan
                } else {
                    PathClass::Routed
                }
            }),
        );
        let stop = StopManager::new(|| {});
        worker.start(stop.clone()).unwrap();

        let egress = SocketEgressConstraint::default();
        assert!(worker.enqueue(vip, ep, gen, id1, &egress));
        // Wait until query #1 is actively executing inside the classifier.
        entered_first.wait();

        // Delete the old path and recreate the exact same endpoint with a new path_id.
        assert!(table.remove_route(&vip, ep));
        let (_, id2) = table.discover_direct_path_at(vip, Route::new(ep, 1, 10), Instant::now());
        let id2 = id2.unwrap();
        assert_ne!(id1, id2);
        assert!(worker.enqueue(vip, ep, gen, id2, &egress));

        // Release query #1 (returns Lan for old path_id) and wait for query #2 (Routed).
        release_first.wait();
        for _ in 0..100 {
            if call_num.load(Ordering::SeqCst) >= 2 {
                if let Some(sel) =
                    table.select_direct_route_at(&vip, Duration::from_secs(30), Instant::now())
                {
                    if sel.route.path_class == PathClass::Routed {
                        break;
                    }
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        stop.stop();
        assert!(stop.wait_timeout(Duration::from_secs(2)));

        assert_eq!(call_num.load(Ordering::SeqCst), 2);
        let sel = table
            .select_direct_route_at(&vip, Duration::from_secs(30), Instant::now())
            .unwrap();
        assert_eq!(sel.path_id, id2);
        assert_eq!(sel.route.path_class, PathClass::Routed);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_rtnetlink_classifies_loopback_and_routed_without_panicking() {
        let c = AddressEgressConstraint::default();
        // Loopback is always excluded -> Unknown.
        assert_eq!(
            classify_endpoint_os("127.0.0.1:29873".parse().unwrap(), &c),
            PathClass::Unknown
        );
        // Any non-local IPv4 with a default gateway on this host should classify
        // as Routed (or Unknown if running in an air-gapped container without default route).
        let pub_class = classify_endpoint_os("1.1.1.1:29873".parse().unwrap(), &c);
        assert!(
            matches!(pub_class, PathClass::Routed | PathClass::Unknown),
            "public IP must never be misclassified as LAN, got {:?}",
            pub_class
        );
        // Binding to a non-existent Linux interface must degrade cleanly to Unknown.
        let bad_if = AddressEgressConstraint {
            linux_bound_if: Some("nonexistent-if99".to_string()),
            ..Default::default()
        };
        assert_eq!(
            classify_endpoint_os("1.1.1.1:29873".parse().unwrap(), &bad_if),
            PathClass::Unknown
        );
    }

    /// Real Linux kernel rtnetlink acceptance test (run inside an isolated
    /// Linux netns / container where the test script has configured:
    /// - `veth-lan0`: 10.77.1.1/24 & 2001:db8:77::1/64 (on-link peer .2 / ::2)
    /// - `veth-wan0`: 10.77.2.1/24, routed 198.51.100.0/24 via 10.77.2.254
    /// - policy rule table 200: 10.77.3.2/32 on-link via veth-lan0 (not in main!)
    /// - `sdl-tun0` (tun) or `dummy0` (dummy): 10.77.4.0/24 dev sdl-tun0
    /// ).
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "run inside isolated Linux netns with SDL_TEST_LINUX_RTNETLINK_NETNS=1"]
    fn linux_isolated_netns_rtnetlink_classifies_lan_v4_v6_routed_policy_and_tunnel() {
        assert_eq!(
            std::env::var("SDL_TEST_LINUX_RTNETLINK_NETNS").as_deref(),
            Ok("1")
        );
        let default_egress = SocketEgressConstraint {
            linux_bound_if_v4: None,
            bound_if_index_v4: None,
            sdl_tun_name: Some("sdl-tun0".to_string()),
        };

        // 1. Direct IPv4 LAN on physical/veth Ethernet -> Lan.
        let lan_v4: SocketAddr = "10.77.1.2:29873".parse().unwrap();
        assert_eq!(
            classify_endpoint_os(lan_v4, &default_egress.for_address_family(lan_v4)),
            PathClass::Lan
        );

        // 2. Direct global IPv6 LAN -> Lan.
        let lan_v6: SocketAddr = "[2001:db8:77::2]:29873".parse().unwrap();
        assert_eq!(
            classify_endpoint_os(lan_v6, &default_egress.for_address_family(lan_v6)),
            PathClass::Lan
        );

        // 3. Routed IPv4 via gateway -> Routed.
        let routed_v4: SocketAddr = "198.51.100.2:29873".parse().unwrap();
        assert_eq!(
            classify_endpoint_os(routed_v4, &default_egress.for_address_family(routed_v4)),
            PathClass::Routed
        );

        // 4. Policy routing (non-main table 200) -> Lan.
        let policy_v4: SocketAddr = "10.77.3.2:29873".parse().unwrap();
        assert_eq!(
            classify_endpoint_os(policy_v4, &default_egress.for_address_family(policy_v4)),
            PathClass::Lan
        );

        // 5. Tunnel / SDL TUN interface -> excluded (Unknown, never Lan).
        let tun_v4: SocketAddr = "10.77.4.2:29873".parse().unwrap();
        assert_eq!(
            classify_endpoint_os(tun_v4, &default_egress.for_address_family(tun_v4)),
            PathClass::Unknown
        );

        // 6. Local self IPv4 & IPv6 -> excluded (Unknown).
        let self_v4: SocketAddr = "10.77.1.1:29873".parse().unwrap();
        let self_v6: SocketAddr = "[2001:db8:77::1]:29873".parse().unwrap();
        assert_eq!(
            classify_endpoint_os(self_v4, &default_egress.for_address_family(self_v4)),
            PathClass::Unknown
        );
        assert_eq!(
            classify_endpoint_os(self_v6, &default_egress.for_address_family(self_v6)),
            PathClass::Unknown
        );

        // 7. IPv4 bound to veth-wan0 constrains IPv4 lookup, NOT IPv6 lookup!
        let bound_wan = SocketEgressConstraint {
            linux_bound_if_v4: Some("veth-wan0".to_string()),
            bound_if_index_v4: None,
            sdl_tun_name: Some("sdl-tun0".to_string()),
        };
        assert_eq!(
            classify_endpoint_os(lan_v4, &bound_wan.for_address_family(lan_v4)),
            PathClass::Unknown
        );
        assert_eq!(
            classify_endpoint_os(lan_v6, &bound_wan.for_address_family(lan_v6)),
            PathClass::Lan
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_native_pf_route_classifies_loopback_routed_and_onlink_gateway() {
        let c = AddressEgressConstraint::default();
        assert_eq!(
            classify_endpoint_os("127.0.0.1:29873".parse().unwrap(), &c),
            PathClass::Unknown
        );
        assert_eq!(
            classify_endpoint_os("[::1]:29873".parse().unwrap(), &c),
            PathClass::Unknown
        );
        let pub_class = classify_endpoint_os("1.1.1.1:29873".parse().unwrap(), &c);
        assert!(
            matches!(pub_class, PathClass::Routed | PathClass::Unknown),
            "public IP must never be misclassified as LAN on macOS, got {:?}",
            pub_class
        );
        // Mismatched bound interface index must degrade to Unknown.
        let bad_if = AddressEgressConstraint {
            bound_if_index: Some(9999),
            ..Default::default()
        };
        assert_eq!(
            classify_endpoint_os("1.1.1.1:29873".parse().unwrap(), &bad_if),
            PathClass::Unknown
        );
        // If the runner has a physical default gateway on en*, that gateway IP is on-link -> Lan.
        if let Ok(out) = std::process::Command::new("route")
            .args(["-n", "get", "default"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let gw = text.lines().find_map(|l| {
                    l.trim()
                        .strip_prefix("gateway:")
                        .map(str::trim)
                        .and_then(|s| s.parse::<Ipv4Addr>().ok())
                });
                let iface = text
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("interface:").map(str::trim));
                if let (Some(gw), Some(iface)) = (gw, iface) {
                    if iface.starts_with("en") {
                        assert_eq!(
                            classify_endpoint_os(SocketAddr::from((gw, 29873)), &c),
                            PathClass::Lan,
                            "default gateway {gw} on {iface} should be classified as LAN"
                        );
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_native_get_best_route2_classifies_loopback_routed_and_invalid_if() {
        let c = AddressEgressConstraint::default();
        assert_eq!(
            classify_endpoint_os("127.0.0.1:29873".parse().unwrap(), &c),
            PathClass::Unknown
        );
        assert_eq!(
            classify_endpoint_os("[::1]:29873".parse().unwrap(), &c),
            PathClass::Unknown
        );
        let pub_class = classify_endpoint_os("1.1.1.1:29873".parse().unwrap(), &c);
        assert!(
            matches!(pub_class, PathClass::Routed | PathClass::Unknown),
            "public IP must never be misclassified as LAN on Windows, got {:?}",
            pub_class
        );
        let bad_if = AddressEgressConstraint {
            bound_if_index: Some(99_999),
            ..Default::default()
        };
        assert_eq!(
            classify_endpoint_os("1.1.1.1:29873".parse().unwrap(), &bad_if),
            PathClass::Unknown
        );
    }
}
