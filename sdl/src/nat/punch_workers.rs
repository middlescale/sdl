use crossbeam_utils::atomic::AtomicCell;
use parking_lot::{Condvar, Mutex, RwLock};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::data_plane::peer_crypto::PeerCryptoManager;
use crate::handle::CurrentDeviceInfo;
use crate::nat::punch::{NatInfo, NatType, Punch};
use crate::protocol::body::ENCRYPTION_RESERVED;
use crate::protocol::{control_packet, NetPacket, Protocol};

const CANCEL_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PunchTaskOwner {
    Cancelled,
    Legacy,
    Autonomous(u64),
    Control(u64),
}

#[derive(Clone, Copy, Debug)]
struct ActivePeerTask {
    generation: u64,
    owner: PunchTaskOwner,
}

struct PunchTask {
    peer_ip: Ipv4Addr,
    nat_info: NatInfo,
    owner: PunchTaskOwner,
    generation: u64,
}

struct GenerationState {
    active_by_peer: HashMap<Ipv4Addr, ActivePeerTask>,
    running_by_peer: HashMap<Ipv4Addr, HashSet<u64>>,
}

struct PeerGenerationTable {
    next_gen: AtomicU64,
    state: Mutex<GenerationState>,
    running_cv: Condvar,
}

impl PeerGenerationTable {
    fn new() -> Self {
        Self {
            next_gen: AtomicU64::new(1),
            state: Mutex::new(GenerationState {
                active_by_peer: HashMap::new(),
                running_by_peer: HashMap::new(),
            }),
            running_cv: Condvar::new(),
        }
    }

    fn is_current(&self, peer_ip: Ipv4Addr, generation: u64) -> bool {
        self.state
            .lock()
            .active_by_peer
            .get(&peer_ip)
            .is_some_and(|active| active.generation == generation)
    }

    fn wait_older_running_locked(
        &self,
        state: &mut parking_lot::MutexGuard<'_, GenerationState>,
        peer_ip: Ipv4Addr,
        cutoff_gen: u64,
    ) {
        let deadline = Instant::now() + CANCEL_DRAIN_TIMEOUT;
        while state
            .running_by_peer
            .get(&peer_ip)
            .is_some_and(|gens| gens.iter().any(|&g| g < cutoff_gen))
        {
            if Instant::now() >= deadline {
                break;
            }
            let _ = self.running_cv.wait_until(state, deadline);
        }
    }

    /// Invalidates all queued or running punch tasks for `peer_ip` regardless of
    /// owner and waits (bounded) for older workers on `peer_ip` to stop.
    fn cancel_and_wait(&self, peer_ip: Ipv4Addr, next_owner: PunchTaskOwner) -> u64 {
        let mut state = self.state.lock();
        let gen = self.next_gen.fetch_add(1, Ordering::AcqRel);
        state.active_by_peer.insert(
            peer_ip,
            ActivePeerTask {
                generation: gen,
                owner: next_owner,
            },
        );
        self.wait_older_running_locked(&mut state, peer_ip, gen);
        gen
    }

    /// Cancels and drains ONLY an active `Autonomous` task for `peer_ip`.
    /// If `peer_ip` is currently owned by a `Control` task (e.g. duplicate
    /// coalesced `PunchStart`), leaves the running Control task completely intact.
    fn cancel_autonomous_and_wait(&self, peer_ip: Ipv4Addr, session: Option<u64>) -> bool {
        let mut state = self.state.lock();
        let is_autonomous = state
            .active_by_peer
            .get(&peer_ip)
            .is_some_and(|active| {
                matches!(active.owner, PunchTaskOwner::Autonomous(id) if session.is_none_or(|expected| expected == id))
            });
        if !is_autonomous {
            return false;
        }
        let cancel_gen = self.next_gen.fetch_add(1, Ordering::AcqRel);
        state.active_by_peer.insert(
            peer_ip,
            ActivePeerTask {
                generation: cancel_gen,
                owner: PunchTaskOwner::Cancelled,
            },
        );
        self.wait_older_running_locked(&mut state, peer_ip, cancel_gen);
        true
    }

    /// Atomically verifies `is_owner_valid()` under the generation lock before
    /// reserving a new `Autonomous` generation for `peer_ip`. If Control took over
    /// between action generation and enqueue, returns `None` WITHOUT disturbing
    /// Control's active task or generation!
    fn reserve_autonomous_and_wait<F>(
        &self,
        peer_ip: Ipv4Addr,
        session_id: u64,
        is_owner_valid: &F,
    ) -> Option<u64>
    where
        F: Fn() -> bool,
    {
        let mut state = self.state.lock();
        if !is_owner_valid() {
            return None;
        }
        // Only cancel an older Autonomous task; never cancel a Control task.
        let cutoff_gen = self.next_gen.fetch_add(1, Ordering::AcqRel);
        if state
            .active_by_peer
            .get(&peer_ip)
            .is_some_and(|active| matches!(active.owner, PunchTaskOwner::Autonomous(_)))
        {
            state.active_by_peer.insert(
                peer_ip,
                ActivePeerTask {
                    generation: cutoff_gen,
                    owner: PunchTaskOwner::Cancelled,
                },
            );
        }
        let deadline = Instant::now() + CANCEL_DRAIN_TIMEOUT;
        while state
            .running_by_peer
            .get(&peer_ip)
            .is_some_and(|gens| gens.iter().any(|&g| g < cutoff_gen))
        {
            if Instant::now() >= deadline {
                break;
            }
            let _ = self.running_cv.wait_until(&mut state, deadline);
            if !is_owner_valid() {
                return None;
            }
        }
        // Re-validate atomically after any wait before committing our new generation.
        if !is_owner_valid() {
            return None;
        }
        let gen = self.next_gen.fetch_add(1, Ordering::AcqRel);
        state.active_by_peer.insert(
            peer_ip,
            ActivePeerTask {
                generation: gen,
                owner: PunchTaskOwner::Autonomous(session_id),
            },
        );
        Some(gen)
    }

    fn enter_running(
        self: &Arc<Self>,
        peer_ip: Ipv4Addr,
        generation: u64,
    ) -> Option<RunningTaskGuard> {
        let mut state = self.state.lock();
        loop {
            if !state
                .active_by_peer
                .get(&peer_ip)
                .is_some_and(|active| active.generation == generation)
            {
                return None;
            }
            if !state.running_by_peer.contains_key(&peer_ip) {
                break;
            }
            // The submitter's bounded drain is only a latency budget. The
            // worker must still wait for the previous send loop to exit.
            self.running_cv.wait(&mut state);
        }
        state
            .running_by_peer
            .entry(peer_ip)
            .or_default()
            .insert(generation);
        drop(state);
        Some(RunningTaskGuard {
            table: self.clone(),
            peer_ip,
            generation,
        })
    }
}

struct RunningTaskGuard {
    table: Arc<PeerGenerationTable>,
    peer_ip: Ipv4Addr,
    generation: u64,
}

impl Drop for RunningTaskGuard {
    fn drop(&mut self) {
        let mut state = self.table.state.lock();
        if let Some(gens) = state.running_by_peer.get_mut(&self.peer_ip) {
            gens.remove(&self.generation);
            if gens.is_empty() {
                state.running_by_peer.remove(&self.peer_ip);
            }
        }
        self.table.running_cv.notify_all();
    }
}

struct PunchSenders {
    sender_self: SyncSender<PunchTask>,
    sender_peer: SyncSender<PunchTask>,
    sender_cone_self: SyncSender<PunchTask>,
    sender_cone_peer: SyncSender<PunchTask>,
}

impl PunchSenders {
    fn send(&self, src_peer: bool, task: PunchTask) -> bool {
        log::info!(
            "发送打洞协商消息,是否对端发起:{},ip:{},owner:{:?},gen:{},info:{:?}",
            src_peer,
            task.peer_ip,
            task.owner,
            task.generation,
            task.nat_info
        );
        let peer_ip = task.peer_ip;
        let sender = match task.nat_info.nat_type {
            NatType::Symmetric => {
                if src_peer {
                    &self.sender_peer
                } else {
                    &self.sender_self
                }
            }
            NatType::Cone => {
                if src_peer {
                    &self.sender_cone_peer
                } else {
                    &self.sender_cone_self
                }
            }
        };
        let queued = sender.try_send(task).is_ok();
        log::info!(
            "打洞任务入队结果,是否对端发起:{},ip:{},queued:{}",
            src_peer,
            peer_ip,
            queued
        );
        queued
    }
}

struct PunchReceivers {
    receiver_peer: Receiver<PunchTask>,
    receiver_self: Receiver<PunchTask>,
    receiver_cone_peer: Receiver<PunchTask>,
    receiver_cone_self: Receiver<PunchTask>,
}

#[derive(Clone)]
pub struct PunchCoordinator {
    inner: Arc<PunchCoordinatorInner>,
}

struct PunchCoordinatorInner {
    senders: PunchSenders,
    receivers: Mutex<Option<PunchReceivers>>,
    generations: Arc<PeerGenerationTable>,
}

impl PunchCoordinator {
    pub fn new() -> Self {
        let (sender_self, receiver_self) = sync_channel(0);
        let (sender_peer, receiver_peer) = sync_channel(0);
        let (sender_cone_peer, receiver_cone_peer) = sync_channel(0);
        let (sender_cone_self, receiver_cone_self) = sync_channel(0);
        Self {
            inner: Arc::new(PunchCoordinatorInner {
                senders: PunchSenders {
                    sender_self,
                    sender_peer,
                    sender_cone_peer,
                    sender_cone_self,
                },
                receivers: Mutex::new(Some(PunchReceivers {
                    receiver_peer,
                    receiver_self,
                    receiver_cone_peer,
                    receiver_cone_self,
                })),
                generations: Arc::new(PeerGenerationTable::new()),
            }),
        }
    }

    /// Cancels any queued or currently-executing punch worker task for `peer_ip`
    /// regardless of owner, and waits (bounded) for the aborted worker to exit.
    pub fn cancel_peer(&self, peer_ip: Ipv4Addr) {
        let _ = self
            .inner
            .generations
            .cancel_and_wait(peer_ip, PunchTaskOwner::Cancelled);
    }

    /// Cancels ONLY an active `Autonomous` punch worker task for `peer_ip`.
    /// Never disturbs an already-running `Control` task (e.g. when a duplicate
    /// coalesced `PunchStart` arrives or a stale autonomous cancel is processed).
    pub fn cancel_autonomous_peer(&self, peer_ip: Ipv4Addr) -> bool {
        self.inner.generations.cancel_autonomous_and_wait(peer_ip, None)
    }

    pub fn cancel_autonomous_session(&self, peer_ip: Ipv4Addr, session_id: u64) -> bool {
        self.inner
            .generations
            .cancel_autonomous_and_wait(peer_ip, Some(session_id))
    }

    /// Submits an autonomous punch task tagged with `session_id` ONLY if
    /// `is_owner_valid()` still holds atomically under the generation lock.
    /// Prevents a pre-takeover autonomous action from preempting a Control task
    /// that took ownership before this call executed.
    pub fn submit_autonomous_with_guard<F>(
        &self,
        ip: Ipv4Addr,
        session_id: u64,
        info: NatInfo,
        is_owner_valid: F,
    ) -> bool
    where
        F: Fn() -> bool,
    {
        let Some(generation) =
            self.inner
                .generations
                .reserve_autonomous_and_wait(ip, session_id, &is_owner_valid)
        else {
            log::debug!(
                "skipping stale autonomous punch submit for peer={} session_id={} (ownership superseded)",
                ip,
                session_id
            );
            return false;
        };
        self.inner.senders.send(
            true,
            PunchTask {
                peer_ip: ip,
                nat_info: info,
                owner: PunchTaskOwner::Autonomous(session_id),
                generation,
            },
        )
    }

    /// Convenience helper for unconditional autonomous submission (tests / direct callers).
    #[cfg(test)]
    pub fn submit_autonomous(&self, ip: Ipv4Addr, session_id: u64, info: NatInfo) -> bool {
        self.submit_autonomous_with_guard(ip, session_id, info, || true)
    }

    #[cfg(test)]
    pub fn active_owner_and_running(&self, peer_ip: Ipv4Addr) -> Option<(PunchTaskOwner, bool)> {
        let state = self.inner.generations.state.lock();
        let active = state.active_by_peer.get(&peer_ip).copied()?;
        let running = state
            .running_by_peer
            .get(&peer_ip)
            .is_some_and(|gens| gens.contains(&active.generation));
        Some((active.owner, running))
    }

    /// Submits a Control-coordinated `PunchStart` task tagged with `session_id`,
    /// Invalidates any prior task for `ip`. If the bounded drain times out,
    /// the replacement waits at worker entry until the old send loop exits.
    pub fn submit_control(&self, ip: Ipv4Addr, session_id: u64, info: NatInfo) -> bool {
        let generation = self
            .inner
            .generations
            .cancel_and_wait(ip, PunchTaskOwner::Control(session_id));
        self.inner.senders.send(
            false,
            PunchTask {
                peer_ip: ip,
                nat_info: info,
                owner: PunchTaskOwner::Control(session_id),
                generation,
            },
        )
    }

    pub fn submit_from_peer(&self, ip: Ipv4Addr, info: NatInfo) -> bool {
        let generation = self
            .inner
            .generations
            .cancel_and_wait(ip, PunchTaskOwner::Legacy);
        self.inner.senders.send(
            true,
            PunchTask {
                peer_ip: ip,
                nat_info: info,
                owner: PunchTaskOwner::Legacy,
                generation,
            },
        )
    }

    pub fn submit_local(&self, ip: Ipv4Addr, info: NatInfo) -> bool {
        let generation = self
            .inner
            .generations
            .cancel_and_wait(ip, PunchTaskOwner::Legacy);
        self.inner.senders.send(
            false,
            PunchTask {
                peer_ip: ip,
                nat_info: info,
                owner: PunchTaskOwner::Legacy,
                generation,
            },
        )
    }

    fn take_receivers(&self) -> Option<PunchReceivers> {
        self.inner.receivers.lock().take()
    }
}

pub fn spawn_punch_workers(
    current_device: Arc<AtomicCell<CurrentDeviceInfo>>,
    peer_table: Arc<RwLock<crate::core::PeerTable>>,
    peer_crypto: Arc<PeerCryptoManager>,
    peer_encrypt: bool,
    coordinator: PunchCoordinator,
    punch: Punch,
) {
    log::info!("control-driven punch enabled: starting punch workers");
    let Some(receivers) = coordinator.take_receivers() else {
        log::warn!("punch workers already started");
        return;
    };
    let generations = coordinator.inner.generations.clone();
    let punch_record = Arc::new(Mutex::new(HashMap::new()));
    let f = |receiver: Receiver<PunchTask>| {
        let punch = punch.clone();
        let current_device = current_device.clone();
        let peer_table = peer_table.clone();
        let peer_crypto = peer_crypto.clone();
        let peer_encrypt = peer_encrypt;
        let punch_record = punch_record.clone();
        let generations = generations.clone();
        thread::Builder::new()
            .name("punch".into())
            .spawn(move || {
                punch_start(
                    receiver,
                    punch,
                    current_device,
                    peer_table,
                    peer_crypto,
                    peer_encrypt,
                    punch_record,
                    generations,
                );
            })
            .expect("punch");
    };
    f(receivers.receiver_peer);
    f(receivers.receiver_self);
    f(receivers.receiver_cone_peer);
    f(receivers.receiver_cone_self);
}

#[allow(clippy::too_many_arguments)]
fn punch_start(
    receiver: Receiver<PunchTask>,
    mut punch: Punch,
    current_device: Arc<AtomicCell<CurrentDeviceInfo>>,
    peer_table: Arc<RwLock<crate::core::PeerTable>>,
    peer_crypto: Arc<PeerCryptoManager>,
    peer_encrypt: bool,
    punch_record: Arc<Mutex<HashMap<Ipv4Addr, usize>>>,
    generations: Arc<PeerGenerationTable>,
) {
    while let Ok(task) = receiver.recv() {
        let peer_ip = task.peer_ip;
        let task_gen = task.generation;
        let Some(_running_guard) = generations.enter_running(peer_ip, task_gen) else {
            log::debug!(
                "skip cancelled punch task before start peer={} owner={:?} gen={}",
                peer_ip,
                task.owner,
                task_gen
            );
            continue;
        };

        let mut packet = NetPacket::new_encrypt([0u8; 12 + ENCRYPTION_RESERVED]).unwrap();
        packet.set_default_version();
        packet.set_initial_ttl(1);
        packet.set_protocol(Protocol::Control);
        packet.set_transport_protocol(control_packet::Protocol::PunchRequest.into());
        packet.set_source(current_device.load().virtual_ip());
        packet.set_destination(peer_ip);
        let count = {
            let mut guard = punch_record.lock();
            if let Some(v) = guard.get_mut(&peer_ip) {
                *v += 1;
                *v
            } else {
                guard.insert(peer_ip, 0);
                0
            }
        };
        log::debug!(
            "处理 PunchRequest 任务,目标:{:?},owner:{:?},gen:{},第{}次,{:?}",
            peer_ip,
            task.owner,
            task_gen,
            count,
            task.nat_info
        );

        if peer_encrypt {
            let Some(peer_identity) = peer_table.read().identity_for_vip(&peer_ip) else {
                log::warn!("skip punch request without peer identity for {}", peer_ip);
                continue;
            };
            let Ok(cipher) = peer_crypto.current_cipher(&peer_identity) else {
                log::warn!(
                    "skip punch request without peer session cipher for {}",
                    peer_ip
                );
                continue;
            };
            if let Err(e) = cipher.encrypt_ipv4(&mut packet) {
                log::error!("{:?}", e);
                continue;
            }
        }
        let should_cancel = || !generations.is_current(peer_ip, task_gen);
        match punch.punch_cancellable(packet.buffer(), peer_ip, task.nat_info, count, &should_cancel)
        {
            Err(e) => log::warn!("{:?}", e),
            Ok(true) => {
                if should_cancel() {
                    log::info!(
                        "PunchRequest 任务已被新调度取消,目标:{},owner:{:?},gen:{}",
                        peer_ip,
                        task.owner,
                        task_gen
                    );
                } else {
                    log::info!(
                        "PunchRequest 发送完成,目标:{},owner:{:?},gen:{},第{}次",
                        peer_ip,
                        task.owner,
                        task_gen,
                        count
                    );
                }
            }
            Ok(false) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn replacement_waits_for_worker_even_after_submitter_drain_times_out() {
        let table = Arc::new(PeerGenerationTable::new());
        let peer = Ipv4Addr::new(10, 26, 0, 42);
        let original = table.cancel_and_wait(peer, PunchTaskOwner::Autonomous(1));
        let running = table.enter_running(peer, original).unwrap();
        let replacement = table.cancel_and_wait(peer, PunchTaskOwner::Control(2));
        assert!(!table.is_current(peer, original));

        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _running = table.enter_running(peer, replacement).unwrap();
            tx.send(()).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        drop(running);
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn delayed_session_cancel_preserves_new_autonomous_task() {
        let table = PeerGenerationTable::new();
        let peer = Ipv4Addr::new(10, 26, 0, 42);
        let replacement = table.cancel_and_wait(peer, PunchTaskOwner::Autonomous(2));
        assert!(!table.cancel_autonomous_and_wait(peer, Some(1)));
        assert!(table.is_current(peer, replacement));
        assert!(table.cancel_autonomous_and_wait(peer, Some(2)));
        assert!(!table.is_current(peer, replacement));
    }

    use super::*;
    use crate::core::runtime::PeerSubsystem;
    use crate::core::{Config, PeerTable};
    use crate::data_plane::autonomous_punch::AutonomousPunchManager;
    use crate::data_plane::route_manager::RouteManager;
    use crate::data_plane::stats::DataPlaneStats;
    use crate::data_plane::use_channel_type::UseChannelType;
    use crate::nat::punch::PunchModel;
    use crate::nat::NatTest;
    use crate::proto::message::{PeerPunchOffer, PunchEndpoint, PunchNatModel, PunchNatType};
    use crate::transport::udp_channel::UdpChannel;
    use crate::util::PeerProbeTracker;
    use protobuf::{EnumOrUnknown, Message};
    use std::net::{SocketAddr, SocketAddrV4, UdpSocket};

    fn setup_real_punch_workers() -> PunchCoordinator {
        let config = Config::with_defaults(
            "dev-worker-handover".into(),
            "sales.ms.net".into(),
            "https://127.0.0.1:4242/control".into(),
            None,
            None,
            None,
        )
        .unwrap();
        let stats = DataPlaneStats::new(false);
        let udp_channel = UdpChannel::bind(&config, stats).unwrap();
        let local_port = udp_channel.local_udp_port().unwrap();
        let nat_test = NatTest::new(
            Vec::new(),
            Default::default(),
            udp_channel.clone(),
            None,
            None,
            vec![local_port],
            false,
            PunchModel::IPv4Udp,
        );
        let current_device = Arc::new(AtomicCell::new(CurrentDeviceInfo::new(
            Ipv4Addr::new(10, 26, 0, 2),
            Ipv4Addr::new(10, 26, 0, 1),
            Ipv4Addr::new(255, 255, 255, 0),
        )));
        let peer_table = Arc::new(RwLock::new(PeerTable::default()));
        let peer_crypto = Arc::new(PeerCryptoManager::new(16));
        let probe_tracker = Arc::new(PeerProbeTracker::new(64));
        let peers = PeerSubsystem {
            table: peer_table.clone(),
            nat_info_map: Arc::new(RwLock::new(HashMap::new())),
            crypto: peer_crypto.clone(),
            probe_tracker: probe_tracker.clone(),
        };
        let route_manager = RouteManager::new(&config, udp_channel.clone(), &peers);
        let punch = Punch::new(
            udp_channel,
            route_manager,
            PunchModel::IPv4Udp,
            nat_test,
            current_device.clone(),
            probe_tracker,
        );
        let coordinator = PunchCoordinator::new();
        spawn_punch_workers(
            current_device,
            peer_table,
            peer_crypto,
            false,
            coordinator.clone(),
            punch,
        );
        coordinator
    }

    fn loopback_symmetric_nat(sink_port: u16, global_ip: Ipv4Addr) -> NatInfo {
        let mut nat = NatInfo::new(
            vec![global_ip],
            vec![40000],
            vec![SocketAddr::V4(SocketAddrV4::new(global_ip, 40000))],
            20,
            None,
            None,
            vec![sink_port],
            NatType::Symmetric,
            PunchModel::IPv4Udp,
        );
        nat.local_ipv4 = Some(Ipv4Addr::LOCALHOST);
        nat
    }

    fn loopback_cone_nat(sink_port: u16) -> NatInfo {
        let mut nat = NatInfo::new(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            0,
            None,
            None,
            vec![sink_port],
            NatType::Cone,
            PunchModel::IPv4Udp,
        );
        nat.local_ipv4 = Some(Ipv4Addr::LOCALHOST);
        nat
    }

    #[test]
    fn control_handover_preempts_in_flight_autonomous_worker_before_running_control_punch() {
        let coordinator = setup_real_punch_workers();
        let peer_ip = Ipv4Addr::new(10, 26, 0, 3);
        let auto_sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let auto_sink_port = auto_sink.local_addr().unwrap().port();
        auto_sink
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        let ctrl_sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ctrl_sink_port = ctrl_sink.local_addr().unwrap().port();
        ctrl_sink
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        let auto_nat = loopback_symmetric_nat(auto_sink_port, Ipv4Addr::new(198, 16, 250, 9));
        let mut submitted = false;
        for _ in 0..50 {
            if coordinator.submit_autonomous(peer_ip, 1001, auto_nat.clone()) {
                submitted = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(submitted, "autonomous worker should accept task");

        let mut buf = [0u8; 256];
        let (n, _) = auto_sink
            .recv_from(&mut buf)
            .expect("autonomous worker should emit at least one probe");
        assert!(n >= 12);

        let ctrl_nat = loopback_cone_nat(ctrl_sink_port);
        let handover_start = Instant::now();
        assert!(coordinator.cancel_autonomous_peer(peer_ip));
        let cancel_elapsed = handover_start.elapsed();
        assert!(
            cancel_elapsed < Duration::from_millis(200),
            "in-flight autonomous worker should abort promptly, took {:?}",
            cancel_elapsed
        );

        auto_sink.set_nonblocking(true).unwrap();
        while auto_sink.recv_from(&mut buf).is_ok() {}
        auto_sink.set_nonblocking(false).unwrap();
        auto_sink
            .set_read_timeout(Some(Duration::from_millis(80)))
            .unwrap();

        assert!(coordinator.submit_control(peer_ip, 2001, ctrl_nat));
        let (ctrl_n, _) = ctrl_sink
            .recv_from(&mut buf)
            .expect("Control PunchStart worker should deliver its probe");
        assert!(ctrl_n >= 12);
        assert!(
            auto_sink.recv_from(&mut buf).is_err(),
            "cancelled autonomous worker must emit zero probes after handover"
        );

        // Confirm the Symmetric autonomous worker exited its 600-port loop cleanly.
        let other_peer = Ipv4Addr::new(10, 26, 0, 9);
        let other_nat = NatInfo::new(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            0,
            None,
            None,
            Vec::new(),
            NatType::Symmetric,
            PunchModel::IPv4Udp,
        );
        let mut worker_free = false;
        for _ in 0..40 {
            if coordinator.submit_autonomous(other_peer, 3001, other_nat.clone()) {
                worker_free = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            worker_free,
            "aborted symmetric worker must return to recv() promptly"
        );
    }

    #[test]
    fn duplicate_punch_start_cancel_autonomous_does_not_cancel_running_control_worker() {
        let coordinator = setup_real_punch_workers();
        let peer_ip = Ipv4Addr::new(10, 26, 0, 4);
        let ctrl_sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ctrl_sink_port = ctrl_sink.local_addr().unwrap().port();
        ctrl_sink
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        // Start a long-running Control Symmetric task (takes >1.8s if NOT cancelled).
        let ctrl_nat = loopback_symmetric_nat(ctrl_sink_port, Ipv4Addr::new(198, 16, 250, 10));
        let mut submitted = false;
        for _ in 0..50 {
            if coordinator.submit_control(peer_ip, 5001, ctrl_nat.clone()) {
                submitted = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(submitted, "control worker should accept task");

        let mut buf = [0u8; 256];
        let (n, _) = ctrl_sink
            .recv_from(&mut buf)
            .expect("control worker should start emitting");
        assert!(n >= 12);

        // Simulate duplicate coalesced PunchStart: cancel_autonomous_peer MUST return false
        // and leave the running Control worker completely undisturbed!
        assert!(
            !coordinator.cancel_autonomous_peer(peer_ip),
            "cancel_autonomous_peer must not cancel a Control-owned task"
        );
        // The Control Symmetric worker must STILL be actively executing its scan (busy on sync_channel(0)).
        let state = coordinator.inner.generations.state.lock();
        let active = state.active_by_peer.get(&peer_ip).copied().unwrap();
        assert_eq!(active.owner, PunchTaskOwner::Control(5001));
        assert!(
            state
                .running_by_peer
                .get(&peer_ip)
                .is_some_and(|gens| gens.contains(&active.generation)),
            "running Control worker must remain active after duplicate PunchStart"
        );
        drop(state);
        // Cleanup by explicitly cancelling peer at end of test.
        coordinator.cancel_peer(peer_ip);
    }

    #[test]
    fn late_autonomous_action_after_control_takeover_cannot_preempt_control_worker() {
        let coordinator = setup_real_punch_workers();
        let autonomous_mgr = AutonomousPunchManager::new();
        let self_vip = Ipv4Addr::new(10, 26, 0, 2);
        let peer_ip = Ipv4Addr::new(10, 26, 0, 5);
        let now = Instant::now();

        let auto_sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let auto_sink_port = auto_sink.local_addr().unwrap().port();
        auto_sink
            .set_read_timeout(Some(Duration::from_millis(80)))
            .unwrap();

        let ctrl_sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ctrl_sink_port = ctrl_sink.local_addr().unwrap().port();
        ctrl_sink
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        // Step 1: Thread A generates an autonomous submit action from an incoming Offer,
        // then pauses right before enqueueing into PunchCoordinator!
        let mut offer = PeerPunchOffer::new();
        offer.session_id = 777;
        offer.attempt = 1;
        offer.candidate_ttl_ms = 10_000;
        offer.nat_type = EnumOrUnknown::new(PunchNatType::Cone);
        offer.punch_model = EnumOrUnknown::new(PunchNatModel::IPv4Udp);
        let mut ep = PunchEndpoint::new();
        ep.ip = u32::from(Ipv4Addr::new(198, 16, 250, 11));
        ep.port = 41000;
        offer.public_udp_endpoints.push(ep);
        let local_nat = loopback_cone_nat(41001);

        let mut actions = autonomous_mgr.handle_offer(
            "dev-b",
            self_vip,
            "dev-a",
            peer_ip,
            &offer.write_to_bytes().unwrap(),
            false,
            true,
            true,
            UseChannelType::Auto,
            None,
            &local_nat,
            1,
            now,
        );
        assert_eq!(actions.submit_punch.len(), 1);
        let mut stale_submit = actions.submit_punch.pop().unwrap();
        // Direct the stale autonomous action at auto_sink so any stray execution is observable.
        stale_submit.peer_nat = loopback_cone_nat(auto_sink_port);
        assert!(autonomous_mgr.is_autonomous_token_valid(
            stale_submit.peer_vip,
            stale_submit.session_id,
            stale_submit.ownership_token,
        ));

        // Step 2: Before Thread A executes `stale_submit`, Thread B receives Control PunchStart,
        // cancels autonomous ownership, and starts a long-running Control task!
        let cancel_pkt = autonomous_mgr.on_control_punch_start(peer_ip);
        assert!(cancel_pkt.is_some());
        let _ = coordinator.cancel_autonomous_peer(peer_ip);

        let ctrl_nat = loopback_symmetric_nat(ctrl_sink_port, Ipv4Addr::new(198, 16, 250, 12));
        let mut ctrl_submitted = false;
        for _ in 0..50 {
            if coordinator.submit_control(peer_ip, 888, ctrl_nat.clone()) {
                ctrl_submitted = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(ctrl_submitted, "control task must start cleanly");

        let mut buf = [0u8; 256];
        let (ctrl_n, _) = ctrl_sink
            .recv_from(&mut buf)
            .expect("control worker should be actively running");
        assert!(ctrl_n >= 12);

        // Step 3: Now Thread A wakes up and attempts to submit its pre-takeover autonomous action!
        let enqueued = coordinator.submit_autonomous_with_guard(
            stale_submit.peer_vip,
            stale_submit.session_id,
            stale_submit.peer_nat,
            || {
                autonomous_mgr.is_autonomous_token_valid(
                    stale_submit.peer_vip,
                    stale_submit.session_id,
                    stale_submit.ownership_token,
                )
            },
        );
        assert!(
            !enqueued,
            "late pre-takeover autonomous action MUST be rejected atomically"
        );
        assert!(
            auto_sink.recv_from(&mut buf).is_err(),
            "stale autonomous action must emit zero UDP probes"
        );

        // Control task MUST remain the active & running owner for peer_ip!
        let state = coordinator.inner.generations.state.lock();
        let active = state.active_by_peer.get(&peer_ip).copied().unwrap();
        assert_eq!(active.owner, PunchTaskOwner::Control(888));
        assert!(
            state
                .running_by_peer
                .get(&peer_ip)
                .is_some_and(|gens| gens.contains(&active.generation)),
            "Control task must NOT be cancelled or preempted by late autonomous action"
        );
        drop(state);
        coordinator.cancel_peer(peer_ip);
    }
}
