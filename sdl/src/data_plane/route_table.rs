use fnv::{FnvHashMap, FnvHashSet};
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crossbeam_utils::atomic::AtomicCell;
use parking_lot::RwLock;

use crate::data_plane::route::Route;
use crate::data_plane::use_channel_type::UseChannelType;
use crate::transport::TransportEndpoint;

type RouteLiveness = AtomicCell<Instant>;
type RouteMap = FnvHashMap<Ipv4Addr, Vec<(Route, RouteLiveness)>>;
type PeerActivityMap = FnvHashMap<Ipv4Addr, PeerActivity>;

// Payloads can be much more frequent than the idle window needs.  Updating at
// this cadence keeps a busy peer active without serialising every packet on a
// map write lock.
const PEER_ACTIVITY_REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

pub(crate) struct RouteTable {
    routes: RwLock<RouteMap>,
    peer_activity: RwLock<PeerActivityMap>,
    direct_endpoints: RwLock<FnvHashSet<TransportEndpoint>>,
    latency_first: bool,
    use_channel_type: AtomicCell<UseChannelType>,
}

pub(super) struct StaleRouteCandidate {
    pub peer_ip: Ipv4Addr,
    pub route: Route,
    last_read: Instant,
}

pub(super) struct RouteMaintenanceSnapshot {
    pub expired: Vec<StaleRouteCandidate>,
    pub next_deadline: Option<Instant>,
}

struct PeerActivity {
    // A timeout may claim recovery before the peer has ever carried payload.
    // Such a marker must not make the peer appear active in the UI.
    last_payload: AtomicCell<Option<Instant>>,
    direct_recovery_requested: AtomicCell<bool>,
}

impl PeerActivity {
    fn new(last_payload: Option<Instant>) -> Self {
        Self {
            last_payload: AtomicCell::new(last_payload),
            direct_recovery_requested: AtomicCell::new(false),
        }
    }
}

impl RouteTable {
    pub(crate) fn new(use_channel_type: UseChannelType, latency_first: bool) -> Self {
        Self {
            routes: RwLock::new(FnvHashMap::with_capacity_and_hasher(64, Default::default())),
            peer_activity: RwLock::new(FnvHashMap::with_capacity_and_hasher(
                64,
                Default::default(),
            )),
            direct_endpoints: RwLock::new(FnvHashSet::with_capacity_and_hasher(
                64,
                Default::default(),
            )),
            use_channel_type: AtomicCell::new(use_channel_type),
            latency_first,
        }
    }

    pub fn use_channel_type(&self) -> UseChannelType {
        self.use_channel_type.load()
    }

    pub fn latency_first(&self) -> bool {
        self.latency_first
    }

    pub(super) fn maintenance_snapshot_at(
        &self,
        now: Instant,
        read_idle: Duration,
    ) -> RouteMaintenanceSnapshot {
        let mut expired = Vec::new();
        let mut next_deadline = None;
        let routes = self.routes.read();
        for (ip, paths) in routes.iter() {
            for (route, time) in paths {
                if !route.is_p2p() {
                    continue;
                }
                let last_read = time.load();
                let deadline = last_read + read_idle;
                if deadline <= now {
                    expired.push(StaleRouteCandidate {
                        peer_ip: *ip,
                        route: *route,
                        last_read,
                    });
                }
                next_deadline = Some(
                    next_deadline.map_or(deadline, |previous: Instant| previous.min(deadline)),
                );
            }
        }
        RouteMaintenanceSnapshot {
            expired,
            next_deadline,
        }
    }

    pub fn set_use_channel_type(&self, use_channel_type: UseChannelType) {
        let mut route_table = self.routes.write();
        for routes in route_table.values_mut() {
            routes.retain(|(route, _)| match use_channel_type {
                UseChannelType::Relay => !route.is_p2p(),
                UseChannelType::P2p => route.is_p2p(),
                UseChannelType::Auto => true,
            });
        }
        route_table.retain(|_, routes| !routes.is_empty());
        Self::rebuild_direct_endpoints(&route_table, &mut self.direct_endpoints.write());
        // Admission checks in add_route_ hold the same lock. Publish the new
        // mode only after incompatible routes have been removed.
        self.use_channel_type.store(use_channel_type);
    }

    /// Returns whether a new direct-path deadline was introduced. Refreshing
    /// existing liveness only postpones expiry and need not wake maintenance.
    pub fn add_route_if_absent(&self, vip: Ipv4Addr, route: Route) -> bool {
        self.add_route_(vip, route, true)
    }

    pub fn add_route(&self, vip: Ipv4Addr, route: Route) -> bool {
        self.add_route_(vip, route, false)
    }

    fn add_route_(&self, vip: Ipv4Addr, route: Route, only_if_absent: bool) -> bool {
        let mut route_table = self.routes.write();
        // Keep the mode check and insertion in one critical section with
        // set_use_channel_type, so an old-mode route cannot arrive after pruning.
        match self.use_channel_type() {
            UseChannelType::Relay if route.is_p2p() => return false,
            UseChannelType::P2p if !route.is_p2p() => return false,
            UseChannelType::Relay | UseChannelType::P2p | UseChannelType::Auto => {}
        }
        let key = route.endpoint;
        let list = route_table
            .entry(vip)
            .or_insert_with(|| Vec::with_capacity(4));
        let mut exist = false;
        let mut new_direct_deadline = route.is_p2p();
        for (x, time) in list.iter_mut() {
            if x.metric < route.metric && !self.latency_first {
                return false;
            }
            if x.endpoint == key {
                if only_if_absent {
                    return false;
                }
                new_direct_deadline &= !x.is_p2p();
                x.metric = route.metric;
                x.kind = route.kind;
                x.rt = route.rt;
                x.loss_rate = route.loss_rate;
                exist = true;
                time.store(Instant::now());
                break;
            }
        }
        if exist {
            list.sort_by_key(|(k, _)| k.rt);
        } else {
            if !self.latency_first && route.is_p2p() {
                list.retain(|(k, _)| k.is_p2p());
            }
            list.sort_by_key(|(k, _)| k.rt);
            list.push((route, AtomicCell::new(Instant::now())));
        }
        Self::rebuild_direct_endpoints(&route_table, &mut self.direct_endpoints.write());
        if route.is_p2p() {
            self.reset_direct_recovery_request(&vip);
        }
        new_direct_deadline
    }

    #[cfg(test)]
    pub fn get_routes(&self, vip: &Ipv4Addr) -> Option<Vec<Route>> {
        self.routes
            .read()
            .get(vip)
            .map(|v| v.iter().map(|(i, _)| *i).collect())
    }

    #[cfg(test)]
    pub fn get_first_route(&self, vip: &Ipv4Addr) -> Option<Route> {
        self.routes.read().get(vip).and_then(|routes| {
            routes
                .iter()
                // A negative RTT marks a direct route that is being
                // re-measured. It must not be used by forwarding or the
                // public route/CLI view before its Pong is received.
                .find_map(|(route, _)| (route.rt >= 0).then_some(*route))
        })
    }

    /// Like `get_first_route`, but never exposes a direct route whose
    /// liveness has already expired. This keeps forwarding and the public
    /// route view aligned with payload selection while cleanup catches up.
    pub fn get_first_live_route(&self, vip: &Ipv4Addr, stale_timeout: Duration) -> Option<Route> {
        self.routes.read().get(vip).and_then(|routes| {
            routes.iter().find_map(|(route, liveness)| {
                (route.rt >= 0 && (!route.is_p2p() || liveness.load().elapsed() < stale_timeout))
                    .then_some(*route)
            })
        })
    }

    pub fn get_one_p2p_route(&self, vip: &Ipv4Addr) -> Option<Route> {
        self.routes
            .read()
            .get(vip)
            .and_then(|v| v.iter().find_map(|(i, _)| i.is_p2p().then_some(*i)))
    }

    pub fn get_one_measured_p2p_route(&self, vip: &Ipv4Addr) -> Option<Route> {
        self.routes.read().get(vip).and_then(|v| {
            v.iter()
                .find_map(|(i, _)| (i.is_p2p() && i.has_measured_rt()).then_some(*i))
        })
    }

    /// Returns the measured, live direct route usable for this payload and
    /// whether a live direct route exists.  A route that has outlived the
    /// maintenance window is treated as absent immediately, rather than
    /// waiting for the cleanup worker to remove it.
    pub fn payload_route_read(
        &self,
        vip: &Ipv4Addr,
        stale_timeout: Duration,
    ) -> (Option<Route>, bool) {
        let route_table = self.routes.read();
        let Some(routes) = route_table.get(vip) else {
            return (None, false);
        };
        let mut measured_direct = None;
        let mut has_direct = false;
        for (route, liveness) in routes {
            if route.is_p2p() && liveness.load().elapsed() < stale_timeout {
                has_direct = true;
                if measured_direct.is_none() && route.has_measured_rt() {
                    measured_direct = Some(*route);
                }
            }
        }
        (measured_direct, has_direct)
    }

    pub fn get_one_p2p_ip(&self, endpoint: &TransportEndpoint) -> Option<Ipv4Addr> {
        let table = self.routes.read();
        for (k, v) in table.iter() {
            for (route, _) in v {
                if &route.endpoint == endpoint && route.is_p2p() {
                    return Some(*k);
                }
            }
        }
        None
    }

    pub fn has_direct_endpoint(&self, endpoint: &TransportEndpoint) -> bool {
        self.direct_endpoints.read().contains(endpoint)
    }

    pub fn has_direct_path(&self, vip: &Ipv4Addr, endpoint: &TransportEndpoint) -> bool {
        self.routes
            .read()
            .get(vip)
            .map(|routes| {
                routes
                    .iter()
                    .any(|(route, _)| route.is_p2p() && &route.endpoint == endpoint)
            })
            .unwrap_or(false)
    }

    pub fn no_need_punch(&self, vip: &Ipv4Addr) -> bool {
        self.routes
            .read()
            .get(vip)
            .map(|v| v.iter().any(|(k, _)| k.is_p2p()))
            .unwrap_or(false)
    }

    pub fn p2p_num(&self, vip: &Ipv4Addr) -> usize {
        self.routes
            .read()
            .get(vip)
            .map(|v| v.iter().filter(|(k, _)| k.is_p2p()).count())
            .unwrap_or(0)
    }

    pub fn snapshot_routes(&self) -> Vec<(Ipv4Addr, Vec<Route>)> {
        self.routes
            .read()
            .iter()
            .map(|(k, v)| (*k, v.iter().map(|(i, _)| *i).collect()))
            .collect()
    }

    pub fn snapshot_direct_routes(&self) -> Vec<(Ipv4Addr, Route)> {
        let table = self.routes.read();
        let mut list = Vec::with_capacity(8);
        for (ip, routes) in table.iter() {
            for (route, _) in routes.iter() {
                if route.is_p2p() {
                    list.push((*ip, *route));
                    break;
                }
            }
        }
        list
    }

    /// Records application payload traffic for the UI activity state. Route
    /// health is maintained independently by the route heartbeat and stale
    /// cleanup loops.
    pub fn activate_peer(&self, vip: &Ipv4Addr, idle_timeout: std::time::Duration) -> bool {
        let now = Instant::now();
        if let Some(activity) = self.peer_activity.read().get(vip) {
            let previous = activity.last_payload.load();
            let elapsed = previous.map(|previous| now.saturating_duration_since(previous));
            if elapsed.is_none_or(|elapsed| elapsed >= idle_timeout) {
                if activity
                    .last_payload
                    .compare_exchange(previous, Some(now))
                    .is_ok()
                {
                    return true;
                }
                return false;
            }
            if elapsed.is_some_and(|elapsed| elapsed >= PEER_ACTIVITY_REFRESH_INTERVAL) {
                let _ = activity.last_payload.compare_exchange(previous, Some(now));
            }
            return false;
        }

        // Only the thread that inserts this first activity marker reports the
        // first activation. Concurrent payload handlers see the marker.
        let mut activity = self.peer_activity.write();
        if let Some(activity) = activity.get(vip) {
            // Timeout recovery can insert an idle-only marker between our
            // read and write guards. Record this first payload even in that
            // race; an actual concurrent payload activation already has Some.
            return activity
                .last_payload
                .compare_exchange(None, Some(now))
                .is_ok();
        }
        activity.insert(*vip, PeerActivity::new(Some(now)));
        drop(activity);
        true
    }

    pub fn is_peer_active(&self, vip: &Ipv4Addr, idle_timeout: std::time::Duration) -> bool {
        self.peer_activity.read().get(vip).is_some_and(|activity| {
            activity
                .last_payload
                .load()
                .is_some_and(|last| last.elapsed() < idle_timeout)
        })
    }

    /// Claims the one immediate control-plane recovery request permitted while
    /// a peer has traffic but no direct route. A new direct route resets it.
    pub fn take_direct_recovery_request(&self, vip: &Ipv4Addr, has_direct_route: bool) -> bool {
        if has_direct_route {
            return false;
        }
        self.peer_activity.read().get(vip).is_some_and(|activity| {
            activity
                .direct_recovery_requested
                .compare_exchange(false, true)
                .is_ok()
        })
    }

    /// Shares the payload recovery latch. Holding the route read guard through
    /// the claim serializes it with insertion/reset without invoking callbacks
    /// under either table lock. A timeout alone does not count as payload.
    pub(super) fn take_direct_timeout_request(&self, vip: &Ipv4Addr) -> bool {
        let routes = self.routes.read();
        if routes
            .get(vip)
            .is_some_and(|paths| paths.iter().any(|(route, _)| route.is_p2p()))
        {
            return false;
        }
        if let Some(activity) = self.peer_activity.read().get(vip) {
            return activity
                .direct_recovery_requested
                .compare_exchange(false, true)
                .is_ok();
        }
        self.peer_activity
            .write()
            .entry(*vip)
            .or_insert_with(|| PeerActivity::new(None))
            .direct_recovery_requested
            .compare_exchange(false, true)
            .is_ok()
    }

    fn reset_direct_recovery_request(&self, vip: &Ipv4Addr) {
        if let Some(activity) = self.peer_activity.read().get(vip) {
            activity.direct_recovery_requested.store(false);
        }
    }

    pub fn remove_route(&self, vip: &Ipv4Addr, endpoint: TransportEndpoint) -> bool {
        self.remove_route_if(vip, endpoint, |_, _| true)
    }

    fn remove_route_if(
        &self,
        vip: &Ipv4Addr,
        endpoint: TransportEndpoint,
        should_remove: impl Fn(&Route, Instant) -> bool,
    ) -> bool {
        let mut write_guard = self.routes.write();
        let mut removed_direct = false;
        if let Some(routes) = write_guard.get_mut(vip) {
            routes.retain(|(route, time)| {
                if route.endpoint == endpoint && should_remove(route, time.load()) {
                    removed_direct |= route.is_p2p();
                    false
                } else {
                    true
                }
            });
            if routes.is_empty() {
                write_guard.remove(vip);
            }
        }
        Self::rebuild_direct_endpoints(&write_guard, &mut self.direct_endpoints.write());
        // Removing paths never rearms recovery. Only learning a direct route
        // begins a new recovery cycle; concurrent expiry sources share one claim.
        removed_direct
    }

    pub fn update_read_time(&self, vip: &Ipv4Addr, endpoint: &TransportEndpoint) {
        self.update_read_time_at(vip, endpoint, Instant::now());
    }

    pub(super) fn update_read_time_at(
        &self,
        vip: &Ipv4Addr,
        endpoint: &TransportEndpoint,
        now: Instant,
    ) {
        if let Some(routes) = self.routes.read().get(vip) {
            for (route, time) in routes {
                if &route.endpoint == endpoint {
                    time.store(now);
                    break;
                }
            }
        }
    }

    /// Keeps direct endpoints across a local suspend/resume, but makes them
    /// ineligible for payload selection until a fresh heartbeat measures them.
    /// Their liveness is reset so stale cleanup cannot race the revalidation
    /// window.
    #[cfg(test)]
    pub fn invalidate_direct_routes_for_revalidation(&self) -> Vec<(Ipv4Addr, Route)> {
        self.invalidate_direct_routes_for_revalidation_at(Instant::now())
    }

    pub(super) fn invalidate_direct_routes_for_revalidation_at(
        &self,
        now: Instant,
    ) -> Vec<(Ipv4Addr, Route)> {
        let mut route_table = self.routes.write();
        let mut routes_to_probe = Vec::new();
        for (vip, routes) in route_table.iter_mut() {
            let mut changed = false;
            for (route, liveness) in routes.iter_mut() {
                if route.is_p2p() {
                    route.rt = -1;
                    route.loss_rate = None;
                    liveness.store(now);
                    routes_to_probe.push((*vip, *route));
                    changed = true;
                }
            }
            if changed {
                // Keep the same ascending RTT order used by add_route. The
                // -1 revalidation marker deliberately sorts first, but route
                // selection rejects it until a fresh Pong supplies an RTT.
                routes.sort_by_key(|(route, _)| route.rt);
            }
        }
        routes_to_probe
    }

    /// Removes a direct route only when it is still awaiting a post-resume
    /// measurement. A Pong may have refreshed it while its grace timer was
    /// pending, in which case the route is preserved.
    #[cfg(test)]
    pub fn remove_unmeasured_direct_route(
        &self,
        vip: &Ipv4Addr,
        endpoint: TransportEndpoint,
    ) -> bool {
        self.remove_route_if(vip, endpoint, |route, _| route.is_p2p() && route.rt < 0)
    }

    pub(super) fn remove_revalidation_route(
        &self,
        vip: &Ipv4Addr,
        endpoint: TransportEndpoint,
        started_at: Instant,
    ) -> bool {
        self.remove_route_if(vip, endpoint, |route, last_read| {
            route.is_p2p() && route.rt < 0 && last_read == started_at
        })
    }

    /// Scan results are hints. Recheck the observed liveness under the write
    /// guard so a Pong or a new underlay generation wins over an old scan.
    pub(super) fn remove_stale_direct_route_at(
        &self,
        candidate: &StaleRouteCandidate,
        now: Instant,
        read_idle: Duration,
    ) -> bool {
        self.remove_route_if(
            &candidate.peer_ip,
            candidate.route.endpoint,
            |route, last_read| {
                route.is_p2p() && last_read == candidate.last_read && last_read + read_idle <= now
            },
        )
    }

    pub fn clear_peer(&self, vip: &Ipv4Addr) {
        let mut route_table = self.routes.write();
        route_table.remove(vip);
        Self::rebuild_direct_endpoints(&route_table, &mut self.direct_endpoints.write());
        drop(route_table);
        self.peer_activity.write().remove(vip);
    }

    pub fn clear_all(&self) {
        self.routes.write().clear();
        self.direct_endpoints.write().clear();
        self.peer_activity.write().clear();
    }

    /// Drops only direct P2P paths while retaining relay paths as an immediate
    /// fallback after the local underlay has changed.
    pub fn clear_direct_routes(&self) -> Vec<Ipv4Addr> {
        let mut route_table = self.routes.write();
        let mut affected_peers = Vec::new();
        route_table.retain(|vip, routes| {
            let before = routes.len();
            routes.retain(|(route, _)| !route.is_p2p());
            if routes.len() != before {
                affected_peers.push(*vip);
            }
            !routes.is_empty()
        });
        Self::rebuild_direct_endpoints(&route_table, &mut self.direct_endpoints.write());
        affected_peers
    }

    pub fn retain_peers(&self, valid_peers: &HashSet<Ipv4Addr>) {
        let mut route_table = self.routes.write();
        route_table.retain(|vip, _| valid_peers.contains(vip));
        Self::rebuild_direct_endpoints(&route_table, &mut self.direct_endpoints.write());
        drop(route_table);
        self.peer_activity
            .write()
            .retain(|vip, _| valid_peers.contains(vip));
    }

    fn rebuild_direct_endpoints(
        route_table: &RouteMap,
        direct_endpoints: &mut FnvHashSet<TransportEndpoint>,
    ) {
        direct_endpoints.clear();
        for routes in route_table.values() {
            for (route, _) in routes {
                if route.is_p2p() {
                    direct_endpoints.insert(route.endpoint);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RouteTable;
    use crate::data_plane::route::Route;
    use crate::data_plane::use_channel_type::UseChannelType;
    use crate::transport::ConnectProtocol;
    use crate::transport::TransportEndpoint;
    use std::collections::HashSet;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    fn endpoint(port: u16) -> TransportEndpoint {
        TransportEndpoint::new(
            ConnectProtocol::UDP,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), port)),
        )
    }

    #[test]
    fn relay_mode_rejects_direct_routes() {
        let table = RouteTable::new(UseChannelType::Relay, false);
        let vip = Ipv4Addr::new(10, 0, 0, 2);
        table.add_route(vip, Route::with_default_rt(endpoint(1000), 1));
        assert!(table.get_first_route(&vip).is_none());
    }

    #[test]
    fn p2p_mode_rejects_relay_routes() {
        let table = RouteTable::new(UseChannelType::P2p, false);
        let vip = Ipv4Addr::new(10, 0, 0, 3);
        table.add_route(vip, Route::with_default_rt(endpoint(1001), 2));
        assert!(table.get_first_route(&vip).is_none());
    }

    #[test]
    fn direct_routes_replace_relay_routes_when_not_latency_first() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 4);
        table.add_route(vip, Route::with_default_rt(endpoint(1002), 2));
        table.add_route(vip, Route::with_default_rt(endpoint(1003), 1));

        let routes = table.get_routes(&vip).unwrap();
        assert_eq!(routes.len(), 1);
        assert!(routes[0].is_p2p());
    }

    #[test]
    fn measured_p2p_route_excludes_default_rt_routes() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 4);
        let default_rt = endpoint(1003);
        table.add_route(vip, Route::with_default_rt(default_rt, 1));
        assert!(table.get_one_p2p_route(&vip).is_some());
        assert!(table.get_one_measured_p2p_route(&vip).is_none());

        table.add_route(vip, Route::new(default_rt, 1, 42));
        assert_eq!(table.get_one_measured_p2p_route(&vip).unwrap().rt, 42);
    }

    #[test]
    fn payload_route_read_treats_stale_direct_routes_as_absent() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 22);
        table.add_route(vip, Route::new(endpoint(2022), 1, 7));

        assert!(table
            .payload_route_read(&vip, Duration::from_secs(1))
            .0
            .is_some());
        thread::sleep(Duration::from_millis(5));
        let (route, has_direct) = table.payload_route_read(&vip, Duration::from_millis(1));
        assert!(route.is_none());
        assert!(!has_direct);
    }

    #[test]
    fn gateway_relay_with_unchanged_ttl_does_not_displace_direct_route() {
        let vip = Ipv4Addr::new(10, 0, 0, 23);
        let direct = Route::new(endpoint(2023), 1, 50);
        let relay = Route::with_kind(
            endpoint(2024),
            crate::data_plane::route_state::RouteKind::GatewayRelay,
            1,
            5,
        );
        let table = RouteTable::new(UseChannelType::Auto, false);
        assert!(table.add_route(vip, direct));
        assert!(!table.add_route(vip, relay));
        assert_eq!(
            table
                .get_first_live_route(&vip, Duration::from_secs(30))
                .unwrap()
                .endpoint,
            direct.endpoint
        );
    }

    #[test]
    fn live_route_view_falls_back_when_direct_route_is_stale() {
        let table = RouteTable::new(UseChannelType::Auto, true);
        let vip = Ipv4Addr::new(10, 0, 0, 23);
        let direct = Route::new(endpoint(2023), 1, 1);
        let relay = Route::new(
            TransportEndpoint::new(
                ConnectProtocol::TCP,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2024)),
            ),
            2,
            10,
        );
        table.add_route(vip, direct);
        table.add_route(vip, relay);

        thread::sleep(Duration::from_millis(5));
        assert_eq!(
            table
                .get_first_live_route(&vip, Duration::from_millis(1))
                .unwrap()
                .endpoint,
            relay.endpoint
        );
    }

    #[test]
    fn retain_peers_drops_stale_routes() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip1 = Ipv4Addr::new(10, 0, 0, 4);
        let vip2 = Ipv4Addr::new(10, 0, 0, 5);
        table.add_route(vip1, Route::with_default_rt(endpoint(1002), 2));
        table.add_route(vip2, Route::with_default_rt(endpoint(1003), 2));

        table.retain_peers(&HashSet::from([vip2]));

        assert!(table.get_first_route(&vip1).is_none());
        assert!(table.get_first_route(&vip2).is_some());
    }

    #[test]
    fn direct_endpoint_index_tracks_route_lifecycle() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 6);
        let direct = endpoint(1006);
        let relay = TransportEndpoint::new(
            ConnectProtocol::TCP,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 2006)),
        );

        table.add_route(vip, Route::with_default_rt(direct, 1));
        table.add_route(vip, Route::with_default_rt(relay, 2));
        assert!(table.has_direct_endpoint(&direct));
        assert!(!table.has_direct_endpoint(&relay));

        table.set_use_channel_type(UseChannelType::Relay);
        assert!(!table.has_direct_endpoint(&direct));

        table.set_use_channel_type(UseChannelType::Auto);
        table.add_route(vip, Route::with_default_rt(direct, 1));
        assert!(table.has_direct_endpoint(&direct));

        table.remove_route(&vip, direct);
        assert!(!table.has_direct_endpoint(&direct));
    }

    #[test]
    fn channel_mode_is_published_only_after_route_pruning() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let vip = Ipv4Addr::new(10, 0, 0, 24);
        let direct = endpoint(1024);
        table.add_route(vip, Route::with_default_rt(direct, 1));

        let write_guard = table.routes.write();
        let start = Arc::new(Barrier::new(2));
        let setter = {
            let table = table.clone();
            let start = start.clone();
            thread::spawn(move || {
                start.wait();
                table.set_use_channel_type(UseChannelType::Relay);
            })
        };
        start.wait();
        // The setter is blocked by the table lock; it must not advertise the
        // new mode while the old direct route is still present.
        thread::sleep(Duration::from_millis(10));
        assert_eq!(table.use_channel_type(), UseChannelType::Auto);
        drop(write_guard);
        setter.join().unwrap();

        assert_eq!(table.use_channel_type(), UseChannelType::Relay);
        assert!(!table.has_direct_endpoint(&direct));
        table.add_route(vip, Route::with_default_rt(direct, 1));
        assert!(!table.has_direct_endpoint(&direct));
    }

    #[test]
    fn concurrent_mode_switch_and_route_add_leave_no_disallowed_route() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let vip = Ipv4Addr::new(10, 0, 0, 25);
        let direct = endpoint(1025);
        let start = Arc::new(Barrier::new(3));
        let setter = {
            let table = table.clone();
            let start = start.clone();
            thread::spawn(move || {
                start.wait();
                table.set_use_channel_type(UseChannelType::Relay);
            })
        };
        let adder = {
            let table = table.clone();
            let start = start.clone();
            thread::spawn(move || {
                start.wait();
                table.add_route(vip, Route::with_default_rt(direct, 1));
            })
        };
        start.wait();
        setter.join().unwrap();
        adder.join().unwrap();

        assert_eq!(table.use_channel_type(), UseChannelType::Relay);
        assert!(!table.has_direct_endpoint(&direct));
        assert!(table.get_routes(&vip).is_none());
    }

    #[test]
    fn clear_all_drops_routes_and_direct_route_index() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 7);
        let direct = endpoint(1007);

        table.add_route(vip, Route::with_default_rt(direct, 1));
        assert!(table.get_first_route(&vip).is_some());
        assert!(table.has_direct_endpoint(&direct));

        table.clear_all();

        assert!(table.get_first_route(&vip).is_none());
        assert!(!table.has_direct_endpoint(&direct));
        assert!(table.snapshot_routes().is_empty());
    }

    #[test]
    fn clear_direct_routes_preserves_relay_fallback() {
        let table = RouteTable::new(UseChannelType::Auto, true);
        let vip = Ipv4Addr::new(10, 0, 0, 8);
        let direct = endpoint(1008);
        let relay = TransportEndpoint::new(
            ConnectProtocol::TCP,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 2008)),
        );
        table.add_route(vip, Route::with_default_rt(direct, 1));
        table.add_route(vip, Route::with_default_rt(relay, 2));

        assert_eq!(table.clear_direct_routes(), vec![vip]);

        assert!(table.get_one_p2p_route(&vip).is_none());
        assert_eq!(table.get_first_route(&vip).unwrap().endpoint, relay);
        assert!(!table.has_direct_endpoint(&direct));
    }

    #[test]
    fn unmeasured_direct_route_does_not_outrank_relay() {
        let table = RouteTable::new(UseChannelType::Auto, true);
        let vip = Ipv4Addr::new(10, 0, 0, 13);
        let direct = Route::new(endpoint(1013), 1, -1);
        let relay = Route::new(
            TransportEndpoint::new(
                ConnectProtocol::TCP,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2013)),
            ),
            2,
            10,
        );
        table.add_route(vip, direct);
        table.add_route(vip, relay);

        assert_eq!(
            table.get_first_route(&vip).unwrap().endpoint,
            relay.endpoint
        );
    }

    #[test]
    fn underlay_revalidation_keeps_the_direct_endpoint_but_requires_a_new_measurement() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 14);
        let direct = Route::new(endpoint(1014), 1, 42).with_loss_rate(Some(0.2));
        table.add_route(vip, direct);

        let routes_to_probe = table.invalidate_direct_routes_for_revalidation();
        assert_eq!(routes_to_probe.len(), 1);
        assert_eq!(routes_to_probe[0].0, vip);
        assert_eq!(routes_to_probe[0].1.endpoint, direct.endpoint);
        let (measured, has_direct) = table.payload_route_read(&vip, Duration::from_secs(1));
        assert!(measured.is_none());
        assert!(has_direct);
        let route = table
            .get_one_p2p_route(&vip)
            .expect("preserved direct route");
        assert_eq!(route.rt, -1);
        assert_eq!(route.loss_rate, None);
    }

    #[test]
    fn revalidation_expiry_never_removes_a_route_that_a_pong_refreshed() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 15);
        let key = endpoint(1015);
        table.add_route(vip, Route::new(key, 1, 42));
        table.invalidate_direct_routes_for_revalidation();
        table.add_route(vip, Route::new(key, 1, 12));

        assert!(!table.remove_unmeasured_direct_route(&vip, key));
        assert_eq!(table.get_one_measured_p2p_route(&vip).unwrap().rt, 12);
    }

    #[test]
    fn learning_a_direct_route_does_not_mark_the_peer_active() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 9);
        table.add_route(vip, Route::with_default_rt(endpoint(1009), 1));

        assert!(!table.is_peer_active(&vip, Duration::from_secs(30)));
    }

    #[test]
    fn peer_activity_reactivation_preserves_route_measurement() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 10);
        let direct = Route::new(endpoint(1010), 1, 42);
        table.add_route(vip, direct);
        assert!(table.get_one_measured_p2p_route(&vip).is_some());

        assert!(table.activate_peer(&vip, Duration::from_secs(1)));
        assert!(table.get_one_measured_p2p_route(&vip).is_some());
        assert!(table.is_peer_active(&vip, Duration::from_secs(1)));
        assert!(!table.activate_peer(&vip, Duration::from_secs(1)));

        thread::sleep(Duration::from_millis(5));
        assert!(!table.is_peer_active(&vip, Duration::from_millis(1)));
        assert!(table.activate_peer(&vip, Duration::from_millis(1)));
        assert_eq!(
            table.get_one_measured_p2p_route(&vip).unwrap().endpoint,
            direct.endpoint
        );
    }

    #[test]
    fn concurrent_peer_activity_reactivation_reports_one_activation() {
        let table = Arc::new(RouteTable::new(UseChannelType::Auto, false));
        let vip = Ipv4Addr::new(10, 0, 0, 11);
        table.add_route(vip, Route::with_default_rt(endpoint(1011), 1));
        let _ = table.activate_peer(&vip, Duration::from_millis(1));
        thread::sleep(Duration::from_millis(5));

        let barrier = Arc::new(Barrier::new(3));
        let workers = (0..2)
            .map(|_| {
                let table = table.clone();
                let barrier = barrier.clone();
                thread::spawn(move || {
                    barrier.wait();
                    usize::from(table.activate_peer(&vip, Duration::from_millis(1)))
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();

        assert_eq!(
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .sum::<usize>(),
            1
        );
    }

    #[test]
    fn traffic_after_direct_routes_are_cleared_requests_one_recovery() {
        let table = RouteTable::new(UseChannelType::Auto, false);
        let vip = Ipv4Addr::new(10, 0, 0, 12);
        let direct = Route::with_default_rt(endpoint(1012), 1);
        table.add_route(vip, direct);
        let _ = table.activate_peer(&vip, Duration::from_secs(30));

        assert!(!table.take_direct_recovery_request(&vip, true));
        assert_eq!(table.clear_direct_routes(), vec![vip]);
        assert!(table.take_direct_recovery_request(&vip, false));
        assert!(!table.take_direct_recovery_request(&vip, false));

        table.add_route(vip, direct);
        table.remove_route(&vip, direct.endpoint);
        assert!(table.take_direct_recovery_request(&vip, false));
    }
}
