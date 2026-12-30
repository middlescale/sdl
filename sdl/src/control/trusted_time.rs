use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;

use crate::util::private_files::{read_private_bytes, write_private};

const TRUSTED_TIME_FILE_NAME: &str = "trusted-time.json";
const TRUSTED_TIME_VERSION: u64 = 1;
const MAX_TRUSTED_TIME_FILE_BYTES: usize = 16 * 1024;
pub(crate) const CLOCK_SKEW_TOLERANCE_MS: i64 = 5 * 60 * 1000;
pub(crate) const MIN_SANE_UNIX_MS: i64 = 1_700_000_000_000;
const TRUSTED_TIME_DEBOUNCE_MS: i64 = 3_600_000;
pub(crate) const MAX_CLOCK_SAMPLE_RTT_MS: u64 = 10_000;
pub(crate) const CLOCK_ADJUSTED_DISPLAY_THRESHOLD_MS: i64 = 30_000;
const CLOCK_JITTER_HOLD_THRESHOLD_MS: i64 = 500;
const CLOCK_ANCHOR_REFRESH_AGE_SECS: u64 = 60;
const MAX_IN_PROCESS_BACKWARD_STEP_MS: i64 = 2_000;

/// Platform monotonic timestamp that **includes system sleep/suspend time**:
/// - Linux / Android: `CLOCK_BOOTTIME`
/// - macOS / iOS: `mach_continuous_time()`
/// - Windows: `QueryInterruptTime()` (100ns ticks, includes sleep)
/// - Other targets: `std::time::Instant` fallback relative to process start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ContinuousInstant {
    ms: u64,
}

impl ContinuousInstant {
    pub(crate) fn now() -> Self {
        Self {
            ms: continuous_clock_now_ms(),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_millis_for_test(ms: u64) -> Self {
        Self { ms }
    }

    #[cfg(test)]
    pub(crate) fn saturating_add(self, dur: Duration) -> Self {
        let delta = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX);
        Self {
            ms: self.ms.saturating_add(delta),
        }
    }

    pub(crate) fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_millis(self.ms.saturating_sub(earlier.ms))
    }

    pub(crate) fn elapsed(self) -> Duration {
        Self::now().saturating_duration_since(self)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn continuous_clock_now_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    if rc == 0 && ts.tv_sec >= 0 {
        let secs = ts.tv_sec as u64;
        let nanos = (ts.tv_nsec.max(0)) as u64;
        return secs
            .saturating_mul(1_000)
            .saturating_add(nanos / 1_000_000);
    }
    fallback_process_mono_ms()
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn continuous_clock_now_ms() -> u64 {
    use std::sync::OnceLock;
    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }
    extern "C" {
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
        fn mach_continuous_time() -> u64;
    }
    static TIMEBASE: OnceLock<(u64, u64)> = OnceLock::new();
    let &(numer, denom) = TIMEBASE.get_or_init(|| {
        let mut info = MachTimebaseInfo { numer: 0, denom: 0 };
        let rc = unsafe { mach_timebase_info(&mut info) };
        if rc == 0 && info.denom > 0 {
            (u64::from(info.numer), u64::from(info.denom))
        } else {
            (1, 1)
        }
    });
    let ticks = unsafe { mach_continuous_time() };
    let nanos = (u128::from(ticks) * u128::from(numer)) / u128::from(denom);
    u64::try_from(nanos / 1_000_000).unwrap_or(u64::MAX)
}

#[cfg(target_os = "windows")]
fn continuous_clock_now_ms() -> u64 {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetTickCount64() -> u64;
    }
    // GetTickCount64 returns monotonic milliseconds since boot, including time
    // spent in sleep or hibernation, and is always provided by kernel32.dll.
    unsafe { GetTickCount64() }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "windows"
)))]
fn continuous_clock_now_ms() -> u64 {
    fallback_process_mono_ms()
}

#[allow(dead_code)]
fn fallback_process_mono_ms() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static BOOT: OnceLock<Instant> = OnceLock::new();
    u64::try_from(BOOT.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockSource {
    System,
    Control,
}

impl ClockSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Control => "control",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockStatus {
    Normal,
    Adjusted,
    Untrusted,
}

impl ClockStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Adjusted => "adjusted",
            Self::Untrusted => "untrusted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockDiagnostics {
    pub status: ClockStatus,
    pub source: ClockSource,
    pub offset_ms: i64,
    pub anchor_age_secs: Option<u64>,
    pub persisted_corrupted: bool,
}

#[derive(Debug, Clone, Copy)]
struct ControlClockAnchor {
    anchor_server_ms: i64,
    anchor_continuous: ContinuousInstant,
    sample_rtt_ms: i64,
}

impl ControlClockAnchor {
    fn logical_now_ms(&self, now_continuous: ContinuousInstant) -> i64 {
        let elapsed_ms = i64::try_from(
            now_continuous
                .saturating_duration_since(self.anchor_continuous)
                .as_millis(),
        )
        .unwrap_or(i64::MAX);
        self.anchor_server_ms.saturating_add(elapsed_ms)
    }
}

#[derive(Default)]
struct TrustedTimeInner {
    // Monotonic floor backed strictly by authenticated Control time (Control
    // logical clock or Control-signed credential timestamps). Never polluted
    // by unverified OS wall-clock readings.
    authoritative_floor_unix_ms: i64,
    // Unverified OS wall-clock observation used ONLY for offline anti-rollback
    // while no authenticated Control time has superseded it. Cleared as soon
    // as authenticated Control time is observed/reconciled so a fast OS clock
    // before first Control connection can NEVER permanently poison disk state.
    wall_floor_unix_ms: i64,
    last_persisted_at_ms: i64,
    // Monotonic anchor established on the first trusted system-wall observation
    // in this process so runtime wall-clock rollbacks are detected offline even
    // when the disk-persisted floor is debounced to 1h.
    monotonic_anchor: Option<(i64, ContinuousInstant)>,
    // Authenticated Control logical-clock anchor (in-memory only; never blindly
    // persisted across offline reboots). Driven strictly by platform continuous
    // clock (sleep-inclusive), completely independent of OS wall-clock jumps.
    control_anchor: Option<ControlClockAnchor>,
    // Set when an existing trusted-time file was unreadable, insecure,
    // corrupted, or used an unsupported schema/floor. While true, offline
    // cold-start recovery is strictly blocked until online Control reconciles
    // a fresh trusted-time floor.
    corrupted_persisted_state: bool,
}

impl TrustedTimeInner {
    fn effective_floor_unix_ms(&self) -> i64 {
        self.authoritative_floor_unix_ms
            .max(self.wall_floor_unix_ms)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrustedTimeReconcileOutcome {
    /// True ONLY when the trusted-time floor was accepted and durably
    /// persisted (clearing any prior `corrupted_persisted_state`).
    pub floor_reconciled: bool,
    /// True ONLY when the active clock (authenticated Control logical clock
    /// if anchored, otherwise local wall clock `wall_now_ms`) ALSO passed full
    /// clock-trust checks (minimum sane epoch, floor/monotonic anti-rollback
    /// when offline, and platform/test sync signal).
    pub clock_trusted: bool,
}

pub(crate) struct TrustedTimeState {
    path: Option<PathBuf>,
    inner: RwLock<TrustedTimeInner>,
    clock_untrusted: AtomicBool,
}

/// Reads the OS wall clock (Unix ms), applying test-only offset injection if
/// `SDL_TEST_WALL_CLOCK_OFFSET_FILE` or `SDL_TEST_WALL_CLOCK_OFFSET_MS` is set.
pub(crate) fn raw_wall_clock_unix_ms() -> i64 {
    let base_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let offset_ms = test_wall_clock_offset_ms();
    if offset_ms == 0 {
        base_ms
    } else {
        base_ms.saturating_add(offset_ms).max(0)
    }
}

fn test_wall_clock_offset_ms() -> i64 {
    if let Ok(raw_path) = std::env::var("SDL_TEST_WALL_CLOCK_OFFSET_FILE") {
        let p = raw_path.trim();
        if !p.is_empty() {
            if let Ok(content) = std::fs::read_to_string(p) {
                if let Ok(v) = content.trim().parse::<i64>() {
                    return v;
                }
            }
        }
    }
    if let Ok(raw) = std::env::var("SDL_TEST_WALL_CLOCK_OFFSET_MS") {
        if let Ok(v) = raw.trim().parse::<i64>() {
            return v;
        }
    }
    0
}

fn test_clock_untrusted_override() -> bool {
    if let Ok(raw) = std::env::var("SDL_TEST_CLOCK_UNTRUSTED_FILE") {
        let p = raw.trim();
        if !p.is_empty() && Path::new(p).exists() {
            return true;
        }
    }
    false
}

fn parse_persisted_trusted_floors(raw: &[u8]) -> Result<(i64, i64), String> {
    let val: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("invalid trusted-time JSON: {e}"))?;
    let version = val
        .get("version")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "missing trusted-time version".to_string())?;
    if version != TRUSTED_TIME_VERSION {
        return Err(format!("unsupported trusted-time version {version}"));
    }
    let floor = val
        .get("trusted_floor_unix_ms")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "missing trusted_floor_unix_ms".to_string())?;
    if floor < MIN_SANE_UNIX_MS {
        return Err(format!("invalid trusted_floor_unix_ms {floor}"));
    }
    let auth_opt = val.get("authoritative_floor_unix_ms");
    let wall_opt = val.get("wall_floor_unix_ms");
    if auth_opt.is_none() && wall_opt.is_none() {
        // Legacy Phase 2 file without provenance fields: treat conservatively
        // as authoritative so existing anti-rollback guarantees never weaken.
        return Ok((floor, 0));
    }
    let auth_floor = auth_opt
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "invalid authoritative_floor_unix_ms".to_string())?;
    let wall_floor = wall_opt
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "invalid wall_floor_unix_ms".to_string())?;
    if auth_floor < 0
        || wall_floor < 0
        || (auth_floor > 0 && auth_floor < MIN_SANE_UNIX_MS)
        || (wall_floor > 0 && wall_floor < MIN_SANE_UNIX_MS)
        || auth_floor.max(wall_floor) != floor
    {
        return Err(format!(
            "inconsistent trusted-time floors: trusted={floor}, auth={auth_floor}, wall={wall_floor}"
        ));
    }
    Ok((auth_floor, wall_floor))
}

fn ensure_private_parent_dir(path: &Path) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "trusted-time path missing parent directory",
        ));
    };
    if parent.as_os_str().is_empty() || parent.exists() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(parent)
}

impl TrustedTimeState {
    pub(crate) fn load_from_env() -> Self {
        let cache_dir = std::env::var("SDL_MANIFEST_SHADOW_CACHE_DIR")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute());
        match cache_dir {
            Some(dir) => Self::load_from_path(dir.join(TRUSTED_TIME_FILE_NAME)),
            None => Self::in_memory(),
        }
    }

    pub(crate) fn in_memory() -> Self {
        Self {
            path: None,
            inner: RwLock::new(TrustedTimeInner::default()),
            clock_untrusted: AtomicBool::new(false),
        }
    }

    pub(crate) fn load_from_path(path: PathBuf) -> Self {
        let mut auth_floor_ms = 0i64;
        let mut wall_floor_ms = 0i64;
        let mut corrupted = false;
        match read_private_bytes(&path, MAX_TRUSTED_TIME_FILE_BYTES) {
            Ok(raw) => match parse_persisted_trusted_floors(&raw) {
                Ok((auth_f, wall_f)) => {
                    auth_floor_ms = auth_f;
                    wall_floor_ms = wall_f;
                }
                Err(reason) => {
                    log::error!(
                        "persisted trusted-time file {:?} is invalid ({reason}); failing closed and blocking offline recovery",
                        path
                    );
                    corrupted = true;
                }
            },
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // First initialization: no persisted trusted-time file yet.
            }
            Err(err) => {
                log::error!(
                    "failed to read persisted trusted-time file {:?} ({err}); failing closed and blocking offline recovery",
                    path
                );
                corrupted = true;
            }
        }
        Self {
            path: Some(path),
            inner: RwLock::new(TrustedTimeInner {
                authoritative_floor_unix_ms: auth_floor_ms,
                wall_floor_unix_ms: wall_floor_ms,
                last_persisted_at_ms: 0,
                monotonic_anchor: None,
                control_anchor: None,
                corrupted_persisted_state: corrupted,
            }),
            clock_untrusted: AtomicBool::new(corrupted),
        }
    }

    /// Returns SDL's authoritative logical Unix timestamp in ms. When anchored
    /// to authenticated Control time, advances strictly via the platform
    /// sleep-inclusive continuous clock (`CLOCK_BOOTTIME` / `mach_continuous_time`
    /// / `QueryInterruptTime`), completely immune to OS wall-clock jumps;
    /// otherwise falls back to the OS wall clock.
    pub(crate) fn now_unix_ms(&self) -> i64 {
        self.now_unix_ms_at(raw_wall_clock_unix_ms(), ContinuousInstant::now())
    }

    pub(crate) fn now_unix_ms_at(
        &self,
        wall_now_ms: i64,
        now_continuous: ContinuousInstant,
    ) -> i64 {
        let guard = self.inner.read();
        match guard.control_anchor {
            Some(anchor) => anchor.logical_now_ms(now_continuous),
            None => wall_now_ms,
        }
    }

    /// Observes an authenticated Control server timestamp from a 1:1 request /
    /// response pair and updates the in-memory logical-clock anchor using RTT
    /// midpoint estimation. Never clears `corrupted_persisted_state` by itself.
    pub(crate) fn observe_control_time(&self, server_time_ms: i64, rtt: Duration) -> bool {
        self.observe_control_time_at(
            server_time_ms,
            rtt,
            raw_wall_clock_unix_ms(),
            ContinuousInstant::now(),
        )
    }

    pub(crate) fn observe_control_time_at(
        &self,
        server_time_ms: i64,
        rtt: Duration,
        wall_now_ms: i64,
        now_continuous: ContinuousInstant,
    ) -> bool {
        if server_time_ms < MIN_SANE_UNIX_MS {
            return false;
        }
        if rtt > Duration::from_millis(MAX_CLOCK_SAMPLE_RTT_MS) {
            log::debug!(
                "ignoring Control time sample due to high RTT: rtt_ms={}",
                rtt.as_millis()
            );
            return false;
        }
        let rtt_ms = i64::try_from(rtt.as_millis()).unwrap_or(i64::MAX);
        let estimated_server_now_ms = server_time_ms.saturating_add(rtt_ms / 2);

        let mut guard = self.inner.write();
        let mut should_update_anchor = true;
        if let Some(prev) = guard.control_anchor {
            let cur_logical = prev.logical_now_ms(now_continuous);
            // Backward guard applies strictly between two authenticated Control
            // anchors, never against unverified OS wall-clock guesses.
            if estimated_server_now_ms < cur_logical.saturating_sub(MAX_IN_PROCESS_BACKWARD_STEP_MS)
            {
                log::warn!(
                    "rejecting backward Control clock step: estimated_ms={}, current_logical_ms={}, rtt_ms={}",
                    estimated_server_now_ms,
                    cur_logical,
                    rtt_ms
                );
                return false;
            }
            let diff = estimated_server_now_ms.saturating_sub(cur_logical).abs();
            let age_secs = now_continuous
                .saturating_duration_since(prev.anchor_continuous)
                .as_secs();
            if diff <= CLOCK_JITTER_HOLD_THRESHOLD_MS
                && rtt_ms >= prev.sample_rtt_ms
                && age_secs < CLOCK_ANCHOR_REFRESH_AGE_SECS
            {
                should_update_anchor = false;
            }
        }

        if should_update_anchor {
            let prev_offset = guard
                .control_anchor
                .map(|a| a.logical_now_ms(now_continuous).saturating_sub(wall_now_ms));
            let new_offset = estimated_server_now_ms.saturating_sub(wall_now_ms);
            guard.control_anchor = Some(ControlClockAnchor {
                anchor_server_ms: estimated_server_now_ms,
                anchor_continuous: now_continuous,
                sample_rtt_ms: rtt_ms,
            });
            if new_offset.abs() >= CLOCK_ADJUSTED_DISPLAY_THRESHOLD_MS
                && prev_offset.map_or(true, |p| (p - new_offset).abs() >= 5_000)
            {
                log::warn!(
                    "SDL logical clock adjusted against Control: offset_ms={} ({:+}s), rtt_ms={}",
                    new_offset,
                    new_offset / 1_000,
                    rtt_ms
                );
            }
        }

        // Re-evaluate trust atomically under the same write lock so a skewed OS
        // wall clock transitions out of clock-untrusted as soon as Control
        // anchors the logical clock (unless persisted state is corrupted or
        // explicit untrusted test override is active).
        let _ = self.evaluate_and_publish_locked(&mut guard, wall_now_ms, now_continuous);
        true
    }

    #[allow(dead_code)]
    pub(crate) fn clock_offset_ms(&self) -> i64 {
        self.diagnostics().offset_ms
    }

    pub(crate) fn diagnostics(&self) -> ClockDiagnostics {
        self.diagnostics_at(raw_wall_clock_unix_ms(), ContinuousInstant::now())
    }

    pub(crate) fn diagnostics_at(
        &self,
        wall_now_ms: i64,
        now_continuous: ContinuousInstant,
    ) -> ClockDiagnostics {
        let guard = self.inner.read();
        let untrusted = self.is_clock_untrusted();
        match guard.control_anchor {
            Some(anchor) => {
                let logical_now = anchor.logical_now_ms(now_continuous);
                let offset_ms = logical_now.saturating_sub(wall_now_ms);
                let status = if untrusted {
                    ClockStatus::Untrusted
                } else if offset_ms.abs() >= CLOCK_ADJUSTED_DISPLAY_THRESHOLD_MS {
                    ClockStatus::Adjusted
                } else {
                    ClockStatus::Normal
                };
                ClockDiagnostics {
                    status,
                    source: ClockSource::Control,
                    offset_ms,
                    anchor_age_secs: Some(
                        now_continuous
                            .saturating_duration_since(anchor.anchor_continuous)
                            .as_secs(),
                    ),
                    persisted_corrupted: guard.corrupted_persisted_state,
                }
            }
            None => ClockDiagnostics {
                status: if untrusted {
                    ClockStatus::Untrusted
                } else {
                    ClockStatus::Normal
                },
                source: ClockSource::System,
                offset_ms: 0,
                anchor_age_secs: None,
                persisted_corrupted: guard.corrupted_persisted_state,
            },
        }
    }

    pub(crate) fn is_clock_untrusted(&self) -> bool {
        self.clock_untrusted.load(Ordering::SeqCst)
    }

    #[allow(dead_code)]
    pub(crate) fn is_persisted_state_corrupted(&self) -> bool {
        self.inner.read().corrupted_persisted_state
    }

    pub(crate) fn floor_unix_ms(&self) -> i64 {
        self.inner.read().effective_floor_unix_ms()
    }

    #[cfg(test)]
    pub(crate) fn authoritative_floor_unix_ms(&self) -> i64 {
        self.inner.read().authoritative_floor_unix_ms
    }

    /// Evaluates whether the active clock is trustworthy.
    /// - When anchored to authenticated Control time: logical time advances
    ///   strictly via platform continuous clock (`CLOCK_BOOTTIME` /
    ///   `mach_continuous_time` / `QueryInterruptTime`) and is immune to OS
    ///   wall-clock skew/rollbacks.
    /// - When offline without a Control anchor: checks `wall_now_ms` against
    ///   `MIN_SANE_UNIX_MS`, persisted `floor_unix_ms` (with 5m tolerance), and
    ///   in-process continuous elapsed baseline (catching runtime wall-clock
    ///   rollbacks offline even within the 1h disk debounce interval).
    pub(crate) fn check_and_refresh(&self, wall_now_ms: i64) -> bool {
        self.check_and_refresh_at(wall_now_ms, ContinuousInstant::now())
    }

    pub(crate) fn check_and_refresh_at(
        &self,
        wall_now_ms: i64,
        now_continuous: ContinuousInstant,
    ) -> bool {
        let mut guard = self.inner.write();
        self.evaluate_and_publish_locked(&mut guard, wall_now_ms, now_continuous)
    }

    #[cfg(test)]
    fn check_and_refresh_at_with_hook<F>(
        &self,
        wall_now_ms: i64,
        now_continuous: ContinuousInstant,
        after_publish_hook: F,
    ) -> bool
    where
        F: FnOnce(),
    {
        let mut guard = self.inner.write();
        let trusted = self.evaluate_and_publish_locked(&mut guard, wall_now_ms, now_continuous);
        after_publish_hook();
        trusted
    }

    fn evaluate_and_publish_locked(
        &self,
        guard: &mut TrustedTimeInner,
        wall_now_ms: i64,
        now_continuous: ContinuousInstant,
    ) -> bool {
        if guard.corrupted_persisted_state {
            self.clock_untrusted.store(true, Ordering::SeqCst);
            return false;
        }
        if let Some(anchor) = guard.control_anchor {
            let logical_now = anchor.logical_now_ms(now_continuous);
            let trusted = !test_clock_untrusted_override() && logical_now >= MIN_SANE_UNIX_MS;
            if trusted {
                self.advance_authoritative_locked(guard, logical_now, false, true);
            }
            self.clock_untrusted.store(!trusted, Ordering::SeqCst);
            return trusted;
        }

        let expected_min_wall_ms = guard
            .monotonic_anchor
            .map(|(anchor_wall, anchor_continuous)| {
                let elapsed_ms = now_continuous
                    .saturating_duration_since(anchor_continuous)
                    .as_millis();
                anchor_wall.saturating_add(i64::try_from(elapsed_ms).unwrap_or(i64::MAX))
            });
        let effective_floor = guard.effective_floor_unix_ms();
        let wall_vs_floor_ok = effective_floor == 0
            || wall_now_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS) >= effective_floor;
        let wall_vs_mono_ok = expected_min_wall_ms
            .map(|expected| wall_now_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS) >= expected)
            .unwrap_or(true);
        let trusted = !test_clock_untrusted_override()
            && wall_now_ms >= MIN_SANE_UNIX_MS
            && wall_vs_floor_ok
            && wall_vs_mono_ok;
        if trusted {
            let next_anchor_wall = expected_min_wall_ms
                .map(|expected| expected.max(wall_now_ms))
                .unwrap_or(wall_now_ms);
            guard.monotonic_anchor = Some((next_anchor_wall, now_continuous));
            self.advance_wall_locked(guard, wall_now_ms);
        }
        self.clock_untrusted.store(!trusted, Ordering::SeqCst);
        trusted
    }

    /// Advances the authoritative trusted-time lower bound from a Control-signed
    /// credential timestamp (e.g., `manifest.issued_at_unix_ms`).
    ///
    /// A signed Manifest proves when it was issued, NOT what time it is "now",
    /// so this NEVER clears a higher unverified `wall_floor_unix_ms` (which
    /// protects against offline rollback across reboots). Only live authenticated
    /// Control clock samples (`observe_control_time`) may purge a higher
    /// unverified OS wall-clock floor.
    pub(crate) fn advance(&self, candidate_ms: i64, immediate: bool) {
        if candidate_ms < MIN_SANE_UNIX_MS {
            return;
        }
        let mut guard = self.inner.write();
        self.advance_authoritative_locked(&mut guard, candidate_ms, immediate, false);
    }

    /// Advances the appropriate floor from the currently active clock:
    /// authoritative floor (and clears any stale OS wall floor) when
    /// Control-anchored, or unverified OS wall floor when running offline
    /// without a Control anchor.
    pub(crate) fn advance_from_active_clock(&self, immediate: bool) {
        let wall_now_ms = raw_wall_clock_unix_ms();
        let now_continuous = ContinuousInstant::now();
        let mut guard = self.inner.write();
        if let Some(anchor) = guard.control_anchor {
            let logical_now = anchor.logical_now_ms(now_continuous);
            self.advance_authoritative_locked(&mut guard, logical_now, immediate, true);
        } else {
            self.advance_wall_locked(&mut guard, wall_now_ms);
        }
    }

    fn advance_authoritative_locked(
        &self,
        guard: &mut TrustedTimeInner,
        candidate_ms: i64,
        immediate: bool,
        clear_wall_floor: bool,
    ) {
        if candidate_ms < MIN_SANE_UNIX_MS || guard.corrupted_persisted_state {
            return;
        }
        let prev_wall_floor = guard.wall_floor_unix_ms;
        let advanced = candidate_ms > guard.authoritative_floor_unix_ms;
        if advanced {
            guard.authoritative_floor_unix_ms = candidate_ms;
        }
        // Only live authenticated Control time (`clear_wall_floor == true`)
        // may purge a higher unverified OS wall-clock floor. Historical signed
        // timestamps (`clear_wall_floor == false`) only collapse redundant
        // wall floors <= authoritative_floor_unix_ms.
        let purged_polluted_wall_floor =
            clear_wall_floor && prev_wall_floor > guard.authoritative_floor_unix_ms;
        if clear_wall_floor || guard.wall_floor_unix_ms <= guard.authoritative_floor_unix_ms {
            guard.wall_floor_unix_ms = 0;
        }
        let effective_floor = guard.effective_floor_unix_ms();
        let should_persist = purged_polluted_wall_floor
            || (immediate && advanced)
            || (advanced
                && (guard.last_persisted_at_ms == 0
                    || effective_floor.saturating_sub(guard.last_persisted_at_ms)
                        >= TRUSTED_TIME_DEBOUNCE_MS));
        if should_persist {
            if let Some(path) = &self.path {
                if let Err(err) = persist_trusted_time_file(
                    path,
                    guard.authoritative_floor_unix_ms,
                    guard.wall_floor_unix_ms,
                ) {
                    log::warn!("failed to persist trusted-time file {:?}: {err}", path);
                } else {
                    guard.last_persisted_at_ms = effective_floor;
                }
            }
        }
    }

    fn advance_wall_locked(&self, guard: &mut TrustedTimeInner, wall_now_ms: i64) {
        if wall_now_ms < MIN_SANE_UNIX_MS || guard.corrupted_persisted_state {
            return;
        }
        if wall_now_ms <= guard.effective_floor_unix_ms() {
            return;
        }
        guard.wall_floor_unix_ms = wall_now_ms;
        let should_persist = guard.last_persisted_at_ms == 0
            || wall_now_ms.saturating_sub(guard.last_persisted_at_ms) >= TRUSTED_TIME_DEBOUNCE_MS;
        if should_persist {
            if let Some(path) = &self.path {
                if let Err(err) = persist_trusted_time_file(
                    path,
                    guard.authoritative_floor_unix_ms,
                    guard.wall_floor_unix_ms,
                ) {
                    log::warn!("failed to persist trusted-time file {:?}: {err}", path);
                } else {
                    guard.last_persisted_at_ms = wall_now_ms;
                }
            }
        }
    }

    /// Reconciles persisted trusted-time floor using an online Control-signed
    /// timestamp (e.g. a freshly verified online manifest), recovering from a
    /// previously corrupted on-disk file only after the replacement `0600` file
    /// is atomically written.
    ///
    /// Keeps «persisted floor repaired» strictly separate from «active clock
    /// trusted»: immediately evaluates the active clock (Control logical clock
    /// if anchored, otherwise raw OS wall clock `wall_now_ms`) under the same
    /// write lock so a concurrent watchdog check can NEVER overwrite the newly
    /// published `clock_untrusted` result with a stale floor snapshot.
    pub(crate) fn reconcile_from_online_control(
        &self,
        control_time_ms: i64,
        wall_now_ms: i64,
    ) -> TrustedTimeReconcileOutcome {
        self.reconcile_from_online_control_at(
            control_time_ms,
            wall_now_ms,
            ContinuousInstant::now(),
        )
    }

    pub(crate) fn reconcile_from_online_control_at(
        &self,
        control_time_ms: i64,
        wall_now_ms: i64,
        now_continuous: ContinuousInstant,
    ) -> TrustedTimeReconcileOutcome {
        self.reconcile_from_online_control_at_inner(
            control_time_ms,
            wall_now_ms,
            now_continuous,
            || {},
        )
    }

    fn reconcile_from_online_control_at_inner<F>(
        &self,
        control_time_ms: i64,
        wall_now_ms: i64,
        now_continuous: ContinuousInstant,
        after_publish_hook: F,
    ) -> TrustedTimeReconcileOutcome
    where
        F: FnOnce(),
    {
        let mut guard = self.inner.write();
        if control_time_ms < MIN_SANE_UNIX_MS {
            return TrustedTimeReconcileOutcome {
                floor_reconciled: false,
                clock_trusted: !self.is_clock_untrusted(),
            };
        }
        let (next_auth_floor, next_wall_floor) = if let Some(anchor) = guard.control_anchor {
            let live_logical = anchor.logical_now_ms(now_continuous);
            let auth = guard
                .authoritative_floor_unix_ms
                .max(control_time_ms)
                .max(live_logical);
            (auth, 0)
        } else {
            let auth = guard.authoritative_floor_unix_ms.max(control_time_ms);
            let wall = if guard.wall_floor_unix_ms > auth {
                guard.wall_floor_unix_ms
            } else {
                0
            };
            (auth, wall)
        };
        if let Some(path) = &self.path {
            if let Err(err) = persist_trusted_time_file(path, next_auth_floor, next_wall_floor) {
                log::warn!(
                    "failed to reconcile trusted-time file {:?} from online Control: {err}",
                    path
                );
                return TrustedTimeReconcileOutcome {
                    floor_reconciled: false,
                    clock_trusted: !self.is_clock_untrusted(),
                };
            }
        }
        guard.authoritative_floor_unix_ms = next_auth_floor;
        guard.wall_floor_unix_ms = next_wall_floor;
        guard.last_persisted_at_ms = next_auth_floor.max(next_wall_floor);
        guard.corrupted_persisted_state = false;
        let clock_trusted = self.evaluate_and_publish_locked(&mut guard, wall_now_ms, now_continuous);
        after_publish_hook();
        TrustedTimeReconcileOutcome {
            floor_reconciled: true,
            clock_trusted,
        }
    }
}

fn persist_trusted_time_file(
    path: &Path,
    authoritative_floor_unix_ms: i64,
    wall_floor_unix_ms: i64,
) -> io::Result<()> {
    ensure_private_parent_dir(path)?;
    let trusted_floor_unix_ms = authoritative_floor_unix_ms.max(wall_floor_unix_ms);
    let doc = serde_json::json!({
        "version": TRUSTED_TIME_VERSION,
        "trusted_floor_unix_ms": trusted_floor_unix_ms,
        "authoritative_floor_unix_ms": authoritative_floor_unix_ms,
        "wall_floor_unix_ms": wall_floor_unix_ms,
    });
    let bytes = serde_json::to_vec_pretty(&doc)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_private(path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_time_detects_no_rtc_rollback_and_recovers_after_sync() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-trusted-time-test-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        let path = dir.join(TRUSTED_TIME_FILE_NAME);
        let t0 = 1_750_000_000_000i64;

        let tt = TrustedTimeState::load_from_path(path.clone());
        assert!(!tt.is_persisted_state_corrupted());
        assert!(tt.check_and_refresh(t0));
        tt.advance(t0 + 10_000, true);
        assert_eq!(tt.floor_unix_ms(), t0 + 10_000);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "trusted-time.json must be written 0600");
        }

        // Reload after restart.
        let reloaded = TrustedTimeState::load_from_path(path);
        assert!(!reloaded.is_persisted_state_corrupted());
        assert_eq!(reloaded.floor_unix_ms(), t0 + 10_000);
        // No-RTC boot (year 1970) -> untrusted.
        assert!(!reloaded.check_and_refresh(1_000));
        assert!(reloaded.is_clock_untrusted());
        // Clock rolled back 10 minutes (> 5m tolerance) -> untrusted.
        assert!(!reloaded.check_and_refresh(t0 - 10 * 60 * 1000));
        assert!(reloaded.is_clock_untrusted());
        // Clock synced within tolerance -> auto-recovers!
        assert!(reloaded.check_and_refresh(t0 + 20_000));
        assert!(!reloaded.is_clock_untrusted());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn runtime_wall_clock_rollback_triggers_clock_untrusted_and_recovers() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-trusted-time-runtime-rollback-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        let path = dir.join(TRUSTED_TIME_FILE_NAME);
        let t0_wall = 1_750_000_000_000i64;
        let t0_cont = ContinuousInstant::from_millis_for_test(100_000);

        let tt = TrustedTimeState::load_from_path(path);
        assert!(tt.check_and_refresh_at(t0_wall, t0_cont));
        assert!(!tt.is_clock_untrusted());

        // 20 minutes elapse while offline (disk debounce is 1h, so floor on
        // disk is still t0_wall), and wall clock rolls back to t0_wall + 5m
        // (> 5m behind continuous expectation t0_wall + 20m).
        let t1_cont = t0_cont.saturating_add(Duration::from_secs(20 * 60));
        let rolled_back_wall = t0_wall + 5 * 60 * 1000;
        assert!(!tt.check_and_refresh_at(rolled_back_wall, t1_cont));
        assert!(tt.is_clock_untrusted());

        // Once NTP restores wall clock to match continuous elapsed time -> recovers.
        let synced_wall = t0_wall + 20 * 60 * 1000;
        assert!(tt.check_and_refresh_at(synced_wall, t1_cont));
        assert!(!tt.is_clock_untrusted());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupted_or_insecure_trusted_time_file_fails_closed_across_restart() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-trusted-time-corrupt-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(TRUSTED_TIME_FILE_NAME);
        let t_valid = 1_760_000_000_000i64;

        write_private(&path, b"{not-valid-json").unwrap();
        let st = TrustedTimeState::load_from_path(path.clone());
        assert!(st.is_persisted_state_corrupted());
        assert!(st.is_clock_untrusted());
        assert!(!st.check_and_refresh(t_valid));
        assert!(st.is_clock_untrusted());

        write_private(
            &path,
            format!(r#"{{"version": 99, "trusted_floor_unix_ms": {t_valid}}}"#).as_bytes(),
        )
        .unwrap();
        let st = TrustedTimeState::load_from_path(path.clone());
        assert!(st.is_persisted_state_corrupted());
        assert!(!st.check_and_refresh(t_valid));

        write_private(
            &path,
            br#"{"version": 1, "trusted_floor_unix_ms": 1000}"#,
        )
        .unwrap();
        let st = TrustedTimeState::load_from_path(path.clone());
        assert!(st.is_persisted_state_corrupted());
        assert!(!st.check_and_refresh(t_valid));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            write_private(
                &path,
                format!(r#"{{"version": 1, "trusted_floor_unix_ms": {t_valid}}}"#).as_bytes(),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let st = TrustedTimeState::load_from_path(path.clone());
            assert!(st.is_persisted_state_corrupted());
            assert!(!st.check_and_refresh(t_valid));
        }

        let out = st.reconcile_from_online_control(t_valid + 60_000, t_valid + 60_000);
        assert!(out.floor_reconciled);
        assert!(out.clock_trusted);
        assert!(!st.is_persisted_state_corrupted());
        assert!(!st.is_clock_untrusted());
        let reloaded = TrustedTimeState::load_from_path(path);
        assert!(!reloaded.is_persisted_state_corrupted());
        assert_eq!(reloaded.floor_unix_ms(), t_valid + 60_000);
        assert!(reloaded.check_and_refresh(t_valid + 60_000));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn online_reconcile_keeps_clock_untrusted_while_wall_clock_lags_then_auto_recovers() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-tt-reconcile-lag-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(TRUSTED_TIME_FILE_NAME);
        write_private(&path, b"{corrupted").unwrap();

        let control_t = 1_760_000_000_000i64;
        let lagging_now = control_t - 30 * 60_000;
        let cont0 = ContinuousInstant::from_millis_for_test(100_000);

        let st = TrustedTimeState::load_from_path(path.clone());
        assert!(st.is_persisted_state_corrupted());
        assert!(st.is_clock_untrusted());

        // Without a Control logical-clock anchor, lagging OS wall clock stays blocked.
        let out = st.reconcile_from_online_control_at(control_t, lagging_now, cont0);
        assert!(out.floor_reconciled);
        assert!(!out.clock_trusted);
        assert!(!st.is_persisted_state_corrupted());
        assert_eq!(st.floor_unix_ms(), control_t);
        assert!(st.is_clock_untrusted());

        assert!(!st.check_and_refresh_at(
            lagging_now + 2_000,
            cont0.saturating_add(Duration::from_secs(2))
        ));
        assert!(st.is_clock_untrusted());

        let synced_now = control_t + 5_000;
        assert!(st.check_and_refresh_at(
            synced_now,
            cont0.saturating_add(Duration::from_secs(4))
        ));
        assert!(!st.is_clock_untrusted());

        let reloaded = TrustedTimeState::load_from_path(path);
        assert!(!reloaded.is_persisted_state_corrupted());
        assert_eq!(reloaded.floor_unix_ms(), control_t);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_check_cannot_overwrite_reconcile_block_with_stale_floor() {
        use std::sync::{mpsc, Arc};

        let dir = std::env::temp_dir().join(format!(
            "sdl-tt-concurrent-interleave-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(TRUSTED_TIME_FILE_NAME);

        let old_floor = 1_750_000_000_000i64;
        let lagging_now = old_floor + 30 * 60_000;
        let new_floor = lagging_now + 30 * 60_000;
        let cont0 = ContinuousInstant::from_millis_for_test(100_000);

        write_private(
            &path,
            format!(r#"{{"version": 1, "trusted_floor_unix_ms": {old_floor}}}"#).as_bytes(),
        )
        .unwrap();
        let st = Arc::new(TrustedTimeState::load_from_path(path.clone()));
        assert!(st.check_and_refresh_at(lagging_now, cont0));
        assert!(!st.is_clock_untrusted());

        let (reconcile_published_tx, reconcile_published_rx) = mpsc::channel::<()>();
        let (release_reconcile_tx, release_reconcile_rx) = mpsc::channel::<()>();
        let st_reconcile = st.clone();
        let t_reconcile = std::thread::spawn(move || {
            st_reconcile.reconcile_from_online_control_at_inner(
                new_floor,
                lagging_now,
                cont0,
                || {
                    let _ = reconcile_published_tx.send(());
                    let _ = release_reconcile_rx.recv();
                },
            )
        });

        reconcile_published_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        assert!(st.is_clock_untrusted());

        let (watchdog_done_tx, watchdog_done_rx) = mpsc::channel::<bool>();
        let st_watchdog = st.clone();
        let t_watchdog = std::thread::spawn(move || {
            let trusted = st_watchdog.check_and_refresh_at(lagging_now, cont0);
            let _ = watchdog_done_tx.send(trusted);
        });

        assert!(
            watchdog_done_rx
                .recv_timeout(Duration::from_millis(80))
                .is_err(),
            "watchdog check must serialize with reconcile instead of racing on a stale floor snapshot"
        );
        assert!(st.is_clock_untrusted());

        release_reconcile_tx.send(()).unwrap();
        let rec_out = t_reconcile.join().unwrap();
        assert!(rec_out.floor_reconciled);
        assert!(!rec_out.clock_trusted);

        let watchdog_trusted = watchdog_done_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        t_watchdog.join().unwrap();
        assert!(!watchdog_trusted);
        assert!(st.is_clock_untrusted());

        write_private(
            &path,
            format!(r#"{{"version": 1, "trusted_floor_unix_ms": {old_floor}}}"#).as_bytes(),
        )
        .unwrap();
        let st2 = Arc::new(TrustedTimeState::load_from_path(path));
        let (wd_entered_tx, wd_entered_rx) = mpsc::channel::<()>();
        let (wd_release_tx, wd_release_rx) = mpsc::channel::<()>();
        let st2_wd = st2.clone();
        let t_wd2 = std::thread::spawn(move || {
            st2_wd.check_and_refresh_at_with_hook(lagging_now, cont0, || {
                let _ = wd_entered_tx.send(());
                let _ = wd_release_rx.recv();
            })
        });
        wd_entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let (rec2_done_tx, rec2_done_rx) = mpsc::channel::<TrustedTimeReconcileOutcome>();
        let st2_rec = st2.clone();
        let t_rec2 = std::thread::spawn(move || {
            let out = st2_rec.reconcile_from_online_control_at(new_floor, lagging_now, cont0);
            let _ = rec2_done_tx.send(out);
        });
        assert!(
            rec2_done_rx
                .recv_timeout(Duration::from_millis(80))
                .is_err(),
            "reconcile must wait for in-flight watchdog atomic section before publishing"
        );
        wd_release_tx.send(()).unwrap();
        assert!(t_wd2.join().unwrap());
        let rec2_out = rec2_done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        t_rec2.join().unwrap();
        assert!(rec2_out.floor_reconciled);
        assert!(!rec2_out.clock_trusted);
        assert!(st2.is_clock_untrusted());
        assert!(!st2.check_and_refresh_at(lagging_now, cont0));
        assert!(st2.is_clock_untrusted());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn logical_clock_anchoring_skew_matrix_and_fast_clock_first_anchor() {
        let control_t0 = 1_760_000_000_000i64;
        let cont0 = ContinuousInstant::from_millis_for_test(500_000);

        for (label, skew_ms, expect_status) in [
            ("sync_within_30s", -10_000i64, ClockStatus::Normal),
            ("slow_3m", -180_000i64, ClockStatus::Adjusted),
            ("slow_6m", -360_000i64, ClockStatus::Adjusted),
            ("slow_10m", -600_000i64, ClockStatus::Adjusted),
            ("fast_3m", 180_000i64, ClockStatus::Adjusted),
            ("fast_10m", 600_000i64, ClockStatus::Adjusted),
        ] {
            let tt = TrustedTimeState::in_memory();
            let wall0 = control_t0 + skew_ms;
            // Even if an offline fast-clock check previously pushed floor_unix_ms
            // 10 minutes ahead of Control, the first authenticated Control sample
            // MUST anchor cleanly and restore accurate logical time!
            let _ = tt.check_and_refresh_at(wall0, cont0);
            let rtt = Duration::from_millis(40);
            assert!(
                tt.observe_control_time_at(control_t0, rtt, wall0, cont0),
                "{label}: first authenticated Control sample must be accepted"
            );
            let logical0 = tt.now_unix_ms_at(wall0, cont0);
            assert_eq!(
                logical0,
                control_t0 + 20,
                "{label}: RTT midpoint should add rtt/2"
            );
            let diag = tt.diagnostics_at(wall0, cont0);
            assert_eq!(diag.source, ClockSource::Control, "{label}");
            assert_eq!(diag.status, expect_status, "{label}");
            assert_eq!(diag.offset_ms, (control_t0 + 20) - wall0, "{label}");
            assert!(!tt.is_clock_untrusted(), "{label}");

            // Advances strictly via continuous clock (immune to OS wall drift).
            let cont1 = cont0.saturating_add(Duration::from_secs(5));
            let wall1 = wall0 + 4_500;
            assert_eq!(
                tt.now_unix_ms_at(wall1, cont1),
                control_t0 + 20 + 5_000,
                "{label}: continuous progression"
            );
        }
    }

    #[test]
    fn logical_clock_rejects_high_rtt_insane_time_and_anchor_backward_step() {
        let control_t0 = 1_760_000_000_000i64;
        let cont0 = ContinuousInstant::from_millis_for_test(500_000);
        let tt = TrustedTimeState::in_memory();

        // High RTT (> 10s) rejected.
        assert!(!tt.observe_control_time_at(
            control_t0 + 1_000,
            Duration::from_secs(11),
            control_t0,
            cont0
        ));
        assert_eq!(tt.diagnostics_at(control_t0, cont0).source, ClockSource::System);

        // Below MIN_SANE_UNIX_MS rejected.
        assert!(!tt.observe_control_time_at(1_000, Duration::from_millis(20), control_t0, cont0));

        // Valid sample accepted.
        assert!(tt.observe_control_time_at(
            control_t0 + 1_000,
            Duration::from_millis(20),
            control_t0,
            cont0
        ));
        assert_eq!(tt.now_unix_ms_at(control_t0, cont0), control_t0 + 1_010);

        // In-process backward step > 2s between two authenticated anchors rejected.
        let cont1 = cont0.saturating_add(Duration::from_secs(10));
        assert!(!tt.observe_control_time_at(
            control_t0 + 5_000, // 6s behind current logical (t0 + 11_010)
            Duration::from_millis(20),
            control_t0 + 10_000,
            cont1
        ));
        assert_eq!(
            tt.now_unix_ms_at(control_t0 + 10_000, cont1),
            control_t0 + 11_010
        );

        // Small jitter (<= 500ms) with worse RTT inside 60s holds existing anchor.
        assert!(tt.observe_control_time_at(
            control_t0 + 11_200,
            Duration::from_millis(100),
            control_t0 + 10_000,
            cont1
        ));
        assert_eq!(
            tt.now_unix_ms_at(control_t0 + 10_000, cont1),
            control_t0 + 11_010
        );
    }

    #[test]
    fn continuous_clock_handles_suspend_ntp_jump_and_lan_wrong_resync_without_conflict() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-tt-lclk-continuous-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        let path = dir.join(TRUSTED_TIME_FILE_NAME);
        let control_t0 = 1_760_000_000_000i64;
        // B405 starts 10 minutes slow.
        let wall0 = control_t0 - 10 * 60 * 1000;
        let cont0 = ContinuousInstant::from_millis_for_test(1_000_000);

        let tt = TrustedTimeState::load_from_path(path);
        assert!(tt.observe_control_time_at(
            control_t0,
            Duration::from_millis(20),
            wall0,
            cont0
        ));
        assert_eq!(tt.now_unix_ms_at(wall0, cont0), control_t0 + 10);

        // 1. Windows NTP suddenly jumps OS wall clock FORWARD by +10m (now accurate!):
        //    because logical clock uses platform continuous clock (NOT wall-jump heuristic),
        //    logical time stays exact (no artificial +10m jump!), offset drops to ~0 (Normal),
        //    and subsequent Control Check-in succeeds with ZERO 2s-rollback conflict!
        let cont1 = cont0.saturating_add(Duration::from_secs(10));
        let ntp_fixed_wall = control_t0 + 10_000;
        assert!(tt.check_and_refresh_at(ntp_fixed_wall, cont1));
        assert_eq!(tt.now_unix_ms_at(ntp_fixed_wall, cont1), control_t0 + 10_010);
        let diag_ntp = tt.diagnostics_at(ntp_fixed_wall, cont1);
        assert_eq!(diag_ntp.status, ClockStatus::Normal);
        assert_eq!(diag_ntp.offset_ms, 10);
        assert!(tt.observe_control_time_at(
            control_t0 + 10_000,
            Duration::from_millis(20),
            ntp_fixed_wall,
            cont1
        ));

        // 2. One hour later, B405's broken LAN time server drags Windows back -10 min
        //    (or user rolls back -30 min): logical clock is completely immune!
        let cont2 = cont1.saturating_add(Duration::from_secs(3600));
        let dragged_back_wall = control_t0 + 10_000 + 3_600_000 - 30 * 60_000;
        assert!(tt.check_and_refresh_at(dragged_back_wall, cont2));
        assert!(!tt.is_clock_untrusted());
        assert_eq!(
            tt.now_unix_ms_at(dragged_back_wall, cont2),
            control_t0 + 10_010 + 3_600_000
        );
        assert_eq!(
            tt.diagnostics_at(dragged_back_wall, cont2).status,
            ClockStatus::Adjusted
        );

        // 3. Machine suspends for 8 hours: continuous clock (CLOCK_BOOTTIME /
        //    mach_continuous_time / QueryInterruptTime) advances by the full 8h
        //    (and also captures short < 60s suspends!).
        let cont3 = cont2.saturating_add(Duration::from_secs(8 * 3600));
        let after_sleep_wall = dragged_back_wall + 8 * 3_600_000;
        assert_eq!(
            tt.now_unix_ms_at(after_sleep_wall, cont3),
            control_t0 + 10_010 + 9 * 3_600_000
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupted_trusted_time_with_slow_clock_requires_manifest_reconcile_not_just_observe() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-tt-lclk-corrupt-slow-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(TRUSTED_TIME_FILE_NAME);
        write_private(&path, b"{corrupt-json").unwrap();

        let control_t0 = 1_760_000_000_000i64;
        let slow_wall = control_t0 - 10 * 60 * 1000;
        let cont0 = ContinuousInstant::from_millis_for_test(500_000);

        let tt = TrustedTimeState::load_from_path(path);
        assert!(tt.is_persisted_state_corrupted());
        assert!(tt.is_clock_untrusted());

        assert!(tt.observe_control_time_at(
            control_t0,
            Duration::from_millis(20),
            slow_wall,
            cont0
        ));
        assert_eq!(tt.now_unix_ms_at(slow_wall, cont0), control_t0 + 10);
        assert!(tt.is_persisted_state_corrupted());
        assert!(tt.is_clock_untrusted());
        assert_eq!(
            tt.diagnostics_at(slow_wall, cont0).status,
            ClockStatus::Untrusted
        );

        let out = tt.reconcile_from_online_control_at(control_t0, slow_wall, cont0);
        assert!(out.floor_reconciled);
        assert!(out.clock_trusted);
        assert!(!tt.is_persisted_state_corrupted());
        assert!(!tt.is_clock_untrusted());
        let diag = tt.diagnostics_at(slow_wall, cont0);
        assert_eq!(diag.status, ClockStatus::Adjusted);
        assert_eq!(diag.source, ClockSource::Control);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fast_clock_plus_one_day_does_not_pollute_persisted_floor_after_control_reconcile_and_ntp_fix()
    {
        let dir = std::env::temp_dir().join(format!(
            "sdl-tt-lclk-fast-1d-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        let path = dir.join(TRUSTED_TIME_FILE_NAME);
        let control_t0 = 1_760_000_000_000i64;
        let one_day_ms = 24 * 60 * 60 * 1_000i64;
        let fast_wall = control_t0 + one_day_ms;
        let cont0 = ContinuousInstant::from_millis_for_test(1_000_000);

        // 1. Host starts with OS wall clock +1 day fast BEFORE Control connects.
        let tt = TrustedTimeState::load_from_path(path.clone());
        assert!(tt.check_and_refresh_at(fast_wall, cont0));
        // Unverified OS floor is tracked for offline rollback protection, but
        // authoritative floor MUST remain 0.
        assert_eq!(tt.authoritative_floor_unix_ms(), 0);
        assert_eq!(tt.floor_unix_ms(), fast_wall);

        // 2. Control connects and anchors + reconciles authoritative time T0.
        //    This MUST purge the polluted +1d OS wall floor on disk!
        let cont1 = cont0.saturating_add(Duration::from_secs(2));
        assert!(tt.observe_control_time_at(
            control_t0 + 2_000,
            Duration::from_millis(20),
            fast_wall + 2_000,
            cont1
        ));
        let rec = tt.reconcile_from_online_control_at(
            control_t0 + 2_000,
            fast_wall + 2_000,
            cont1,
        );
        assert!(rec.floor_reconciled);
        assert!(rec.clock_trusted);
        assert_eq!(tt.authoritative_floor_unix_ms(), control_t0 + 2_010);
        assert_eq!(tt.floor_unix_ms(), control_t0 + 2_010);

        // 3. Windows NTP fixes OS wall clock back to true time (~T0 + 10s).
        // 4. Control stops, and SDL restarts offline from disk.
        drop(tt);
        let reloaded = TrustedTimeState::load_from_path(path.clone());
        assert!(!reloaded.is_persisted_state_corrupted());
        assert_eq!(reloaded.authoritative_floor_unix_ms(), control_t0 + 2_010);
        assert_eq!(reloaded.floor_unix_ms(), control_t0 + 2_010);

        // 5. Offline cold start at NTP-fixed true wall clock MUST succeed (not clock_untrusted!).
        let ntp_fixed_wall = control_t0 + 10_000;
        let cont_reboot = ContinuousInstant::from_millis_for_test(5_000);
        assert!(
            reloaded.check_and_refresh_at(ntp_fixed_wall, cont_reboot),
            "NTP-corrected node must NOT enter clock_untrusted after fast-clock pre-anchor startup"
        );
        assert!(!reloaded.is_clock_untrusted());

        // 6. Anti-rollback guarantee MUST still hold: rolling back 1h below
        //    the authoritative Control floor is strictly blocked offline!
        let reloaded_rollback = TrustedTimeState::load_from_path(path);
        let rolled_back_wall = control_t0 - 3_600_000;
        assert!(
            !reloaded_rollback.check_and_refresh_at(rolled_back_wall, cont_reboot),
            "offline rollback below authoritative Control floor must still fail closed"
        );
        assert!(reloaded_rollback.is_clock_untrusted());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn offline_historical_manifest_load_preserves_higher_wall_floor_across_reboots() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-tt-lclk-offline-hist-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        let path = dir.join(TRUSTED_TIME_FILE_NAME);
        let day_ms = 24 * 60 * 60 * 1_000i64;
        let dec1_ms = 1_760_000_000_000i64;
        let dec5_ms = dec1_ms + 4 * day_ms;
        let dec2_ms = dec1_ms + day_ms;
        let cont0 = ContinuousInstant::from_millis_for_test(100_000);

        // 1. Client runs offline on Dec 5 and persists wall_floor_unix_ms = Dec 5.
        let tt1 = TrustedTimeState::load_from_path(path.clone());
        assert!(tt1.check_and_refresh_at(dec5_ms, cont0));
        assert_eq!(tt1.authoritative_floor_unix_ms(), 0);
        assert_eq!(tt1.floor_unix_ms(), dec5_ms);
        drop(tt1);

        // 2. Client restarts offline on Dec 5 and loads a historical signed
        //    Manifest issued on Dec 1 (`advance(dec1_ms, true)`).
        //    Authoritative floor advances to Dec 1, but higher wall floor (Dec 5)
        //    MUST be preserved on disk and in memory!
        let dec5_restart_ms = dec5_ms + 60_000;
        let tt2 = TrustedTimeState::load_from_path(path.clone());
        assert!(tt2.check_and_refresh_at(dec5_restart_ms, cont0));
        tt2.advance(dec1_ms, true);
        assert_eq!(tt2.authoritative_floor_unix_ms(), dec1_ms);
        assert_eq!(
            tt2.floor_unix_ms(),
            dec5_restart_ms,
            "loading historical Dec 1 manifest must NOT regress Dec 5 wall rollback floor"
        );
        drop(tt2);

        // 3. Client restarts again offline with OS clock rolled back to Dec 2
        //    (after Dec 1 manifest issue time, but before Dec 5 wall floor):
        //    MUST fail closed (`clock_untrusted = true`)!
        let tt3 = TrustedTimeState::load_from_path(path);
        assert_eq!(tt3.authoritative_floor_unix_ms(), dec1_ms);
        assert_eq!(tt3.floor_unix_ms(), dec5_restart_ms);
        assert!(
            !tt3.check_and_refresh_at(dec2_ms, cont0),
            "offline rollback to Dec 2 after Dec 5 run must be rejected even after loading Dec 1 manifest"
        );
        assert!(tt3.is_clock_untrusted());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
