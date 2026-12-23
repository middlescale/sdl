use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use parking_lot::RwLock;

use crate::util::private_files::{read_private_bytes, write_private};

const TRUSTED_TIME_FILE_NAME: &str = "trusted-time.json";
const TRUSTED_TIME_VERSION: u64 = 1;
const MAX_TRUSTED_TIME_FILE_BYTES: usize = 16 * 1024;
pub(crate) const CLOCK_SKEW_TOLERANCE_MS: i64 = 5 * 60 * 1000;
pub(crate) const MIN_SANE_UNIX_MS: i64 = 1_700_000_000_000;
const TRUSTED_TIME_DEBOUNCE_MS: i64 = 3_600_000;

#[derive(Default)]
struct TrustedTimeInner {
    floor_unix_ms: i64,
    last_persisted_at_ms: i64,
    // Monotonic anchor established on the first trusted observation in this
    // process so runtime wall-clock rollbacks are detected even when the
    // disk-persisted floor is debounced to 1h.
    monotonic_anchor: Option<(i64, Instant)>,
    // Set when an existing trusted-time file was unreadable, insecure,
    // corrupted, or used an unsupported schema/floor. While true, offline
    // cold-start recovery is strictly blocked until online Control reconciles
    // a fresh trusted-time floor.
    corrupted_persisted_state: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrustedTimeReconcileOutcome {
    /// True ONLY when the trusted-time floor was accepted and durably
    /// persisted (clearing any prior `corrupted_persisted_state`).
    pub floor_reconciled: bool,
    /// True ONLY when the local wall clock `now_ms` ALSO passed full
    /// clock-trust checks (minimum sane epoch, reconciled floor with skew
    /// tolerance, monotonic anchor, and platform/test sync signal).
    pub clock_trusted: bool,
}

pub(crate) struct TrustedTimeState {
    path: Option<PathBuf>,
    inner: RwLock<TrustedTimeInner>,
    clock_untrusted: AtomicBool,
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

fn parse_persisted_trusted_floor(raw: &[u8]) -> Result<i64, String> {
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
    Ok(floor)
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
        let mut floor_ms = 0i64;
        let mut corrupted = false;
        match read_private_bytes(&path, MAX_TRUSTED_TIME_FILE_BYTES) {
            Ok(raw) => match parse_persisted_trusted_floor(&raw) {
                Ok(f) => floor_ms = f,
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
                floor_unix_ms: floor_ms,
                last_persisted_at_ms: 0,
                monotonic_anchor: None,
                corrupted_persisted_state: corrupted,
            }),
            clock_untrusted: AtomicBool::new(corrupted),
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
        self.inner.read().floor_unix_ms
    }

    /// Evaluates whether `now_ms` is trustworthy against the minimum sane epoch,
    /// the persisted trusted-time lower bound (with 5m tolerance), the in-process
    /// monotonic elapsed baseline (catching runtime wall-clock rollbacks even
    /// within the 1h disk debounce interval), persisted-state integrity, and any
    /// platform/test unsynced-clock signal.
    pub(crate) fn check_and_refresh(&self, now_ms: i64) -> bool {
        self.check_and_refresh_at(now_ms, Instant::now())
    }

    pub(crate) fn check_and_refresh_at(&self, now_ms: i64, now_instant: Instant) -> bool {
        let mut guard = self.inner.write();
        self.evaluate_and_publish_locked(&mut guard, now_ms, now_instant)
    }

    #[cfg(test)]
    fn check_and_refresh_at_with_hook<F>(
        &self,
        now_ms: i64,
        now_instant: Instant,
        after_publish_hook: F,
    ) -> bool
    where
        F: FnOnce(),
    {
        let mut guard = self.inner.write();
        let trusted = self.evaluate_and_publish_locked(&mut guard, now_ms, now_instant);
        after_publish_hook();
        trusted
    }

    fn evaluate_and_publish_locked(
        &self,
        guard: &mut TrustedTimeInner,
        now_ms: i64,
        now_instant: Instant,
    ) -> bool {
        if guard.corrupted_persisted_state {
            self.clock_untrusted.store(true, Ordering::SeqCst);
            return false;
        }
        let expected_min_wall_ms = guard.monotonic_anchor.map(|(anchor_wall, anchor_mono)| {
            let elapsed_ms = now_instant.saturating_duration_since(anchor_mono).as_millis();
            anchor_wall.saturating_add(i64::try_from(elapsed_ms).unwrap_or(i64::MAX))
        });
        let wall_vs_floor_ok =
            guard.floor_unix_ms == 0 || now_ms + CLOCK_SKEW_TOLERANCE_MS >= guard.floor_unix_ms;
        let wall_vs_mono_ok = expected_min_wall_ms
            .map(|expected| now_ms + CLOCK_SKEW_TOLERANCE_MS >= expected)
            .unwrap_or(true);
        let trusted = !test_clock_untrusted_override()
            && now_ms >= MIN_SANE_UNIX_MS
            && wall_vs_floor_ok
            && wall_vs_mono_ok;
        if trusted {
            let next_anchor_wall = expected_min_wall_ms
                .map(|expected| expected.max(now_ms))
                .unwrap_or(now_ms);
            guard.monotonic_anchor = Some((next_anchor_wall, now_instant));
            self.advance_locked(guard, now_ms, false);
        }
        self.clock_untrusted.store(!trusted, Ordering::SeqCst);
        trusted
    }

    /// Advances the trusted-time lower bound when `candidate_ms` is trustworthy.
    /// Periodic runtime advances are debounced to 1h; new credentials/revocations
    /// pass `immediate = true` to persist immediately. Never clears a corrupted
    /// persisted state offline.
    pub(crate) fn advance(&self, candidate_ms: i64, immediate: bool) {
        if candidate_ms < MIN_SANE_UNIX_MS {
            return;
        }
        let mut guard = self.inner.write();
        self.advance_locked(&mut guard, candidate_ms, immediate);
    }

    fn advance_locked(&self, guard: &mut TrustedTimeInner, candidate_ms: i64, immediate: bool) {
        if candidate_ms < MIN_SANE_UNIX_MS || guard.corrupted_persisted_state {
            return;
        }
        let advanced = candidate_ms > guard.floor_unix_ms;
        if advanced {
            guard.floor_unix_ms = candidate_ms;
        }
        let should_persist = (immediate && advanced)
            || (advanced
                && (guard.last_persisted_at_ms == 0
                    || candidate_ms.saturating_sub(guard.last_persisted_at_ms)
                        >= TRUSTED_TIME_DEBOUNCE_MS));
        if should_persist {
            if let Some(path) = &self.path {
                if let Err(err) = persist_trusted_time_file(path, guard.floor_unix_ms) {
                    log::warn!("failed to persist trusted-time file {:?}: {err}", path);
                } else {
                    guard.last_persisted_at_ms = candidate_ms;
                }
            }
        }
    }

    /// Reconciles persisted trusted-time floor using an online Control-signed
    /// timestamp (e.g. a freshly verified online manifest), recovering from a
    /// previously corrupted on-disk file only after the replacement `0600` file
    /// is atomically written.
    ///
    /// Keeps «persisted floor repaired» strictly separate from «local wall clock
    /// trusted»: immediately evaluates `now_ms` against the reconciled floor,
    /// monotonic baseline, minimum sane epoch, and clock-sync signal under the
    /// same write lock so a concurrent watchdog check can NEVER overwrite the
    /// newly published `clock_untrusted` result with a stale floor snapshot.
    pub(crate) fn reconcile_from_online_control(
        &self,
        control_time_ms: i64,
        now_ms: i64,
    ) -> TrustedTimeReconcileOutcome {
        self.reconcile_from_online_control_at(control_time_ms, now_ms, Instant::now())
    }

    pub(crate) fn reconcile_from_online_control_at(
        &self,
        control_time_ms: i64,
        now_ms: i64,
        now_instant: Instant,
    ) -> TrustedTimeReconcileOutcome {
        self.reconcile_from_online_control_at_inner(control_time_ms, now_ms, now_instant, || {})
    }

    fn reconcile_from_online_control_at_inner<F>(
        &self,
        control_time_ms: i64,
        now_ms: i64,
        now_instant: Instant,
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
        let next_floor = guard.floor_unix_ms.max(control_time_ms);
        if let Some(path) = &self.path {
            if let Err(err) = persist_trusted_time_file(path, next_floor) {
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
        guard.floor_unix_ms = next_floor;
        guard.last_persisted_at_ms = control_time_ms;
        guard.corrupted_persisted_state = false;
        let clock_trusted = self.evaluate_and_publish_locked(&mut guard, now_ms, now_instant);
        after_publish_hook();
        TrustedTimeReconcileOutcome {
            floor_reconciled: true,
            clock_trusted,
        }
    }
}

fn persist_trusted_time_file(path: &Path, floor_unix_ms: i64) -> io::Result<()> {
    ensure_private_parent_dir(path)?;
    let doc = serde_json::json!({
        "version": TRUSTED_TIME_VERSION,
        "trusted_floor_unix_ms": floor_unix_ms,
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
        let t0_mono = Instant::now();

        let tt = TrustedTimeState::load_from_path(path);
        assert!(tt.check_and_refresh_at(t0_wall, t0_mono));
        assert!(!tt.is_clock_untrusted());

        // 20 minutes elapse monotonically while offline (disk debounce is 1h,
        // so floor on disk is still t0_wall), and wall clock rolls back to
        // t0_wall + 5 minutes (> 5m behind monotonic expectation t0_wall + 20m).
        let t1_mono = t0_mono + std::time::Duration::from_secs(20 * 60);
        let rolled_back_wall = t0_wall + 5 * 60 * 1000;
        assert!(!tt.check_and_refresh_at(rolled_back_wall, t1_mono));
        assert!(tt.is_clock_untrusted());

        // Once NTP restores wall clock to match monotonic elapsed time -> recovers.
        let synced_wall = t0_wall + 20 * 60 * 1000;
        assert!(tt.check_and_refresh_at(synced_wall, t1_mono));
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

        // 1. Corrupt JSON -> fails closed even if wall clock > MIN_SANE_UNIX_MS.
        write_private(&path, b"{not-valid-json").unwrap();
        let st = TrustedTimeState::load_from_path(path.clone());
        assert!(st.is_persisted_state_corrupted());
        assert!(st.is_clock_untrusted());
        assert!(!st.check_and_refresh(t_valid));
        assert!(st.is_clock_untrusted());

        // 2. Unsupported schema version -> fails closed.
        write_private(
            &path,
            format!(r#"{{"version": 99, "trusted_floor_unix_ms": {t_valid}}}"#).as_bytes(),
        )
        .unwrap();
        let st = TrustedTimeState::load_from_path(path.clone());
        assert!(st.is_persisted_state_corrupted());
        assert!(!st.check_and_refresh(t_valid));

        // 3. Invalid floor below MIN_SANE_UNIX_MS -> fails closed.
        write_private(
            &path,
            br#"{"version": 1, "trusted_floor_unix_ms": 1000}"#,
        )
        .unwrap();
        let st = TrustedTimeState::load_from_path(path.clone());
        assert!(st.is_persisted_state_corrupted());
        assert!(!st.check_and_refresh(t_valid));

        // 4. Insecure permissions (0644) -> fails closed via private_files::read_private_bytes.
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

        // 5. Online Control reconciliation explicitly restores a valid 0600 file
        //    and evaluates local wall clock against the reconciled floor.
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
        // Local wall clock lags 30 minutes behind control_t (> 5m tolerance).
        let lagging_now = control_t - 30 * 60_000;
        let mono0 = Instant::now();

        let st = TrustedTimeState::load_from_path(path.clone());
        assert!(st.is_persisted_state_corrupted());
        assert!(st.is_clock_untrusted());

        // Online reconciliation repairs & persists the trusted-time floor file,
        // but MUST NOT clear clock_untrusted while local wall clock still lags!
        let out = st.reconcile_from_online_control_at(control_t, lagging_now, mono0);
        assert!(out.floor_reconciled, "trusted-time file should be repaired on disk");
        assert!(
            !out.clock_trusted,
            "lagging local wall clock must NOT be marked trusted"
        );
        assert!(!st.is_persisted_state_corrupted());
        assert_eq!(st.floor_unix_ms(), control_t);
        assert!(
            st.is_clock_untrusted(),
            "clock_untrusted must remain true until local wall clock catches up"
        );
        // Subsequent watchdog check while still lagging stays blocked.
        assert!(!st.check_and_refresh_at(
            lagging_now + 2_000,
            mono0 + std::time::Duration::from_secs(2)
        ));
        assert!(st.is_clock_untrusted());

        // Once local clock syncs (no restart and no second reconcile needed),
        // watchdog check automatically clears clock_untrusted.
        let synced_now = control_t + 5_000;
        assert!(st.check_and_refresh_at(
            synced_now,
            mono0 + std::time::Duration::from_secs(4)
        ));
        assert!(!st.is_clock_untrusted());

        // Persisted file is valid across restart as well.
        let reloaded = TrustedTimeState::load_from_path(path);
        assert!(!reloaded.is_persisted_state_corrupted());
        assert_eq!(reloaded.floor_unix_ms(), control_t);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_check_cannot_overwrite_reconcile_block_with_stale_floor() {
        use std::sync::{mpsc, Arc};
        use std::time::Duration;

        let dir = std::env::temp_dir().join(format!(
            "sdl-tt-concurrent-interleave-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(TRUSTED_TIME_FILE_NAME);

        let old_floor = 1_750_000_000_000i64;
        // Local wall clock is valid against old_floor, but lags 30 minutes behind new_floor!
        let lagging_now = old_floor + 30 * 60_000;
        let new_floor = lagging_now + 30 * 60_000;
        let mono0 = Instant::now();

        // --- Interleaving 1: reconcile acquires lock, advances floor to new_floor,
        //     publishes clock_untrusted = true, and holds lock while watchdog tries
        //     to check with lagging_now. Watchdog MUST serialize behind reconcile,
        //     observe new_floor, return false, and NEVER overwrite clock_untrusted! ---
        write_private(
            &path,
            format!(r#"{{"version": 1, "trusted_floor_unix_ms": {old_floor}}}"#).as_bytes(),
        )
        .unwrap();
        let st = Arc::new(TrustedTimeState::load_from_path(path.clone()));
        assert!(st.check_and_refresh_at(lagging_now, mono0));
        assert!(!st.is_clock_untrusted());

        let (reconcile_published_tx, reconcile_published_rx) = mpsc::channel::<()>();
        let (release_reconcile_tx, release_reconcile_rx) = mpsc::channel::<()>();
        let st_reconcile = st.clone();
        let t_reconcile = std::thread::spawn(move || {
            st_reconcile.reconcile_from_online_control_at_inner(
                new_floor,
                lagging_now,
                mono0,
                || {
                    let _ = reconcile_published_tx.send(());
                    let _ = release_reconcile_rx.recv();
                },
            )
        });

        // Wait until reconcile has updated floor and published clock_untrusted = true.
        reconcile_published_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        assert!(st.is_clock_untrusted());

        // Start watchdog check while reconcile is still inside its critical section.
        let (watchdog_done_tx, watchdog_done_rx) = mpsc::channel::<bool>();
        let st_watchdog = st.clone();
        let t_watchdog = std::thread::spawn(move || {
            let trusted = st_watchdog.check_and_refresh_at(lagging_now, mono0);
            let _ = watchdog_done_tx.send(trusted);
        });

        // Watchdog must wait for reconcile's atomic section rather than publishing a stale result.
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
        assert!(
            !watchdog_trusted,
            "watchdog running after reconcile must evaluate against new_floor"
        );
        assert!(
            st.is_clock_untrusted(),
            "watchdog must NEVER overwrite reconcile's clock_untrusted=true"
        );

        // --- Interleaving 2: watchdog enters first with old_floor (and would see
        //     trusted = true), holds lock while reconcile queues behind it. Reconcile
        //     must run strictly after watchdog finishes and leave clock_untrusted = true,
        //     and a subsequent watchdog check must remain false. ---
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
            st2_wd.check_and_refresh_at_with_hook(lagging_now, mono0, || {
                let _ = wd_entered_tx.send(());
                let _ = wd_release_rx.recv();
            })
        });
        wd_entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let (rec2_done_tx, rec2_done_rx) = mpsc::channel::<TrustedTimeReconcileOutcome>();
        let st2_rec = st2.clone();
        let t_rec2 = std::thread::spawn(move || {
            let out = st2_rec.reconcile_from_online_control_at(new_floor, lagging_now, mono0);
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
        assert!(!st2.check_and_refresh_at(lagging_now, mono0));
        assert!(st2.is_clock_untrusted());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
