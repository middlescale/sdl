use super::*;
impl<Call: SdlCallback> ServerPacketHandler<Call> {
    pub(super) fn handle_push_device_list(
        &self,
        current_device: &CurrentDeviceInfo,
        net_packet: NetPacket<&mut [u8]>,
    ) -> anyhow::Result<()> {
        let response = DeviceList::parse_from_bytes(net_packet.payload())
            .map_err(|e| io::Error::other(format!("PushDeviceList {:?}", e)))?;
        if response.server_time_unix_ms > 0 {
            self.runtime
                .control_session
                .observe_control_response_time(
                    crate::control::session::ControlClockSampleKind::PullDeviceList,
                    response.server_time_unix_ms,
                );
        }
        let shadow_observation = self.runtime.control_session.shadow_enabled().then(|| {
            crate::control::manifest_shadow::LegacyObservation {
                self_device_id: self.runtime.config.device_id.clone(),
                virtual_ip: current_device.virtual_ip,
                virtual_gateway: current_device.virtual_gateway,
                virtual_netmask: current_device.virtual_netmask,
                dns_profile: None,
                check_network_fields: false,
                peers: response.device_info_list.clone(),
                hint: response.manifest_shadow_hint.as_ref().cloned(),
            }
        });
        let _device_list_update_guard = self.device_list_update_lock.lock();
        if self.runtime.control_session.manifest_authority_negotiated() {
            if let Some(hint) = response.manifest_shadow_hint.as_ref() {
                if hint.authority_enabled {
                    if let Err(err) = self
                        .runtime
                        .state
                        .manifest_authority
                        .write()
                        .activate_for_instance(&hint.issuer, &hint.network_instance_id)
                    {
                        log::error!("manifest authority activation on push rejected: {err}");
                        return Ok(());
                    }
                }
            }
        }
        // Keep a recovered push from being rejected by the epoch
        // accumulated while authorization was pending.  Do not clear
        // the flag here: only RegistrationResponse clears CLI/runtime
        // auth-pending state after its authoritative snapshot commits.
        self.runtime.reset_peer_epoch_for_auth_pending_recovery();
        let (punch_cancels, cancelled_workers) = self
            .runtime
            .state
            .autonomous_punch
            .apply_control_schedule(
                false,
                response.punch_policy_epoch,
                response.punch_schedule_seq,
                response.default_punch_coordinator.enum_value_or_default(),
                &response.device_info_list,
            );
        for peer_vip in cancelled_workers {
            self.runtime
                .data_plane
                .punch_coordinator
                .cancel_autonomous_peer(peer_vip);
        }
        if !punch_cancels.is_empty() {
            self.runtime.send_autonomous_punch_packets(punch_cancels);
        }
        if response.sync_policy_epoch > 0 {
            self.runtime.control_session.apply_sync_policy_update(
                crate::control::sync_scheduler::SchedulerPolicyUpdate {
                    ondemand_control_effective: response.ondemand_control_effective,
                    sync_policy_epoch: response.sync_policy_epoch,
                    sync_min_interval_secs: response.sync_min_interval_secs,
                    sync_max_interval_secs: response.sync_max_interval_secs,
                    idle_disconnect_grace_secs: response.idle_disconnect_grace_secs,
                },
            );
            self.runtime
                .state
                .manifest_sync
                .lock()
                .on_authoritative_policy_epoch(response.sync_policy_epoch);
        }
        let device_list_update =
            self.prepare_device_list_update(response.device_info_list, response.epoch as _);
        self.apply_gateway_grants(
            &response.gateway_access_grants,
            None,
            response.gateway_policy_rev,
            current_device.virtual_ip,
        );
        if device_list_update.is_none() {
            log::info!(
                "skip stale push device list peer update: epoch={}",
                response.epoch
            );
        }
        let Some(device_list_update) = device_list_update else {
            return Ok(());
        };
        self.set_device_info_list(device_list_update);
        if !response.ondemand_control_effective {
            self.runtime.control_session.report_client_status();
        }
        drop(_device_list_update_guard);
        if let Some(obs) = shadow_observation {
            self.runtime.control_session.observe_shadow_legacy(obs);
        }
        Ok(())
    }

    pub(super) fn prepare_device_list_update(
        &self,
        device_info_list: Vec<proto::message::DeviceInfo>,
        epoch: u16,
    ) -> Option<DeviceListUpdate> {
        let now_ms = self.runtime.state.trusted_time.now_unix_ms();
        let authority_override = self
            .runtime
            .state
            .manifest_authority
            .write()
            .overlay_device_list_dynamic(
                &device_info_list,
                &self.runtime.config.device_id,
                now_ms,
            );
        let (next_devices, ip_list) = match authority_override {
            Some(authoritative_devices) => {
                let ip_list: Vec<PeerInfo> = authoritative_devices.values().cloned().collect();
                (authoritative_devices, ip_list)
            }
            None => {
                let ip_list: Vec<PeerInfo> = device_info_list
                    .into_iter()
                    .map(PeerInfo::from_control_device)
                    .collect();
                let next_devices: HashMap<Ipv4Addr, PeerInfo> = ip_list
                    .iter()
                    .cloned()
                    .map(|peer| (peer.virtual_ip, peer))
                    .collect();
                (next_devices, ip_list)
            }
        };
        let previous_peers = {
            let previous_peers = match self
                .runtime
                .state
                .peers
                .replace_devices_if_fresh(epoch, next_devices)
            {
                Ok(previous_peers) => previous_peers,
                Err(current_epoch) => {
                    log::info!(
                        "ignore stale device list: current_epoch={}, incoming_epoch={}",
                        current_epoch,
                        epoch
                    );
                    return None;
                }
            };
            previous_peers
        };
        Some(DeviceListUpdate {
            previous_peers,
            ip_list,
        })
    }

    pub(crate) fn start_offline_cold_start_if_pinned(
        &self,
        stop_manager: crate::util::StopManager,
    ) {
        if !crate::control::manifest_shadow::pilot_enabled() {
            return;
        }
        let pinned = self.runtime.state.manifest_authority.read().pinned_scope();
        if pinned.is_some() {
            let _ = self.try_offline_cold_start();
        }
        // Always run a continuous 2s trusted-time watchdog while pilot/authority
        // is enabled:
        // - detects runtime wall-clock rollback / unsynced signals and immediately
        //   evicts active peer sessions, handshakes, gateway grants, and exit routes;
        // - detects clock-sync recovery (without Control or restart) and retries
        //   offline cold start automatically.
        let handler = self.clone();
        if let Err(err) = std::thread::Builder::new()
            .name("clockWatchdog".into())
            .spawn(move || {
                let mut was_untrusted = handler.runtime.state.trusted_time.is_clock_untrusted();
                while !stop_manager.is_stopping() {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    if stop_manager.is_stopping() {
                        break;
                    }
                    let authority_enabled = handler
                        .runtime
                        .state
                        .manifest_authority
                        .read()
                        .is_enabled();
                    if !authority_enabled {
                        continue;
                    }
                    let wall_now_ms = crate::control::trusted_time::raw_wall_clock_unix_ms();
                    let trusted = handler
                        .runtime
                        .state
                        .trusted_time
                        .check_and_refresh(wall_now_ms);
                    if !trusted && !was_untrusted {
                        was_untrusted = true;
                        log::warn!(
                            "runtime clock anomaly detected (wall_now_ms={}, floor_ms={}); entering clock-untrusted and isolating offline data plane",
                            wall_now_ms,
                            handler.runtime.state.trusted_time.floor_unix_ms()
                        );
                        handler.enforce_clock_untrusted_isolation();
                    } else if trusted && was_untrusted {
                        was_untrusted = false;
                        log::info!("clock trust restored; retrying offline cold start");
                        let _ = handler.try_offline_cold_start();
                    }
                }
            })
        {
            log::warn!("failed to start continuous clock watchdog: {err}");
        }
    }

    pub(crate) fn enforce_clock_untrusted_isolation(&self) {
        self.runtime.state.peers.crypto.clear_all();
        self.runtime.state.peer_handshake.clear_all();
        {
            let _grant_guard = self.runtime.state.gateway_grant_lifecycle_lock.lock();
            self.runtime
                .data_plane
                .gateway_sessions
                .clear_gateway_grant();
            self.runtime
                .control_session
                .update_scheduler_gateway_grants(Vec::new());
            // Intentionally preserve persisted v2 gateway grants on disk so
            // offline recovery can restore them once local clock trust recovers.
        }
        self.runtime.state.exit_node.reset_for_auth_pending();
        self.runtime
            .control_session
            .clear_offline_cold_start_active();
        crate::handle::change_status(
            &self.runtime.state.current_device,
            ConnectStatus::Connecting,
        );
    }

    pub(crate) fn try_offline_cold_start(&self) -> bool {
        let Some((issuer, network_key_opt, instance_id)) =
            self.runtime.state.manifest_authority.read().pinned_scope()
        else {
            return false;
        };
        let wall_now_ms = crate::control::trusted_time::raw_wall_clock_unix_ms();
        if !self.runtime.state.trusted_time.check_and_refresh(wall_now_ms) {
            log::warn!(
                "offline cold start held in clock-untrusted (wall_now_ms={}, floor_ms={}); full data plane and exit routes disabled until clock sync",
                wall_now_ms,
                self.runtime.state.trusted_time.floor_unix_ms()
            );
            return false;
        }
        let now_ms = self.runtime.state.trusted_time.now_unix_ms();
        let network_key = network_key_opt.unwrap_or_else(|| self.runtime.config.token.clone());
        let staged = match self
            .runtime
            .control_session
            .load_persisted_manifest_for_cold_start(&issuer, &network_key, &instance_id, now_ms)
        {
            Ok(Some(s)) => s,
            Ok(None) => {
                log::info!("offline cold start: no persisted signed manifest cache yet");
                return false;
            }
            Err(err) => {
                log::warn!("offline cold start: persisted manifest rejected ({err}); waiting for Control");
                return false;
            }
        };

        self.apply_offline_cold_start_staged(&staged, instance_id, now_ms)
    }

    fn apply_offline_cold_start_staged(
        &self,
        staged: &crate::control::manifest_shadow::StagedShadowManifest,
        instance_id: [u8; 16],
        now_ms: i64,
    ) -> bool {
        // Respect callback.register(...) BEFORE modifying TUN, PeerTable, status,
        // or Gateway grants (matching online registration.rs behavior). If the
        // manifest revokes or expires this device, still fall through to
        // apply_authoritative_manifest so revocation state and floors persist.
        if let Some(self_member) = staged.config.members.iter().find(|m| {
            m.device_id == self.runtime.config.device_id
                && m.device_pub_key.as_slice() == self.runtime.config.device_pub_key.as_slice()
                && (m.authorized_until_unix_ms <= 0 || m.authorized_until_unix_ms > now_ms)
        }) {
            let self_vip = Ipv4Addr::from(self_member.virtual_ip);
            let virtual_netmask = Ipv4Addr::from(staged.config.virtual_netmask);
            let virtual_gateway = Ipv4Addr::from(staged.config.virtual_gateway);
            if self_vip == Ipv4Addr::UNSPECIFIED {
                return false;
            }
            if !self.callback.register(RegisterInfo::new(
                self_vip,
                virtual_netmask,
                virtual_gateway,
            )) {
                log::warn!(
                    "offline cold start rejected by register callback for vip={}; keeping node offline",
                    self_vip
                );
                return false;
            }
        }

        self.runtime
            .control_session
            .seed_offline_manifest_scope(staged.manifest.network_key.clone(), instance_id);
        self.runtime
            .state
            .trusted_time
            .advance(staged.manifest.issued_at_unix_ms, true);

        let already_active = self
            .runtime
            .state
            .manifest_authority
            .read()
            .is_active_same_version(staged.manifest.revision, staged.manifest.issuance_seq);
        if !already_active {
            let outcome = self
                .apply_authoritative_manifest(
                    staged,
                    crate::control::manifest_shadow::ManifestEnvelopeSource::LocalCache,
                )
                .outcome;
            match outcome {
                crate::control::manifest_shadow::VerifiedManifestApplyOutcome::Applied => {}
                crate::control::manifest_shadow::VerifiedManifestApplyOutcome::BlockedByRevocation {
                    ..
                } => {
                    log::warn!("offline cold start: persisted manifest revokes or expires local device");
                    return false;
                }
                crate::control::manifest_shadow::VerifiedManifestApplyOutcome::RetryableFailure => {
                    log::warn!("offline cold start: authoritative manifest apply degraded/retryable");
                    return false;
                }
            }
        }

        let current = self.runtime.state.current_device.load();
        if current.virtual_ip == Ipv4Addr::UNSPECIFIED {
            return false;
        }
        crate::handle::change_status(&self.runtime.state.current_device, ConnectStatus::Connected);
        if !self.runtime.control_session.is_control_online() {
            self.runtime
                .control_session
                .mark_offline_cold_start_active();
        }

        // Restore valid non-expired v2 GatewayAccessGrants if present on disk,
        // holding `gateway_grant_lifecycle_lock` across disk read, policy_rev check,
        // expiry filtering, and session/scheduler installation so a concurrent
        // Control update or revocation can never be overwritten by an older cache.
        {
            let _grant_guard = self.runtime.state.gateway_grant_lifecycle_lock.lock();
            let restored_grants = self
                .runtime
                .state
                .manifest_authority
                .read()
                .load_valid_v2_gateway_grants(
                    &self.runtime.config.device_id,
                    current.virtual_ip,
                    now_ms,
                );
            if let Some((grants, policy_rev)) = restored_grants {
                let current_policy_rev = self
                    .runtime
                    .state
                    .gateway_grant_policy_rev
                    .load(Ordering::Relaxed);
                if current_policy_rev > 0 && policy_rev < current_policy_rev {
                    log::info!(
                        "offline cold start: ignoring stale persisted gateway grants policy_rev={} < current_policy_rev={}",
                        policy_rev,
                        current_policy_rev
                    );
                } else {
                    let admitted_grants = self
                        .runtime
                        .control_session
                        .filter_non_expired_gateway_grants(grants);
                    if admitted_grants.is_empty() {
                        self.runtime
                            .state
                            .manifest_authority
                            .read()
                            .clear_persisted_v2_gateway_grants();
                        log::info!(
                            "offline cold start: all persisted v2 gateway grants were already retired as expired"
                        );
                    } else {
                        log::info!(
                            "offline cold start: restored {} valid v2 gateway grant(s) for vip={} policy_rev={}",
                            admitted_grants.len(),
                            current.virtual_ip,
                            policy_rev
                        );
                        self.runtime.data_plane.gateway_sessions.set_gateway_grants(
                            &admitted_grants,
                            current.virtual_ip,
                            self.runtime.config.device_id.clone(),
                        );
                        let sched_grants: Vec<crate::control::sync_scheduler::GrantScheduleEntry> =
                            admitted_grants
                                .iter()
                                .map(|g| crate::control::sync_scheduler::GrantScheduleEntry {
                                    gateway_id: g.gateway_id.clone(),
                                    soft_refresh_after_unix_ms: g.soft_refresh_after_unix_ms,
                                    hard_expire_unix_ms: if g.hard_expire_unix_ms > 0 {
                                        g.hard_expire_unix_ms
                                    } else {
                                        g.ticket_expire_unix_ms
                                    },
                                })
                                .collect();
                        self.runtime
                            .control_session
                            .update_scheduler_gateway_grants(sched_grants);
                        self.runtime
                            .state
                            .gateway_grant_policy_rev
                            .store(policy_rev, Ordering::Relaxed);
                        self.runtime
                            .data_plane
                            .gateway_sessions
                            .trigger_connect_now();
                    }
                }
            } else {
                log::info!(
                    "offline cold start: no valid non-expired v2 gateway grants on disk; relay disabled until Control refreshes grants"
                );
            }
        }
        true
    }

    pub(super) fn apply_authoritative_manifest(
        &self,
        staged: &crate::control::manifest_shadow::StagedShadowManifest,
        source: crate::control::manifest_shadow::ManifestEnvelopeSource,
    ) -> crate::control::manifest_shadow::VerifiedManifestApplyResult {
        use crate::control::manifest_shadow::{
            ManifestEnvelopeSource, VerifiedManifestApplyOutcome, VerifiedManifestApplyResult,
        };
        let _manifest_guard = self.runtime.state.manifest_apply_lock.lock();
        let _guard = self.device_list_update_lock.lock();
        let now_ms = self.runtime.state.trusted_time.now_unix_ms();
        let wall_now_ms = crate::control::trusted_time::raw_wall_clock_unix_ms();
        let plan = self
            .runtime
            .state
            .manifest_authority
            .write()
            .apply_verified_manifest(
                staged,
                &self.runtime.config.device_id,
                &self.runtime.config.device_pub_key,
                now_ms,
            );
        // Only reconcile trusted-time (which can clear corrupted_persisted_state
        // and clock_untrusted) AFTER manifest_authority accepts the snapshot AND
        // ONLY when the snapshot's explicit source is OnlineControl (never from
        // PeerCatchup or LocalCache, even if Control happens to be online).
        // Returns `true` ONLY if online-Control trusted-time reconciliation
        // actually ran and persisted to disk.
        let update_trusted_time = |accepted_floor_persisted: bool| -> bool {
            if !accepted_floor_persisted {
                return false;
            }
            if let Ok(inst_id) = <[u8; 16]>::try_from(staged.manifest.network_instance_id.as_slice())
            {
                self.runtime
                    .data_plane
                    .gateway_sessions
                    .set_rendezvous_scope(staged.manifest.issuer.clone(), inst_id);
            }
            if source == ManifestEnvelopeSource::OnlineControl
                && self.runtime.control_session.is_control_online()
            {
                self.runtime
                    .state
                    .trusted_time
                    .reconcile_from_online_control(staged.manifest.issued_at_unix_ms, wall_now_ms)
                    .floor_reconciled
            } else {
                self.runtime
                    .state
                    .trusted_time
                    .advance(staged.manifest.issued_at_unix_ms, false);
                false
            }
        };
        match plan {
            crate::control::manifest_authority::AuthorityApplyPlan::Ignored => {
                if let Some(outcome) = self
                    .runtime
                    .state
                    .manifest_authority
                    .read()
                    .matches_accepted_manifest(staged)
                {
                    let trusted_time_reconciled = if source == ManifestEnvelopeSource::OnlineControl
                        && self.runtime.control_session.is_control_online()
                    {
                        update_trusted_time(true)
                    } else {
                        false
                    };
                    return VerifiedManifestApplyResult {
                        outcome,
                        trusted_time_reconciled,
                    };
                }
                VerifiedManifestApplyResult::new(
                    VerifiedManifestApplyOutcome::RetryableFailure,
                    false,
                )
            }
            crate::control::manifest_authority::AuthorityApplyPlan::PersistFailed {
                error,
                pruned_peers,
            } => {
                log::warn!("authoritative manifest floor persist failed (retryable): {error}");
                if let Some(peers) = pruned_peers {
                    let ip_list: Vec<PeerInfo> = peers.values().cloned().collect();
                    let previous_peers = self
                        .runtime
                        .state
                        .peers
                        .replace_devices_authoritative(peers);
                    self.set_device_info_list(DeviceListUpdate {
                        previous_peers,
                        ip_list,
                    });
                }
                VerifiedManifestApplyResult::new(
                    VerifiedManifestApplyOutcome::RetryableFailure,
                    false,
                )
            }
            crate::control::manifest_authority::AuthorityApplyPlan::PureRenewal {
                revision,
                issuance_seq,
            } => {
                let trusted_time_reconciled = update_trusted_time(true);
                self.notify_phase4_manifest_applied(staged, source);
                log::info!(
                    "authoritative manifest pure renewal applied rev={} seq={} (TUN and peer sessions preserved)",
                    revision,
                    issuance_seq
                );
                VerifiedManifestApplyResult::new(
                    VerifiedManifestApplyOutcome::Applied,
                    trusted_time_reconciled,
                )
            }
            crate::control::manifest_authority::AuthorityApplyPlan::SelfRevoked {
                reason,
                floor_persisted,
            } => {
                let trusted_time_reconciled = update_trusted_time(floor_persisted);
                log::warn!("authoritative manifest revoked local device: {reason}");
                // Phase 1B invariant: FIRST stop all old sessions, routes, ciphers,
                // exit-node routes and gateway sessions BEFORE touching system config.
                let previous_peers = self
                    .runtime
                    .state
                    .peers
                    .replace_devices_authoritative(HashMap::new());
                self.set_device_info_list(DeviceListUpdate {
                    previous_peers,
                    ip_list: Vec::new(),
                });
                {
                    let _grant_guard = self.runtime.state.gateway_grant_lifecycle_lock.lock();
                    self.runtime
                        .data_plane
                        .gateway_sessions
                        .clear_gateway_grant();
                    self.runtime
                        .control_session
                        .update_scheduler_gateway_grants(Vec::new());
                    self.runtime
                        .state
                        .manifest_authority
                        .read()
                        .clear_persisted_v2_gateway_grants();
                }
                self.runtime.state.exit_node.reset_for_auth_pending();
                crate::handle::change_status(
                    &self.runtime.state.current_device,
                    ConnectStatus::Connecting,
                );
                VerifiedManifestApplyResult::new(
                    VerifiedManifestApplyOutcome::BlockedByRevocation { floor_persisted },
                    trusted_time_reconciled,
                )
            }
            crate::control::manifest_authority::AuthorityApplyPlan::ApplyConfig {
                peers,
                self_vip,
                virtual_gateway,
                virtual_netmask,
                dns_profile,
                force_system_config_sync,
            } => {
                let trusted_time_reconciled = update_trusted_time(true);
                self.notify_phase4_manifest_applied(staged, source);
                // Phase 1B invariant: FIRST stop/clear removed or rebound peer sessions
                // and routes, THEN apply local system config (TUN / DNS).
                let ip_list: Vec<PeerInfo> = peers.values().cloned().collect();
                let previous_peers = self
                    .runtime
                    .state
                    .peers
                    .replace_devices_authoritative(peers);
                self.set_device_info_list(DeviceListUpdate {
                    previous_peers,
                    ip_list,
                });
                let outcome = self.sync_authoritative_system_config(
                    self_vip,
                    virtual_gateway,
                    virtual_netmask,
                    dns_profile,
                    force_system_config_sync,
                );
                VerifiedManifestApplyResult::new(outcome, trusted_time_reconciled)
            }
            crate::control::manifest_authority::AuthorityApplyPlan::RetrySystemConfigSync {
                self_vip,
                virtual_gateway,
                virtual_netmask,
                dns_profile,
            } => {
                let trusted_time_reconciled = update_trusted_time(true);
                // Snapshot & revocations are already accepted; retry TUN / DNS sync
                // independently without touching the authoritative peer table.
                let outcome = self.sync_authoritative_system_config(
                    self_vip,
                    virtual_gateway,
                    virtual_netmask,
                    dns_profile,
                    true,
                );
                VerifiedManifestApplyResult::new(outcome, trusted_time_reconciled)
            }
        }
    }

    fn notify_phase4_manifest_applied(
        &self,
        staged: &crate::control::manifest_shadow::StagedShadowManifest,
        source: crate::control::manifest_shadow::ManifestEnvelopeSource,
    ) {
        let rev = staged.manifest.revision;
        let seq = staged.manifest.issuance_seq;
        self.runtime.routes().set_local_manifest_version(rev, seq);
        if let Ok(inst_id) = <[u8; 16]>::try_from(staged.manifest.network_instance_id.as_slice()) {
            let from_peer = (source
                == crate::control::manifest_shadow::ManifestEnvelopeSource::PeerCatchup)
                .then_some(Ipv4Addr::UNSPECIFIED);
            self.runtime
                .state
                .manifest_sync
                .lock()
                .on_verified_manifest_applied(&staged.manifest.issuer, inst_id, rev, seq, from_peer);
        }
        let self_auth_until = staged
            .config
            .members
            .iter()
            .find(|m| m.device_id == self.runtime.config.device_id)
            .map(|m| m.authorized_until_unix_ms)
            .unwrap_or(0);
        self.runtime.control_session.on_verified_manifest_window(
            rev,
            seq,
            staged.manifest.issued_at_unix_ms,
            staged.manifest.expires_at_unix_ms,
            self_auth_until,
        );
    }

    fn sync_authoritative_system_config(
        &self,
        self_vip: Ipv4Addr,
        virtual_gateway: Ipv4Addr,
        virtual_netmask: Ipv4Addr,
        dns_profile: Option<DnsProfile>,
        force_sync: bool,
    ) -> crate::control::manifest_shadow::VerifiedManifestApplyOutcome {
        use crate::control::manifest_shadow::VerifiedManifestApplyOutcome;
        let cur = self.runtime.state.current_device.load();
        let dns_changed = self.runtime.state.dns.replace_profile(dns_profile);
        let vip_changed = cur.virtual_ip != self_vip
            || cur.virtual_gateway != virtual_gateway
            || cur.virtual_netmask != virtual_netmask;
        if vip_changed {
            let mut current = cur;
            loop {
                let mut next = current;
                next.update(self_vip, virtual_netmask, virtual_gateway);
                next.virtual_ip = self_vip;
                next.virtual_netmask = virtual_netmask;
                next.virtual_gateway = virtual_gateway;
                match self
                    .runtime
                    .state
                    .current_device
                    .compare_exchange(current, next)
                {
                    Ok(_) => break,
                    Err(actual) => current = actual,
                }
            }
        }
        if vip_changed || dns_changed || force_sync {
            match self.runtime.sync_tun_with_current_device(&self.callback) {
                Ok(()) => {
                    self.runtime
                        .state
                        .manifest_authority
                        .write()
                        .mark_system_config_sync_result(Ok(()));
                    VerifiedManifestApplyOutcome::Applied
                }
                Err(err) => {
                    // Keep accepted manifest version & revocations; mark system config
                    // sync pending and return RetryableFailure so same-version hints retry.
                    log::error!(
                        "authoritative manifest system config apply failed (keeping accepted revocations, retryable): {:?}",
                        err
                    );
                    self.runtime
                        .state
                        .manifest_authority
                        .write()
                        .mark_system_config_sync_result(Err(format!("{err:?}")));
                    VerifiedManifestApplyOutcome::RetryableFailure
                }
            }
        } else {
            self.runtime
                .state
                .manifest_authority
                .write()
                .mark_system_config_sync_result(Ok(()));
            VerifiedManifestApplyOutcome::Applied
        }
    }

    pub(super) fn set_device_info_list(&self, device_list_update: DeviceListUpdate) {
        let DeviceListUpdate {
            previous_peers,
            ip_list,
        } = device_list_update;
        let active_vips: HashSet<Ipv4Addr> = ip_list.iter().map(|peer| peer.virtual_ip).collect();
        let identity_plan = plan_peer_identity_update(&previous_peers, &ip_list);
        let previous_by_identity: HashMap<_, Ipv4Addr> = previous_peers
            .values()
            .map(|peer| (peer.identity(), peer.virtual_ip))
            .collect();
        let current_by_vip: HashMap<Ipv4Addr, _> = ip_list
            .iter()
            .map(|peer| (peer.virtual_ip, peer.identity()))
            .collect();
        let mut reset_vips: HashSet<Ipv4Addr> = previous_peers
            .keys()
            .filter(|vip| !active_vips.contains(vip))
            .copied()
            .collect();
        for (vip, previous_peer) in &previous_peers {
            if let Some(next_identity) = current_by_vip.get(vip) {
                let previous_identity = previous_peer.identity();
                if &previous_identity != next_identity {
                    reset_vips.insert(*vip);
                }
            }
        }
        for peer in &ip_list {
            let identity = peer.identity();
            if let Some(previous_vip) = previous_by_identity.get(&identity) {
                if *previous_vip != peer.virtual_ip {
                    log::info!(
                        "peer {} moved vip {} -> {}",
                        peer.device_id,
                        previous_vip,
                        peer.virtual_ip
                    );
                    reset_vips.insert(*previous_vip);
                }
            }
            if peer.preferred_channel_mode == crate::proto::message::ChannelMode::CHANNEL_MODE_RELAY
            {
                reset_vips.insert(peer.virtual_ip);
            }
        }
        for vip in &reset_vips {
            self.runtime.routes().clear_peer(vip);
        }
        self.runtime.routes().retain_peers(&active_vips);
        self.runtime
            .state
            .peers
            .nat_info_map
            .write()
            .retain(|vip, _| active_vips.contains(vip) && !reset_vips.contains(vip));
        // P5-01 (`noise_only_peer_crypto_v1`) + mixed-fleet compatibility:
        // In authoritative manifest mode with Noise_XX negotiated, never wipe
        // active Noise_XX ciphers (and when Control stops distributing
        // `DeviceInfo.online_kx_pub` in `ModernOnly`, skip derivation cleanly).
        // When a peer still carries a non-empty `online_kx_pub` during mixed
        // 0.11.x / 0.9.x transition, merge its legacy cipher without touching
        // any peer that already established a Noise_XX session cipher.
        let preserve_noise_xx = self.runtime.state.manifest_authority.read().is_enabled()
            && self
                .runtime
                .control_session
                .peer_handshake_noise_xx_negotiated();
        let mut peer_session_ciphers = std::collections::HashMap::with_capacity(ip_list.len());
        let local_online_session_key = self.runtime.state.peers.crypto.online_session_key();
        for peer_info in &ip_list {
            if preserve_noise_xx && peer_info.online_kx_pub.is_empty() {
                continue;
            }
            let Some(local_online_session_key) = local_online_session_key.as_ref() else {
                log::warn!("missing local online session key, skip deriving peer session ciphers");
                break;
            };
            match crate::util::derive_peer_session_key(
                local_online_session_key,
                &peer_info.online_kx_pub,
                &self.runtime.config.token,
            )
            .and_then(crate::cipher::Cipher::new_key)
            {
                Ok(cipher) => {
                    peer_session_ciphers.insert(peer_info.identity(), cipher);
                }
                Err(err) => {
                    log::warn!(
                        "derive peer session cipher failed peer={} device_id={} err={:?}",
                        peer_info.virtual_ip,
                        peer_info.device_id,
                        err
                    );
                }
            }
        }
        if preserve_noise_xx {
            self.runtime
                .state
                .peers
                .crypto
                .update_legacy_peer_session_ciphers(peer_session_ciphers);
        } else {
            self.runtime
                .state
                .peers
                .crypto
                .rotate_peer_session_ciphers(peer_session_ciphers);
        }
        self.runtime
            .state
            .peers
            .crypto
            .retain_peers(&identity_plan.active_identities);
        self.runtime
            .data_plane
            .gateway_sessions
            .retain_peer_ingress_gateways(&identity_plan.active_identities);
        self.runtime
            .state
            .peers
            .crypto
            .clear_previous_ciphers_for(&identity_plan.reset_identities);
        {
            let mut reachability = self.runtime.state.reachability.write();
            for vip in &identity_plan.rebound_vips {
                reachability.remove_peer(*vip);
            }
            reachability.retain_peers(&active_vips);
        }
        self.runtime.apply_selected_exit_node_route();
        self.callback.peer_client_list(
            ip_list
                .into_iter()
                .map(|peer_info| {
                    PeerClientInfo::new(peer_info.virtual_ip, peer_info.name, peer_info.status)
                })
                .collect(),
        );
    }
}

#[cfg(test)]
pub(super) fn is_stale_epoch(current_epoch: u16, incoming_epoch: u16) -> bool {
    if current_epoch == 0 || current_epoch == incoming_epoch {
        return false;
    }
    current_epoch.wrapping_sub(incoming_epoch) < (u16::MAX / 2)
}

#[cfg(test)]
pub(super) fn try_commit_device_list_state(
    peer_table: &mut crate::core::PeerTable,
    epoch: u16,
    next_devices: HashMap<Ipv4Addr, PeerInfo>,
) -> Option<HashMap<Ipv4Addr, PeerInfo>> {
    if is_stale_epoch(peer_table.epoch(), epoch) {
        return None;
    }
    Some(peer_table.replace_devices(epoch, next_devices))
}

#[cfg(test)]
pub(in crate::handle::recv_data) mod tests {
    use super::*;
    use crate::handle::recv_data::server::test_util::test_peer;
    use crate::proto::message::ChannelMode;

    #[test]
    fn peer_identity_plan_tracks_same_vip_public_key_change() {
        let vip = Ipv4Addr::new(10, 26, 0, 4);
        let old_peer = test_peer(vip, 1, ChannelMode::CHANNEL_MODE_AUTO);
        let new_peer = test_peer(vip, 2, ChannelMode::CHANNEL_MODE_AUTO);
        let previous = HashMap::from([(vip, old_peer.clone())]);

        let plan = plan_peer_identity_update(&previous, &[new_peer.clone()]);

        assert!(plan.active_identities.contains(&new_peer.identity()));
        assert!(!plan.active_identities.contains(&old_peer.identity()));
        assert!(plan.reset_identities.contains(&old_peer.identity()));
        assert!(plan.rebound_vips.contains(&vip));
    }

    #[test]
    fn peer_identity_plan_clears_grace_cipher_for_relay_only_peer() {
        let vip = Ipv4Addr::new(10, 26, 0, 5);
        let peer = test_peer(vip, 3, ChannelMode::CHANNEL_MODE_RELAY);
        let previous = HashMap::from([(vip, peer.clone())]);

        let plan = plan_peer_identity_update(&previous, &[peer.clone()]);

        assert!(plan.active_identities.contains(&peer.identity()));
        assert!(plan.reset_identities.contains(&peer.identity()));
        assert!(!plan.rebound_vips.contains(&vip));
    }

    #[test]
    fn is_stale_epoch_accepts_zero_and_same_epoch() {
        assert!(!is_stale_epoch(0, 10));
        assert!(!is_stale_epoch(10, 10));
    }

    #[test]
    fn is_stale_epoch_rejects_older_epoch_without_wrap() {
        assert!(is_stale_epoch(83, 63));
        assert!(!is_stale_epoch(63, 83));
    }

    fn peer(vip: Ipv4Addr, seed: u8) -> PeerInfo {
        PeerInfo::new(
            vip,
            format!("peer-{seed}"),
            0,
            format!("peer-{seed}"),
            vec![seed],
            vec![seed + 1],
            ChannelMode::CHANNEL_MODE_AUTO,
            false,
            false,
            false,
        )
    }

    #[test]
    fn try_commit_device_list_state_rejects_stale_without_overwriting_state() {
        let existing_peer = peer(Ipv4Addr::new(10, 26, 0, 3), 1);
        let mut peer_table = crate::core::PeerTable::new(
            83,
            HashMap::from([(existing_peer.virtual_ip, existing_peer.clone())]),
        );
        let next_peer = peer(Ipv4Addr::new(10, 26, 0, 4), 3);

        let previous = try_commit_device_list_state(
            &mut peer_table,
            63,
            HashMap::from([(next_peer.virtual_ip, next_peer)]),
        );

        assert!(previous.is_none());
        assert_eq!(peer_table.epoch(), 83);
        assert_eq!(peer_table.len(), 1);
        assert_eq!(
            peer_table.get(&existing_peer.virtual_ip),
            Some(&existing_peer)
        );
    }

    #[test]
    fn try_commit_device_list_state_updates_epoch_and_returns_previous_peers() {
        let existing_peer = peer(Ipv4Addr::new(10, 26, 0, 3), 1);
        let next_peer = peer(Ipv4Addr::new(10, 26, 0, 4), 3);
        let mut peer_table = crate::core::PeerTable::new(
            63,
            HashMap::from([(existing_peer.virtual_ip, existing_peer.clone())]),
        );

        let previous = try_commit_device_list_state(
            &mut peer_table,
            83,
            HashMap::from([(next_peer.virtual_ip, next_peer.clone())]),
        )
        .expect("fresh epoch should commit");

        assert_eq!(previous.len(), 1);
        assert_eq!(
            previous.get(&existing_peer.virtual_ip),
            Some(&existing_peer)
        );
        assert_eq!(peer_table.epoch(), 83);
        assert_eq!(peer_table.len(), 1);
        assert_eq!(peer_table.get(&next_peer.virtual_ip), Some(&next_peer));
        assert_eq!(
            peer_table.vip_for_identity(&next_peer.identity()),
            Some(next_peer.virtual_ip)
        );
        assert_eq!(peer_table.vip_for_identity(&existing_peer.identity()), None);
    }

    #[derive(Clone)]
    pub(in crate::handle::recv_data) struct TestRegisterCallback {
        pub(in crate::handle::recv_data) allow_register: bool,
        pub(in crate::handle::recv_data) register_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl SdlCallback for TestRegisterCallback {
        fn register(&self, _info: RegisterInfo) -> bool {
            self.register_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.allow_register
        }
    }

    pub(in crate::handle::recv_data) fn build_test_handler(
        device_id: &str,
        device_pub_key: Vec<u8>,
        pin_dir: &std::path::Path,
        callback: TestRegisterCallback,
    ) -> ServerPacketHandler<TestRegisterCallback> {
        build_test_handler_with_callback(device_id, device_pub_key, pin_dir, callback)
    }

    pub(in crate::handle::recv_data) fn build_test_handler_with_callback<Call: SdlCallback>(
        device_id: &str,
        device_pub_key: Vec<u8>,
        pin_dir: &std::path::Path,
        callback: Call,
    ) -> ServerPacketHandler<Call> {
        use crate::core::runtime::{
            AuthRequestConfig, DnsSubsystem, ExitNodeLocalState, ExitNodeSubsystem, PeerSubsystem,
            PendingRequestTable, RuntimeConfig, SdlNodeState, PENDING_REQUEST_TTL_MS,
        };
        use crate::data_plane::gateway_session::GatewaySessions;
        use crate::data_plane::peer_crypto::PeerCryptoManager;
        use crate::data_plane::route_manager::RouteManager;
        use crate::data_plane::runtime::DataPlaneRuntime;
        use crate::data_plane::stats::DataPlaneStats;
        use crate::nat::punch_workers::PunchCoordinator;
        use crate::nat::NatTest;
        use crate::transport::http3_channel::Http3Channel;
        use crate::transport::udp_channel::UdpChannel;
        use crate::tun_device::TunSubsystem;
        use crate::util::{DebugWatch, StopManager};
        use ed25519_dalek::SigningKey;
        use parking_lot::RwLock;

        crate::ensure_rustls_crypto_provider();
        let stop_manager = StopManager::new(|| {});
        let config = crate::core::Config::with_defaults(
            device_id.to_string(),
            "sales.ms.net".to_string(),
            "https://127.0.0.1:4242/control".to_string(),
            None,
            None,
            None,
        )
        .unwrap();
        let current_device = Arc::new(AtomicCell::new(CurrentDeviceInfo::new0()));
        let auth_request = Arc::new(RwLock::new(AuthRequestConfig {
            user_id: None,
            group: None,
            ticket: None,
        }));
        let exit_node_state = Arc::new(RwLock::new(ExitNodeLocalState::default()));
        let runtime_config = Arc::new(RuntimeConfig {
            name: "test-node".to_string(),
            token: "sales.ms.net".to_string(),
            ip: None,
            device_id: device_id.to_string(),
            device_pub_key,
            server_addr: config.server_address_str.clone(),
            mtu: crate::protocol::DEFAULT_TUN_MTU,
            #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
            device_name: None,
        });
        let stats = DataPlaneStats::new(false);
        let udp_channel = UdpChannel::bind(&config, stats.clone()).unwrap();
        let nat_test = NatTest::new(
            vec![],
            config.local_interface.clone(),
            udp_channel.clone(),
            None,
            None,
            vec![udp_channel.local_udp_port().unwrap()],
            false,
            config.punch_model,
        );
        let debug_watch = DebugWatch::default();
        let trusted_time = Arc::new(
            crate::control::trusted_time::TrustedTimeState::load_from_path(
                pin_dir.join("trusted-time.json"),
            ),
        );
        let gateway_sessions = GatewaySessions::new_with_trusted_time(
            current_device.clone(),
            debug_watch.clone(),
            stats.clone(),
            trusted_time.clone(),
        );
        let peers = PeerSubsystem {
            table: Arc::new(RwLock::new(Default::default())),
            nat_info_map: Arc::new(RwLock::new(HashMap::new())),
            crypto: Arc::new(PeerCryptoManager::new_with_trusted_time(
                4,
                trusted_time.clone(),
            )),
            probe_tracker: Arc::new(crate::util::PeerProbeTracker::new(4)),
        };
        let negotiated_capabilities = Arc::new(RwLock::new(HashSet::new()));
        let gateway_grant_policy_rev = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let route_manager = RouteManager::new(&config, udp_channel.clone(), &peers);
        let control_session = crate::control::ControlSession::new(
            Http3Channel::new(config.server_address, &config.server_address_str).unwrap(),
            runtime_config.clone(),
            auth_request.clone(),
            exit_node_state.clone(),
            crate::control::SharedDataPlane {
                current_device: current_device.clone(),
                peer_crypto: peers.crypto.clone(),
                peer_table: peers.table.clone(),
                gateway_sessions: gateway_sessions.clone(),
                gateway_grant_policy_rev: gateway_grant_policy_rev.clone(),
                route_manager: route_manager.clone(),
            },
            stats.clone(),
            nat_test.clone(),
            negotiated_capabilities,
            trusted_time.clone(),
        );
        let signing_key = Arc::new(SigningKey::from_bytes(&[0x33u8; 32]));
        let runtime = Arc::new_cyclic(|weak_runtime| {
            let tun = TunSubsystem::new(
                stop_manager.clone(),
                weak_runtime.clone(),
                config.compressor,
            );
            SdlRuntime {
                config: runtime_config.clone(),
                state: SdlNodeState {
                    auth_request: auth_request.clone(),
                    peers: peers.clone(),
                    gateway_grant_policy_rev: gateway_grant_policy_rev.clone(),
                    dns: DnsSubsystem {
                        profile: Arc::new(RwLock::new(None)),
                        pending_queries: Arc::new(PendingRequestTable::new(
                            PENDING_REQUEST_TTL_MS,
                        )),
                        #[cfg(any(
                            target_os = "windows",
                            target_os = "linux",
                            target_os = "macos"
                        ))]
                        last_interface: Arc::new(Mutex::new(None)),
                        #[cfg(any(
                            target_os = "windows",
                            target_os = "linux",
                            target_os = "macos"
                        ))]
                        applied_interface: Arc::new(Mutex::new(None)),
                        #[cfg(any(
                            target_os = "windows",
                            target_os = "linux",
                            target_os = "macos"
                        ))]
                        applied_profile: Arc::new(Mutex::new(None)),
                    },
                    exit_node: ExitNodeSubsystem {
                        state: exit_node_state.clone(),
                        route: crate::core::ExitNodeRoute::new(),
                    },
                    auth_pending_block_applied: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    pending_rename_requests: Arc::new(PendingRequestTable::new(
                        PENDING_REQUEST_TTL_MS,
                    )),
                    current_device: current_device.clone(),
                    manifest_apply_lock: Arc::new(Mutex::new(())),
                    gateway_grant_lifecycle_lock: Arc::new(Mutex::new(())),
                    manifest_authority: Arc::new(RwLock::new(
                        crate::control::manifest_authority::ManifestAuthorityState::load_from_path(
                            pin_dir.join("manifest-authority-state.json"),
                        ),
                    )),
                    trusted_time: trusted_time.clone(),
                    peer_handshake: Arc::new(
                        crate::data_plane::peer_handshake::PeerHandshakeManager::new(signing_key),
                    ),
                    autonomous_punch: Arc::new(
                        crate::data_plane::autonomous_punch::AutonomousPunchManager::new(),
                    ),
                    manifest_sync: Arc::new(Mutex::new(
                        crate::control::manifest_sync::ManifestSyncCoordinator::new(),
                    )),
                    reachability: Arc::new(RwLock::new(
                        crate::core::reachability::PeerReachabilityTracker::new(),
                    )),
                    data_plane_stats: stats.clone(),
                    debug_watch: debug_watch.clone(),
                    tun,
                },
                data_plane: DataPlaneRuntime {
                    route_manager: route_manager.clone(),
                    udp_channel,
                    gateway_sessions,
                    punch_coordinator: PunchCoordinator::new(),
                },
                control_session,
                nat_test,
            }
        });
        ServerPacketHandler::new(runtime.clone(), runtime.state.tun.writer(), callback)
    }

    #[test]
    fn offline_cold_start_respects_register_callback_rejection() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-offline-cb-reject-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let inst = [0x55u8; 16];
        let now_ms = 1_750_000_000_000i64;
        let pub_key = vec![0x11u8; 32];
        let register_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handler = build_test_handler(
            "dev-self",
            pub_key.clone(),
            &dir,
            TestRegisterCallback {
                allow_register: false,
                register_calls: register_calls.clone(),
            },
        );
        handler
            .runtime
            .state
            .manifest_authority
            .write()
            .activate_for_instance("ctrl-test", &inst)
            .unwrap();

        let mut self_member = crate::proto::message::ManifestMember::new();
        self_member.device_id = "dev-self".into();
        self_member.device_pub_key = pub_key;
        self_member.virtual_ip = u32::from(Ipv4Addr::new(10, 26, 0, 2));
        self_member.name = "node-1".into();
        self_member.authorized_until_unix_ms = now_ms + 3600_000;

        let mut cfg = crate::proto::message::ManifestNetworkConfig::new();
        cfg.virtual_gateway = u32::from(Ipv4Addr::new(10, 26, 0, 1));
        cfg.virtual_netmask = u32::from(Ipv4Addr::new(255, 255, 255, 0));
        cfg.members.push(self_member);

        let mut manifest = crate::proto::message::NetworkManifest::new();
        manifest.issuer = "ctrl-test".into();
        manifest.network_key = "sales.ms.net".into();
        manifest.network_instance_id = inst.to_vec();
        manifest.revision = 1;
        manifest.issuance_seq = 1;
        manifest.issued_at_unix_ms = now_ms - 1_000;
        manifest.expires_at_unix_ms = now_ms + 3600_000;
        manifest.config_payload = cfg.write_to_bytes().unwrap();

        let staged = crate::control::manifest_shadow::StagedShadowManifest {
            manifest,
            config: cfg,
            wire: vec![1, 2, 3],
            signed_payload: vec![],
        };

        let started = handler.apply_offline_cold_start_staged(&staged, inst, now_ms);
        assert!(!started, "offline cold start must fail when register callback returns false");
        assert_eq!(register_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let cur = handler.runtime.state.current_device.load();
        assert_eq!(cur.status, ConnectStatus::Connecting);
        assert_eq!(cur.virtual_ip, Ipv4Addr::UNSPECIFIED);
        assert!(handler
            .runtime
            .data_plane
            .gateway_sessions
            .current_grant_snapshot()
            .is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn runtime_clock_rollback_evicts_established_offline_session_and_monotonic_deadline_holds() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-runtime-clock-rollback-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let t0_wall = 1_750_000_000_000i64;
        let t0_mono = std::time::Instant::now();
        let handler = build_test_handler(
            "dev-self",
            vec![0x11u8; 32],
            &dir,
            TestRegisterCallback {
                allow_register: true,
                register_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
        );
        let t0_cont = crate::control::trusted_time::ContinuousInstant::from_millis_for_test(10_000);
        assert!(handler
            .runtime
            .state
            .trusted_time
            .check_and_refresh_at(t0_wall, t0_cont));

        // Simulate an established offline session with a 60s hard deadline.
        let peer_id = crate::core::PeerIdentity::from_device_public_key(&[0x22u8; 32]);
        let cipher = crate::cipher::Cipher::new_key([0x5au8; 32]).unwrap();
        handler
            .runtime
            .state
            .peers
            .crypto
            .install_peer_session_cipher_with_deadline_at(
                peer_id.clone(),
                cipher,
                Some(t0_wall + 60_000),
                t0_wall,
                t0_mono,
            );
        crate::handle::change_status(
            &handler.runtime.state.current_device,
            ConnectStatus::Connected,
        );
        handler
            .runtime
            .control_session
            .mark_offline_cold_start_active();

        // Wall clock rolls back by 1 hour after 60s of monotonic elapsed time:
        // 1) Monotonic hard deadline rejects the session even before watchdog runs.
        let t1_mono = t0_mono + std::time::Duration::from_secs(60);
        let rolled_back_wall = t0_wall - 3_600_000;
        assert!(handler
            .runtime
            .state
            .peers
            .crypto
            .current_cipher_at(&peer_id, rolled_back_wall, t1_mono)
            .is_err());

        // 2) Continuous clock watchdog detects rollback -> clock-untrusted -> isolates data plane.
        let t1_cont = t0_cont.saturating_add(std::time::Duration::from_secs(60));
        assert!(!handler
            .runtime
            .state
            .trusted_time
            .check_and_refresh_at(rolled_back_wall, t1_cont));
        assert!(handler.runtime.state.trusted_time.is_clock_untrusted());
        handler.enforce_clock_untrusted_isolation();
        assert_eq!(
            handler.runtime.state.current_device.load().status,
            ConnectStatus::Connecting
        );
        assert!(handler
            .runtime
            .state
            .peers
            .crypto
            .current_cipher(&peer_id)
            .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupted_trusted_time_blocks_offline_cold_start_and_rejects_old_credentials() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-corrupt-tt-offline-reject-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let inst = [0x66u8; 16];
        let pub_key = vec![0x11u8; 32];
        let now_ms = crate::handle::now_time() as i64;

        // 1. Prior online session persisted authority pin, v2 gateway grant, and trusted-time floor.
        {
            let mut auth = crate::control::manifest_authority::ManifestAuthorityState::load_from_path(
                dir.join("manifest-authority-state.json"),
            );
            auth.activate_for_instance("ctrl-test", &inst).unwrap();

            let mut claims = crate::proto::message::GatewayTicketClaims::new();
            claims.issuer = "ctrl-test".into();
            claims.network_instance_id = inst.to_vec();
            claims.device_id = "dev-self".into();
            claims.virtual_ip = u32::from(Ipv4Addr::new(10, 26, 0, 2));
            claims.not_before_unix_ms = now_ms - 60_000;
            claims.expire_unix_ms = now_ms + 3_600_000;
            let mut signed = crate::proto::message::SignedGatewayTicket::new();
            signed.alg = "ed25519-gateway-ticket-v1".into();
            signed.claims = claims.write_to_bytes().unwrap();
            let mut grant = crate::proto::message::GatewayAccessGrant::new();
            grant.gateway_id = "gw-1".into();
            grant.ticket = signed.write_to_bytes().unwrap();
            grant.ticket_expire_unix_ms = now_ms + 3_600_000;
            auth.persist_v2_gateway_grants(
                "dev-self",
                Ipv4Addr::new(10, 26, 0, 2),
                &[grant],
                1,
                now_ms,
            );

            let tt = crate::control::trusted_time::TrustedTimeState::load_from_path(
                dir.join("trusted-time.json"),
            );
            // Suppose floor was advanced past an old credential's expiry window.
            tt.advance(now_ms + 7_200_000, true);
        }

        // 2. Corrupt trusted-time.json on disk before restart.
        crate::util::private_files::write_private(
            &dir.join("trusted-time.json"),
            b"{corrupted-trusted-time",
        )
        .unwrap();

        // 3. Restart -> offline cold start MUST fail closed and NEVER adopt old credentials,
        //    even though wall clock (now_ms) is > MIN_SANE_UNIX_MS and old grant appears unexpired.
        let register_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handler = build_test_handler(
            "dev-self",
            pub_key,
            &dir,
            TestRegisterCallback {
                allow_register: true,
                register_calls: register_calls.clone(),
            },
        );
        assert!(handler.runtime.state.trusted_time.is_persisted_state_corrupted());
        assert!(handler.runtime.state.trusted_time.is_clock_untrusted());
        assert!(
            !handler.try_offline_cold_start(),
            "corrupted trusted-time.json must block offline cold start"
        );
        assert_eq!(register_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        let cur = handler.runtime.state.current_device.load();
        assert_eq!(cur.status, ConnectStatus::Connecting);
        assert_eq!(cur.virtual_ip, Ipv4Addr::UNSPECIFIED);
        assert!(handler
            .runtime
            .data_plane
            .gateway_sessions
            .current_grant_snapshot()
            .is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejected_manifest_does_not_clear_corrupted_trusted_time_or_clock_untrusted() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-rejected-manifest-keeps-corrupt-tt-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let inst_a = [0x77u8; 16];
        let inst_b = [0x88u8; 16];
        let pub_key = vec![0x11u8; 32];
        let now_ms = crate::handle::now_time() as i64;

        // Pre-seed a pinned authority state at rev=5, seq=5 and a corrupted trusted-time.json.
        let pin = serde_json::json!({
            "version": 1,
            "issuer": "ctrl-test",
            "network_key": "sales.ms.net",
            "network_instance_id_hex": "77777777777777777777777777777777",
            "revision_floor": 5,
            "issuance_seq_floor": 5,
        });
        crate::util::private_files::write_private(
            &dir.join("manifest-authority-state.json"),
            &serde_json::to_vec(&pin).unwrap(),
        )
        .unwrap();
        crate::util::private_files::write_private(
            &dir.join("trusted-time.json"),
            b"{corrupted",
        )
        .unwrap();

        let handler = build_test_handler(
            "dev-self",
            pub_key,
            &dir,
            TestRegisterCallback {
                allow_register: true,
                register_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
        );
        // Simulate online Control connection so only manifest acceptance should guard recovery.
        handler.runtime.control_session.mark_control_online();
        assert!(handler.runtime.state.trusted_time.is_persisted_state_corrupted());
        assert!(handler.runtime.state.trusted_time.is_clock_untrusted());

        let mk_staged = |inst: [u8; 16], rev: u64, seq: u64, include_self: bool| {
            let mut cfg = crate::proto::message::ManifestNetworkConfig::new();
            cfg.virtual_gateway = u32::from(Ipv4Addr::new(10, 26, 0, 1));
            cfg.virtual_netmask = u32::from(Ipv4Addr::new(255, 255, 255, 0));
            if include_self {
                let mut m = crate::proto::message::ManifestMember::new();
                m.device_id = "dev-self".into();
                m.device_pub_key = vec![0x11u8; 32];
                m.virtual_ip = u32::from(Ipv4Addr::new(10, 26, 0, 2));
                m.name = "node-1".into();
                m.authorized_until_unix_ms = now_ms + 3_600_000;
                cfg.members.push(m);
            }
            let mut manifest = crate::proto::message::NetworkManifest::new();
            manifest.issuer = "ctrl-test".into();
            manifest.network_key = "sales.ms.net".into();
            manifest.network_instance_id = inst.to_vec();
            manifest.revision = rev;
            manifest.issuance_seq = seq;
            manifest.issued_at_unix_ms = now_ms;
            manifest.expires_at_unix_ms = now_ms + 3_600_000;
            manifest.config_payload = cfg.write_to_bytes().unwrap();
            crate::control::manifest_shadow::StagedShadowManifest {
                manifest,
                config: cfg,
                wire: vec![1, 2, 3],
                signed_payload: vec![],
            }
        };

        // 1. Wrong instance ID -> rejected; corrupted & clock_untrusted MUST stay true!
        let wrong_inst = mk_staged(inst_b, 6, 6, true);
        let res = handler.apply_authoritative_manifest(
            &wrong_inst,
            crate::control::manifest_shadow::ManifestEnvelopeSource::OnlineControl,
        );
        assert_eq!(
            res.outcome,
            crate::control::manifest_shadow::VerifiedManifestApplyOutcome::RetryableFailure
        );
        assert!(!res.trusted_time_reconciled);
        assert!(handler.runtime.state.trusted_time.is_persisted_state_corrupted());
        assert!(handler.runtime.state.trusted_time.is_clock_untrusted());

        // 2. Rolled-back version (rev=4 < floor 5) -> rejected; corrupted & clock_untrusted MUST stay true!
        let rolled_back = mk_staged(inst_a, 4, 4, true);
        let res = handler.apply_authoritative_manifest(
            &rolled_back,
            crate::control::manifest_shadow::ManifestEnvelopeSource::OnlineControl,
        );
        assert_eq!(
            res.outcome,
            crate::control::manifest_shadow::VerifiedManifestApplyOutcome::RetryableFailure
        );
        assert!(!res.trusted_time_reconciled);
        assert!(handler.runtime.state.trusted_time.is_persisted_state_corrupted());
        assert!(handler.runtime.state.trusted_time.is_clock_untrusted());

        // 3. Accepted online manifest for pinned instance above floor (rev=6, seq=6,
        //    here self-revoked with persisted floor) -> reconciles trusted-time!
        let accepted = mk_staged(inst_a, 6, 6, false);
        let res = handler.apply_authoritative_manifest(
            &accepted,
            crate::control::manifest_shadow::ManifestEnvelopeSource::OnlineControl,
        );
        assert_eq!(
            res.outcome,
            crate::control::manifest_shadow::VerifiedManifestApplyOutcome::BlockedByRevocation {
                floor_persisted: true
            }
        );
        assert!(res.trusted_time_reconciled);
        assert!(!handler.runtime.state.trusted_time.is_persisted_state_corrupted());
        assert!(!handler.runtime.state.trusted_time.is_clock_untrusted());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_catchup_manifest_cannot_clear_corrupted_trusted_time_even_when_control_online() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-peer-catchup-keeps-corrupt-tt-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let inst = [0x99u8; 16];
        let self_pub = vec![0x11u8; 32];
        let peer_pub = vec![0x22u8; 32];
        let now_ms = crate::handle::now_time() as i64;

        let pin = serde_json::json!({
            "version": 1,
            "issuer": "ctrl-test",
            "network_key": "sales.ms.net",
            "network_instance_id_hex": "99999999999999999999999999999999",
            "revision_floor": 5,
            "issuance_seq_floor": 5,
        });
        crate::util::private_files::write_private(
            &dir.join("manifest-authority-state.json"),
            &serde_json::to_vec(&pin).unwrap(),
        )
        .unwrap();
        crate::util::private_files::write_private(
            &dir.join("trusted-time.json"),
            b"{corrupted-trusted-time",
        )
        .unwrap();

        let handler = build_test_handler(
            "dev-self",
            self_pub.clone(),
            &dir,
            TestRegisterCallback {
                allow_register: true,
                register_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
        );
        // Pre-populate matching local VIP/mask/gw so system config sync does not need a real TUN.
        let mut dev = CurrentDeviceInfo::new0();
        dev.update(
            Ipv4Addr::new(10, 26, 0, 2),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(10, 26, 0, 1),
        );
        dev.virtual_ip = Ipv4Addr::new(10, 26, 0, 2);
        dev.virtual_netmask = Ipv4Addr::new(255, 255, 255, 0);
        dev.virtual_gateway = Ipv4Addr::new(10, 26, 0, 1);
        handler.runtime.state.current_device.store(dev);

        // Control IS concurrently online!
        handler.runtime.control_session.mark_control_online();
        assert!(handler.runtime.control_session.is_control_online());
        assert!(handler.runtime.state.trusted_time.is_persisted_state_corrupted());
        assert!(handler.runtime.state.trusted_time.is_clock_untrusted());

        let mut cfg = crate::proto::message::ManifestNetworkConfig::new();
        cfg.virtual_gateway = u32::from(Ipv4Addr::new(10, 26, 0, 1));
        cfg.virtual_netmask = u32::from(Ipv4Addr::new(255, 255, 255, 0));
        let mut self_m = crate::proto::message::ManifestMember::new();
        self_m.device_id = "dev-self".into();
        self_m.device_pub_key = self_pub;
        self_m.virtual_ip = u32::from(Ipv4Addr::new(10, 26, 0, 2));
        self_m.name = "node-1".into();
        self_m.authorized_until_unix_ms = now_ms + 3_600_000;
        let mut peer_m = crate::proto::message::ManifestMember::new();
        peer_m.device_id = "dev-peer".into();
        peer_m.device_pub_key = peer_pub;
        peer_m.virtual_ip = u32::from(Ipv4Addr::new(10, 26, 0, 3));
        peer_m.name = "node-2".into();
        peer_m.authorized_until_unix_ms = now_ms + 3_600_000;
        cfg.members.push(self_m);
        cfg.members.push(peer_m);

        let mut manifest = crate::proto::message::NetworkManifest::new();
        manifest.issuer = "ctrl-test".into();
        manifest.network_key = "sales.ms.net".into();
        manifest.network_instance_id = inst.to_vec();
        manifest.revision = 6;
        manifest.issuance_seq = 6;
        manifest.issued_at_unix_ms = now_ms;
        manifest.expires_at_unix_ms = now_ms + 3_600_000;
        manifest.config_payload = cfg.write_to_bytes().unwrap();

        let staged = crate::control::manifest_shadow::StagedShadowManifest {
            manifest,
            config: cfg,
            wire: vec![1, 2, 3],
            signed_payload: vec![],
        };

        // Valid, authorized manifest from PeerCatchup while Control is online:
        // manifest applies, but MUST NOT clear corrupted_persisted_state or clock_untrusted!
        let peer_res = handler.apply_authoritative_manifest(
            &staged,
            crate::control::manifest_shadow::ManifestEnvelopeSource::PeerCatchup,
        );
        assert_eq!(
            peer_res.outcome,
            crate::control::manifest_shadow::VerifiedManifestApplyOutcome::Applied
        );
        assert!(!peer_res.trusted_time_reconciled);
        assert!(handler.runtime.state.peers.contains(&Ipv4Addr::new(10, 26, 0, 3)));
        assert!(
            handler.runtime.state.trusted_time.is_persisted_state_corrupted(),
            "PeerCatchup manifest must NOT clear corrupted trusted-time even while Control is online"
        );
        assert!(
            handler.runtime.state.trusted_time.is_clock_untrusted(),
            "PeerCatchup manifest must NOT clear clock_untrusted even while Control is online"
        );

        // Once OnlineControl itself delivers/confirms the exact accepted manifest,
        // trusted-time reconciles cleanly.
        let ctrl_res = handler.apply_authoritative_manifest(
            &staged,
            crate::control::manifest_shadow::ManifestEnvelopeSource::OnlineControl,
        );
        assert_eq!(
            ctrl_res.outcome,
            crate::control::manifest_shadow::VerifiedManifestApplyOutcome::Applied
        );
        assert!(ctrl_res.trusted_time_reconciled);
        assert!(!handler.runtime.state.trusted_time.is_persisted_state_corrupted());
        assert!(!handler.runtime.state.trusted_time.is_clock_untrusted());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn online_reconcile_with_lagging_clock_keeps_blocking_until_clock_syncs_without_new_manifest() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-online-reconcile-lag-clock-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let inst = [0xabu8; 16];
        let self_pub = vec![0x11u8; 32];
        let peer_pub = vec![0x22u8; 32];
        let now_ms = crate::handle::now_time() as i64;
        // Persisted floor is 30 minutes ahead of current local wall clock (> 5m skew tolerance),
        // representing a local clock that rolled back / lags behind trusted time.
        let future_floor = now_ms + 30 * 60_000;

        let pin = serde_json::json!({
            "version": 1,
            "issuer": "ctrl-test",
            "network_key": "sales.ms.net",
            "network_instance_id_hex": "abababababababababababababababab",
            "revision_floor": 1,
            "issuance_seq_floor": 1,
        });
        crate::util::private_files::write_private(
            &dir.join("manifest-authority-state.json"),
            &serde_json::to_vec(&pin).unwrap(),
        )
        .unwrap();
        let tt_doc = serde_json::json!({
            "version": 1,
            "trusted_floor_unix_ms": future_floor,
        });
        crate::util::private_files::write_private(
            &dir.join("trusted-time.json"),
            &serde_json::to_vec(&tt_doc).unwrap(),
        )
        .unwrap();

        let handler = build_test_handler(
            "dev-self",
            self_pub.clone(),
            &dir,
            TestRegisterCallback {
                allow_register: true,
                register_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
        );
        let mut dev = CurrentDeviceInfo::new0();
        dev.update(
            Ipv4Addr::new(10, 26, 0, 2),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(10, 26, 0, 1),
        );
        dev.virtual_ip = Ipv4Addr::new(10, 26, 0, 2);
        dev.virtual_netmask = Ipv4Addr::new(255, 255, 255, 0);
        dev.virtual_gateway = Ipv4Addr::new(10, 26, 0, 1);
        handler.runtime.state.current_device.store(dev);
        handler.runtime.control_session.mark_control_online();

        // Lagging local clock fails check_and_refresh -> clock_untrusted = true.
        assert!(!handler.runtime.state.trusted_time.check_and_refresh(now_ms));
        assert!(handler.runtime.state.trusted_time.is_clock_untrusted());

        let mut cfg = crate::proto::message::ManifestNetworkConfig::new();
        cfg.virtual_gateway = u32::from(Ipv4Addr::new(10, 26, 0, 1));
        cfg.virtual_netmask = u32::from(Ipv4Addr::new(255, 255, 255, 0));
        let mut self_m = crate::proto::message::ManifestMember::new();
        self_m.device_id = "dev-self".into();
        self_m.device_pub_key = self_pub;
        self_m.virtual_ip = u32::from(Ipv4Addr::new(10, 26, 0, 2));
        self_m.name = "node-1".into();
        self_m.authorized_until_unix_ms = future_floor + 3_600_000;
        let mut peer_m = crate::proto::message::ManifestMember::new();
        peer_m.device_id = "dev-peer".into();
        peer_m.device_pub_key = peer_pub;
        peer_m.virtual_ip = u32::from(Ipv4Addr::new(10, 26, 0, 3));
        peer_m.name = "node-2".into();
        peer_m.authorized_until_unix_ms = future_floor + 3_600_000;
        cfg.members.push(self_m);
        cfg.members.push(peer_m);

        let mut manifest = crate::proto::message::NetworkManifest::new();
        manifest.issuer = "ctrl-test".into();
        manifest.network_key = "sales.ms.net".into();
        manifest.network_instance_id = inst.to_vec();
        manifest.revision = 2;
        manifest.issuance_seq = 2;
        manifest.issued_at_unix_ms = now_ms - 60_000;
        manifest.expires_at_unix_ms = future_floor + 3_600_000;
        manifest.config_payload = cfg.write_to_bytes().unwrap();

        let staged = crate::control::manifest_shadow::StagedShadowManifest {
            manifest,
            config: cfg,
            wire: vec![1, 2, 3],
            signed_payload: vec![],
        };

        // Online Control delivers valid rev=2 -> floor file reconciliation succeeds,
        // but local wall clock still lags behind future_floor (>5m), so clock_untrusted
        // MUST stay true and peer handshake initiation MUST remain blocked!
        let res = handler.apply_authoritative_manifest(
            &staged,
            crate::control::manifest_shadow::ManifestEnvelopeSource::OnlineControl,
        );
        assert_eq!(
            res.outcome,
            crate::control::manifest_shadow::VerifiedManifestApplyOutcome::Applied
        );
        assert!(res.trusted_time_reconciled);
        assert!(!handler.runtime.state.trusted_time.is_persisted_state_corrupted());
        assert!(
            handler.runtime.state.trusted_time.is_clock_untrusted(),
            "online reconcile must NOT clear clock_untrusted while local wall clock lags beyond tolerance"
        );
        // Peer handshake initiation must be blocked while clock_untrusted is true.
        let peer_vip = Ipv4Addr::new(10, 26, 0, 3);
        handler.runtime.initiate_peer_handshake(peer_vip, true);
        assert!(
            handler
                .runtime
                .state
                .peer_handshake
                .poll_retransmits(std::time::Instant::now() + std::time::Duration::from_secs(1))
                .is_empty(),
            "peer handshake must stay blocked while clock_untrusted is true"
        );

        // Local clock syncs up to future_floor (no restart, no new Manifest version):
        // clock_untrusted clears automatically and peer handshake is unblocked!
        assert!(handler
            .runtime
            .state
            .trusted_time
            .check_and_refresh(future_floor));
        assert!(!handler.runtime.state.trusted_time.is_clock_untrusted());
        handler.runtime.initiate_peer_handshake(peer_vip, true);
        assert!(
            !handler
                .runtime
                .state
                .peer_handshake
                .poll_retransmits(std::time::Instant::now() + std::time::Duration::from_secs(1))
                .is_empty(),
            "peer handshake must proceed automatically after clock sync without restart or new manifest"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_gateway_grants_blocks_stale_expired_reinstall_across_session_scheduler_and_persistence() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-stale-gw-reinstall-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);

        let issuer = "itest-stale-gw.ms.net";
        let inst_id = [0x44u8; 16];
        let inst_hex = "44444444444444444444444444444444";
        let self_pub = vec![0x11u8; 32];
        let pin = serde_json::json!({
            "version": 1,
            "enabled": true,
            "issuer": issuer,
            "network_key": "sales.ms.net",
            "network_instance_id_hex": inst_hex,
            "revision_floor": 1,
            "issuance_seq_floor": 1,
        });
        crate::util::private_files::write_private(
            &dir.join("manifest-authority-state.json"),
            &serde_json::to_vec(&pin).unwrap(),
        )
        .unwrap();

        let handler = build_test_handler(
            "dev-self",
            self_pub,
            &dir,
            TestRegisterCallback {
                allow_register: true,
                register_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
        );
        let vip = Ipv4Addr::new(10, 26, 0, 3);
        let now_ms = crate::handle::now_time() as i64;
        let gw1_exp = now_ms + 30_000;
        let gw2_exp = now_ms + 3_600_000;
        let ep1: std::net::SocketAddr = "127.0.0.1:29971".parse().unwrap();
        let ep2: std::net::SocketAddr = "127.0.0.1:29972".parse().unwrap();

        let make_v2_grant = |gw_id: &str, ep: std::net::SocketAddr, hard_exp: i64, rev: u64| {
            let mut claims = crate::proto::message::GatewayTicketClaims::new();
            claims.issuer = issuer.into();
            claims.network_instance_id = inst_id.to_vec();
            claims.device_id = "dev-self".into();
            claims.virtual_ip = u32::from(vip);
            claims.gateway_ids.push(gw_id.into());
            claims.expire_unix_ms = hard_exp;

            let mut signed = crate::proto::message::SignedGatewayTicket::new();
            signed.alg = "ed25519-gateway-ticket-v1".into();
            signed.key_id = "tkt-k1".into();
            signed.claims = claims.write_to_bytes().unwrap();
            signed.signature = vec![0x77u8; 64];

            let mut g = crate::proto::message::GatewayAccessGrant::new();
            g.gateway_id = gw_id.into();
            g.ticket = signed.write_to_bytes().unwrap();
            g.session_id = if gw_id == "gw-1" { 11 } else { 22 };
            g.policy_rev = rev;
            g.soft_refresh_after_unix_ms = hard_exp - 10_000;
            g.hard_expire_unix_ms = hard_exp;
            g.ticket_expire_unix_ms = hard_exp;
            g.lease_secs = 30;
            g.grace_secs = 60;
            let mut ch = crate::proto::message::GatewayChannel::new();
            ch.kind =
                protobuf::EnumOrUnknown::new(crate::proto::message::GatewayChannelKind::GATEWAY_CHANNEL_QUIC);
            ch.addr = format!("quic://{ep}");
            g.gateway_channel = protobuf::MessageField::some(ch);
            g
        };

        let has_ep = |ep: std::net::SocketAddr| {
            handler
                .runtime
                .data_plane
                .gateway_sessions
                .session_summaries()
                .iter()
                .any(|s| s.endpoint == Some(ep))
        };

        // 1. Install both gw-1 and gw-2 via real ServerPacketHandler::apply_gateway_grants.
        handler.apply_gateway_grants(
            &[
                make_v2_grant("gw-1", ep1, gw1_exp, 1),
                make_v2_grant("gw-2", ep2, gw2_exp, 1),
            ],
            None,
            1,
            vip,
        );
        assert!(has_ep(ep1));
        assert!(has_ep(ep2));
        assert_eq!(
            handler
                .runtime
                .control_session
                .control_sync_status_snapshot()
                .earliest_gateway_ticket_hard_expire_unix_ms,
            gw1_exp
        );

        // 2. Naturally expire gw-1 at gw1_exp (30s mono) while gw-2 (3600s) remains valid,
        // and retire gw-1 from real GatewaySessions.
        let events = handler
            .runtime
            .control_session
            .check_hard_deadlines_at(gw1_exp, 35_000);
        let expired_pairs: Vec<(String, i64)> = events
            .into_iter()
            .flat_map(|ev| match ev {
                crate::control::sync_scheduler::HardDeadlineEvent::GatewayTicketsExpired(v) => v,
                _ => Vec::new(),
            })
            .map(|e| (e.gateway_id, e.hard_expire_unix_ms))
            .collect();
        assert_eq!(expired_pairs, vec![("gw-1".to_string(), gw1_exp)]);
        assert_eq!(
            handler
                .runtime
                .data_plane
                .gateway_sessions
                .retire_expired_gateway_grants(&expired_pairs),
            1
        );
        assert!(!has_ep(ep1));
        assert!(has_ep(ep2));

        // 3. Re-deliver the EXACT same stale expired gw-1 alongside valid gw-2 (e.g. after wall rollback).
        // ALL THREE (GatewaySessions, ControlSyncScheduler, and disk persistence) MUST exclude stale gw-1!
        handler.apply_gateway_grants(
            &[
                make_v2_grant("gw-1", ep1, gw1_exp, 2),
                make_v2_grant("gw-2", ep2, gw2_exp, 2),
            ],
            None,
            2,
            vip,
        );
        assert!(
            !has_ep(ep1),
            "stale expired gw-1 must NOT be reinstalled into GatewaySessions"
        );
        assert!(has_ep(ep2));
        assert_eq!(
            handler
                .runtime
                .control_session
                .control_sync_status_snapshot()
                .earliest_gateway_ticket_hard_expire_unix_ms,
            gw2_exp
        );
        let persisted = handler
            .runtime
            .state
            .manifest_authority
            .read()
            .load_valid_v2_gateway_grants(&handler.runtime.config.device_id, vip, now_ms)
            .expect("valid gw-2 must remain persisted");
        let persisted_ids: Vec<String> = persisted.0.into_iter().map(|g| g.gateway_id).collect();
        assert_eq!(persisted_ids, vec!["gw-2".to_string()]);

        // 4. When ALL incoming grants are already retired as expired, GatewaySessions,
        // Scheduler, AND the persisted grants cache file on disk MUST all be cleared!
        handler.apply_gateway_grants(
            &[make_v2_grant("gw-1", ep1, gw1_exp, 3)],
            None,
            3,
            vip,
        );
        assert!(!has_ep(ep1));
        assert!(!has_ep(ep2));
        assert_eq!(
            handler
                .runtime
                .control_session
                .control_sync_status_snapshot()
                .earliest_gateway_ticket_hard_expire_unix_ms,
            0
        );
        assert!(
            handler
                .runtime
                .state
                .manifest_authority
                .read()
                .load_valid_v2_gateway_grants(&handler.runtime.config.device_id, vip, now_ms)
                .is_none(),
            "persisted v2 gateway grants cache must be removed when all incoming grants are expired"
        );
        assert!(
            !dir.join("gateway-grants.json").exists(),
            "gateway-grants.json file must be deleted on disk"
        );

        // 5. Delivering a genuinely renewed gw-1 with a strictly later expiry IS admitted everywhere.
        let gw1_renewed_exp = now_ms + 7_200_000;
        handler.apply_gateway_grants(
            &[
                make_v2_grant("gw-1", ep1, gw1_renewed_exp, 4),
                make_v2_grant("gw-2", ep2, gw2_exp, 4),
            ],
            None,
            4,
            vip,
        );
        assert!(has_ep(ep1));
        assert!(has_ep(ep2));
        let persisted_after = handler
            .runtime
            .state
            .manifest_authority
            .read()
            .load_valid_v2_gateway_grants(&handler.runtime.config.device_id, vip, now_ms)
            .expect("both renewed gw-1 and gw-2 must be persisted");
        assert_eq!(persisted_after.0.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn offline_cold_start_ignores_stale_persisted_gateway_grants_after_clock_recovery() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-offline-stale-grant-policy-rev-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let pub_key = vec![0x66u8; 32];
        let vip = Ipv4Addr::new(10, 26, 0, 2);
        let now_ms = crate::handle::now_time() as i64;
        let inst = [0x66u8; 16];
        let pin = serde_json::json!({
            "version": 1,
            "enabled": true,
            "issuer": "ctrl-test",
            "network_key": "sales.ms.net",
            "network_instance_id_hex": "66666666666666666666666666666666",
            "revision_floor": 1,
            "issuance_seq_floor": 1,
        });
        crate::util::private_files::write_private(
            &dir.join("manifest-authority-state.json"),
            &serde_json::to_vec(&pin).unwrap(),
        )
        .unwrap();

        let handler = build_test_handler(
            "dev-self",
            pub_key.clone(),
            &dir,
            TestRegisterCallback {
                allow_register: true,
                register_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
        );
        // Pre-populate matching local VIP/mask/gw so system config sync does not need a real TUN.
        let mut dev = CurrentDeviceInfo::new0();
        dev.update(
            vip,
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(10, 26, 0, 1),
        );
        dev.virtual_ip = vip;
        dev.virtual_netmask = Ipv4Addr::new(255, 255, 255, 0);
        dev.virtual_gateway = Ipv4Addr::new(10, 26, 0, 1);
        handler.runtime.state.current_device.store(dev);

        let make_v2_grant = |gw_id: &str, ep: std::net::SocketAddr, exp_ms: i64, policy_rev: u64| {
            let mut claims = crate::proto::message::GatewayTicketClaims::new();
            claims.issuer = "ctrl-test".into();
            claims.network_instance_id = inst.to_vec();
            claims.device_id = "dev-self".into();
            claims.virtual_ip = u32::from(vip);
            claims.gateway_ids.push(gw_id.into());
            claims.not_before_unix_ms = now_ms - 60_000;
            claims.expire_unix_ms = exp_ms;
            let mut signed = crate::proto::message::SignedGatewayTicket::new();
            signed.alg = "ed25519-gateway-ticket-v1".into();
            signed.key_id = "tkt-k1".into();
            signed.claims = claims.write_to_bytes().unwrap();
            signed.signature = vec![0x77u8; 64];
            let mut grant = crate::proto::message::GatewayAccessGrant::new();
            grant.gateway_id = gw_id.into();
            grant.ticket = signed.write_to_bytes().unwrap();
            grant.session_id = if gw_id == "gw-old" { 101 } else { 102 };
            grant.ticket_expire_unix_ms = exp_ms;
            grant.hard_expire_unix_ms = exp_ms;
            grant.soft_refresh_after_unix_ms = now_ms + 1_800_000;
            grant.lease_secs = 30;
            grant.grace_secs = 60;
            grant.policy_rev = policy_rev;
            let mut ch = crate::proto::message::GatewayChannel::new();
            ch.kind = protobuf::EnumOrUnknown::new(
                crate::proto::message::GatewayChannelKind::GATEWAY_CHANNEL_QUIC,
            );
            ch.addr = format!("quic://{ep}");
            grant.gateway_channel = protobuf::MessageField::some(ch);
            grant
        };

        let ep_old: std::net::SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let ep_new: std::net::SocketAddr = "127.0.0.1:41002".parse().unwrap();
        let exp_ms = now_ms + 3_600_000;
        let has_ep = |ep: std::net::SocketAddr| {
            handler
                .runtime
                .data_plane
                .gateway_sessions
                .session_summaries()
                .iter()
                .any(|s| s.endpoint == Some(ep))
        };

        let mut cfg = crate::proto::message::ManifestNetworkConfig::new();
        cfg.virtual_gateway = u32::from(Ipv4Addr::new(10, 26, 0, 1));
        cfg.virtual_netmask = u32::from(Ipv4Addr::new(255, 255, 255, 0));
        let mut self_m = crate::proto::message::ManifestMember::new();
        self_m.device_id = "dev-self".into();
        self_m.device_pub_key = pub_key;
        self_m.virtual_ip = u32::from(vip);
        self_m.name = "node-1".into();
        self_m.authorized_until_unix_ms = exp_ms;
        cfg.members.push(self_m);

        let mut manifest = crate::proto::message::NetworkManifest::new();
        manifest.issuer = "ctrl-test".into();
        manifest.network_key = "sales.ms.net".into();
        manifest.network_instance_id = inst.to_vec();
        manifest.revision = 1;
        manifest.issuance_seq = 1;
        manifest.issued_at_unix_ms = now_ms;
        manifest.expires_at_unix_ms = exp_ms;
        manifest.config_payload = cfg.write_to_bytes().unwrap();
        let staged = crate::control::manifest_shadow::StagedShadowManifest {
            manifest,
            config: cfg,
            wire: vec![1, 2, 3],
            signed_payload: vec![],
        };

        // 1. Apply policy_rev=1 (gw-old) and isolate for clock-untrusted:
        //    runtime sessions & scheduler are cleared, while disk cache is preserved.
        handler.apply_gateway_grants(&[make_v2_grant("gw-old", ep_old, exp_ms, 1)], None, 1, vip);
        assert!(has_ep(ep_old));
        handler.enforce_clock_untrusted_isolation();
        assert!(!has_ep(ep_old));
        assert_eq!(
            handler
                .runtime
                .control_session
                .control_sync_status_snapshot()
                .earliest_gateway_ticket_hard_expire_unix_ms,
            0
        );
        assert!(
            dir.join("gateway-grants.json").exists(),
            "clock-untrusted isolation must preserve persisted grants cache for offline recovery"
        );

        // 2. Offline recovery restores policy_rev=1 when no newer Control policy arrived.
        assert!(handler.apply_offline_cold_start_staged(&staged, inst, now_ms));
        assert!(has_ep(ep_old));
        assert_eq!(
            handler
                .runtime
                .state
                .gateway_grant_policy_rev
                .load(Ordering::Relaxed),
            1
        );

        // 3. Control delivers newer policy_rev=5 (gw-new), and suppose disk still had an
        //    older policy_rev=1 cache (e.g. raced or reverted on disk before recovery).
        //    Offline recovery MUST NOT let stale policy_rev=1 overwrite policy_rev=5!
        handler.apply_gateway_grants(&[make_v2_grant("gw-new", ep_new, exp_ms, 5)], None, 5, vip);
        assert!(!has_ep(ep_old));
        assert!(has_ep(ep_new));
        handler
            .runtime
            .state
            .manifest_authority
            .read()
            .persist_v2_gateway_grants(
                "dev-self",
                vip,
                &[make_v2_grant("gw-old", ep_old, exp_ms, 1)],
                1,
                now_ms,
            );
        assert!(handler.apply_offline_cold_start_staged(&staged, inst, now_ms));
        assert!(
            !has_ep(ep_old),
            "stale persisted policy_rev=1 must NOT overwrite runtime policy_rev=5"
        );
        assert!(has_ep(ep_new));
        assert_eq!(
            handler
                .runtime
                .state
                .gateway_grant_policy_rev
                .load(Ordering::Relaxed),
            5
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn authority_noise_only_mode_preserves_noise_ciphers_when_online_kx_pub_empty() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-noise-only-empty-online-kx-{}-{}",
            std::process::id(),
            crate::handle::now_time()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let self_pub = vec![0x11u8; 32];
        let peer_pub = vec![0x22u8; 32];
        let peer_vip = Ipv4Addr::new(10, 26, 0, 3);
        let pin = serde_json::json!({
            "version": 1,
            "enabled": true,
            "issuer": "ctrl-test",
            "network_key": "sales.ms.net",
            "network_instance_id_hex": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "revision_floor": 1,
            "issuance_seq_floor": 1,
        });
        crate::util::private_files::write_private(
            &dir.join("manifest-authority-state.json"),
            &serde_json::to_vec(&pin).unwrap(),
        )
        .unwrap();

        let handler = build_test_handler(
            "dev-self",
            self_pub,
            &dir,
            TestRegisterCallback {
                allow_register: true,
                register_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
        );
        handler.runtime.control_session.set_negotiated_capabilities(&[
            crate::control::manifest_shadow::MANIFEST_SHADOW_CAPABILITY.to_string(),
            crate::control::manifest_authority::MANIFEST_AUTHORITY_CAPABILITY.to_string(),
            crate::data_plane::peer_handshake::PEER_HANDSHAKE_NOISE_XX_CAPABILITY.to_string(),
            crate::data_plane::peer_handshake::NOISE_ONLY_PEER_CRYPTO_CAPABILITY.to_string(),
        ]);
        assert!(handler.runtime.state.manifest_authority.read().is_enabled());
        assert!(handler
            .runtime
            .control_session
            .peer_handshake_noise_xx_negotiated());

        // Install an established Phase 2 Noise_XX session cipher with hard deadline for peer_pub.
        let peer_id = crate::core::PeerIdentity::from_device_public_key(&peer_pub);
        let noise_key = [0x99u8; 32];
        let noise_cipher = crate::cipher::Cipher::new_key(noise_key).unwrap();
        let now_ms = crate::handle::now_time() as i64;
        let hard_deadline = now_ms + 3_600_000;
        handler
            .runtime
            .state
            .peers
            .crypto
            .install_peer_session_cipher_with_deadline(peer_id, noise_cipher, Some(hard_deadline));
        assert!(handler
            .runtime
            .state
            .peers
            .crypto
            .current_cipher(&peer_id)
            .is_ok());

        // Deliver a DeviceListUpdate with EMPTY `online_kx_pub` (as Phase 5 ModernOnly Control does).
        let peer_info = PeerInfo::new(
            peer_vip,
            "peer-1".to_string(),
            0, // Online
            "dev-peer".to_string(),
            peer_pub,
            Vec::new(), // empty online_kx_pub!
            ChannelMode::CHANNEL_MODE_AUTO,
            false,
            false,
            false,
        );
        handler.set_device_info_list(DeviceListUpdate {
            previous_peers: HashMap::new(),
            ip_list: vec![peer_info],
        });

        // The active Noise_XX cipher MUST remain installed and functional (NOT rotated into previous_ciphers)!
        let retained_cipher = handler
            .runtime
            .state
            .peers
            .crypto
            .current_cipher(&peer_id)
            .expect("Noise_XX current cipher must be preserved when online_kx_pub is empty");
        assert!(
            handler
                .runtime
                .state
                .peers
                .crypto
                .current_cipher_at(&peer_id, hard_deadline - 1_000, std::time::Instant::now())
                .is_ok(),
            "Noise_XX cipher hard deadline must remain valid"
        );
        assert!(
            handler
                .runtime
                .state
                .peers
                .crypto
                .current_cipher_at(&peer_id, hard_deadline + 1_000, std::time::Instant::now())
                .is_err(),
            "Noise_XX cipher hard deadline must remain enforced"
        );
        let _ = retained_cipher;

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mixed_fleet_preserves_noise_xx_and_derives_legacy_cipher_for_non_noise_peer() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-mixed-peer-crypto-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let self_pub = vec![0x11u8; 32];
        let noise_peer_pub = vec![0x22u8; 32];
        let legacy_peer_pub = vec![0x33u8; 32];
        let pin = serde_json::json!({
            "version": 1,
            "enabled": true,
            "issuer": "ctrl-test",
            "network_key": "sales.ms.net",
            "network_instance_id_hex": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "revision_floor": 1,
            "issuance_seq_floor": 1,
        });
        crate::util::private_files::write_private(
            &dir.join("manifest-authority-state.json"),
            &serde_json::to_vec(&pin).unwrap(),
        )
        .unwrap();

        let handler = build_test_handler(
            "dev-self",
            self_pub,
            &dir,
            TestRegisterCallback {
                allow_register: true,
                register_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
        );
        handler.runtime.state.peers.crypto.ensure_online_session_key();
        handler.runtime.control_session.set_negotiated_capabilities(&[
            crate::control::manifest_shadow::MANIFEST_SHADOW_CAPABILITY.to_string(),
            crate::control::manifest_authority::MANIFEST_AUTHORITY_CAPABILITY.to_string(),
            crate::data_plane::peer_handshake::PEER_HANDSHAKE_NOISE_XX_CAPABILITY.to_string(),
            crate::data_plane::peer_handshake::NOISE_ONLY_PEER_CRYPTO_CAPABILITY.to_string(),
        ]);

        let noise_peer_id = crate::core::PeerIdentity::from_device_public_key(&noise_peer_pub);
        let legacy_peer_id = crate::core::PeerIdentity::from_device_public_key(&legacy_peer_pub);
        let noise_peer_kx = crate::util::OnlineSessionKeyMaterial::generate()
            .public_key()
            .to_vec();
        let legacy_peer_kx = crate::util::OnlineSessionKeyMaterial::generate()
            .public_key()
            .to_vec();

        // Install established Noise_XX cipher with hard deadline for peer A.
        let now_ms = crate::handle::now_time() as i64;
        let hard_deadline = now_ms + 3_600_000;
        let noise_cipher = crate::cipher::Cipher::new_key([0xAAu8; 32]).unwrap();
        handler
            .runtime
            .state
            .peers
            .crypto
            .install_peer_session_cipher_with_deadline(
                noise_peer_id,
                noise_cipher,
                Some(hard_deadline),
            );

        let peer_a = PeerInfo::new(
            Ipv4Addr::new(10, 26, 0, 10),
            "noise-peer".to_string(),
            0,
            "dev-noise".to_string(),
            noise_peer_pub,
            noise_peer_kx,
            ChannelMode::CHANNEL_MODE_AUTO,
            false,
            false,
            false,
        );
        let peer_b = PeerInfo::new(
            Ipv4Addr::new(10, 26, 0, 7),
            "legacy-peer".to_string(),
            0,
            "dev-legacy".to_string(),
            legacy_peer_pub,
            legacy_peer_kx,
            ChannelMode::CHANNEL_MODE_AUTO,
            false,
            false,
            false,
        );

        handler.set_device_info_list(DeviceListUpdate {
            previous_peers: HashMap::new(),
            ip_list: vec![peer_a, peer_b],
        });

        // 1. Legacy peer B MUST have a derived session cipher so 0.11.x <-> 0.9.x stays connected.
        assert!(
            handler
                .runtime
                .state
                .peers
                .crypto
                .current_cipher(&legacy_peer_id)
                .is_ok(),
            "legacy peer with non-empty online_kx_pub must receive derived cipher"
        );
        // 2. Noise_XX peer A MUST keep its Noise_XX cipher & hard deadline untouched (NOT overwritten by legacy kx).
        assert!(
            handler
                .runtime
                .state
                .peers
                .crypto
                .current_cipher_at(&noise_peer_id, hard_deadline - 1_000, std::time::Instant::now())
                .is_ok(),
            "Noise_XX peer cipher must remain valid before hard deadline"
        );
        assert!(
            handler
                .runtime
                .state
                .peers
                .crypto
                .current_cipher_at(&noise_peer_id, hard_deadline + 1_000, std::time::Instant::now())
                .is_err(),
            "Noise_XX peer cipher hard deadline must not be overwritten by legacy derivation"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_device_info_list_clears_reachability_on_vip_rebind_and_removal_only() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-011-reachability-rebind-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let self_pub = vec![0x11u8; 32];
        let handler = build_test_handler(
            "dev-self",
            self_pub,
            &dir,
            TestRegisterCallback {
                allow_register: true,
                register_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
        );

        let vip_rebound = Ipv4Addr::new(10, 26, 0, 4);
        let vip_relay_toggle = Ipv4Addr::new(10, 26, 0, 5);
        let vip_removed = Ipv4Addr::new(10, 26, 0, 6);

        let peer_a_old = test_peer(vip_rebound, 1, ChannelMode::CHANNEL_MODE_AUTO);
        let peer_a_new = test_peer(vip_rebound, 2, ChannelMode::CHANNEL_MODE_AUTO);
        let peer_b_auto = test_peer(vip_relay_toggle, 3, ChannelMode::CHANNEL_MODE_AUTO);
        let peer_b_relay = test_peer(vip_relay_toggle, 3, ChannelMode::CHANNEL_MODE_RELAY);
        let peer_c = test_peer(vip_removed, 4, ChannelMode::CHANNEL_MODE_AUTO);

        let t0 = crate::control::trusted_time::ContinuousInstant::from_millis_for_test(100_000);
        {
            let mut reachability = handler.runtime.state.reachability.write();
            reachability.record_authenticated_rx(vip_rebound, t0);
            reachability.record_authenticated_rx(vip_relay_toggle, t0);
            reachability.record_authenticated_rx(vip_removed, t0);
        }

        let previous_peers = HashMap::from([
            (vip_rebound, peer_a_old),
            (vip_relay_toggle, peer_b_auto),
            (vip_removed, peer_c),
        ]);
        handler.set_device_info_list(DeviceListUpdate {
            previous_peers,
            ip_list: vec![peer_a_new, peer_b_relay],
        });

        let reachability = handler.runtime.state.reachability.read();
        let rebound_snap = reachability.snapshot(
            vip_rebound,
            crate::data_plane::use_channel_type::UseChannelType::Auto,
            false,
            t0,
        );
        assert_eq!(
            rebound_snap.status,
            crate::core::reachability::PeerReachabilityStatus::Unknown
        );
        assert_eq!(
            rebound_snap.last_seen_age, None,
            "rebound VIP must not inherit previous device's Last Seen"
        );

        let relay_snap = reachability.snapshot(
            vip_relay_toggle,
            crate::data_plane::use_channel_type::UseChannelType::Auto,
            false,
            t0,
        );
        assert_eq!(
            relay_snap.status,
            crate::core::reachability::PeerReachabilityStatus::Online
        );
        assert_eq!(
            relay_snap.last_seen_age,
            Some(std::time::Duration::ZERO),
            "same identity toggling relay mode must preserve Last Seen"
        );

        let removed_snap = reachability.snapshot(
            vip_removed,
            crate::data_plane::use_channel_type::UseChannelType::Auto,
            false,
            t0,
        );
        assert_eq!(
            removed_snap.status,
            crate::core::reachability::PeerReachabilityStatus::Unknown
        );
        assert_eq!(removed_snap.last_seen_age, None);

        drop(reachability);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

pub(super) fn plan_peer_identity_update(
    previous_peers: &HashMap<Ipv4Addr, PeerInfo>,
    ip_list: &[PeerInfo],
) -> PeerIdentityPlan {
    let active_identities: HashSet<_> = ip_list.iter().map(PeerInfo::identity).collect();
    let current_by_vip: HashMap<Ipv4Addr, &PeerInfo> = ip_list
        .iter()
        .map(|peer| (peer.virtual_ip, peer))
        .collect();
    let mut reset_identities = HashSet::new();
    let mut rebound_vips = HashSet::new();
    for (vip, previous_peer) in previous_peers {
        if let Some(next_peer) = current_by_vip.get(vip) {
            let previous_identity = previous_peer.identity();
            let next_identity = next_peer.identity();
            if previous_identity != next_identity {
                reset_identities.insert(previous_identity);
                rebound_vips.insert(*vip);
            } else if previous_peer.device_id != next_peer.device_id {
                rebound_vips.insert(*vip);
            }
        }
    }
    for peer in ip_list {
        if peer.preferred_channel_mode == crate::proto::message::ChannelMode::CHANNEL_MODE_RELAY {
            reset_identities.insert(peer.identity());
        }
    }
    PeerIdentityPlan {
        active_identities,
        reset_identities,
        rebound_vips,
    }
}
