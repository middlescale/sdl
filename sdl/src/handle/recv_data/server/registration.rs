use super::gateway::{has_gateway_grants, observed_udp_port_from_registration};
use super::*;
impl<Call: SdlCallback> ServerPacketHandler<Call> {
    pub(super) fn handle_registration_response(
        &self,
        current_device: &CurrentDeviceInfo,
        net_packet: NetPacket<&mut [u8]>,
        endpoint: TransportEndpoint,
    ) -> anyhow::Result<()> {
        let response = RegistrationResponse::parse_from_bytes(net_packet.payload())
            .map_err(|e| io::Error::other(format!("RegistrationResponse {:?}", e)))?;
        if response.error_code != 0 {
            if !self
                .runtime
                .control_session
                .accept_registration_error_response()
            {
                log::warn!(
                    "ignoring stale RegistrationResponse error because a newer handshake is already awaiting response: code={}, reason={}",
                    response.error_code,
                    response.error_message
                );
                return Ok(());
            }
            self.runtime
                .control_session
                .discard_control_response_time(
                    crate::control::session::ControlClockSampleKind::Registration,
                );
            let reason = if response.error_message.is_empty() {
                "registration rejected by control".to_string()
            } else {
                response.error_message.clone()
            };
            let hs_seq = self.runtime.control_session.current_handshake_seq();
            let nonce_prefix = self
                .runtime
                .control_session
                .current_registration_nonce_prefix();
            if self.runtime.control_session.is_control_online()
                && reason
                    .to_ascii_lowercase()
                    .contains("invalid registration signature")
            {
                log::warn!(
                    "ignoring stale registration signature rejection after control session already came online: handshake_seq={}, nonce_prefix={}, code={}, reason={}",
                    hs_seq,
                    nonce_prefix,
                    response.error_code,
                    reason
                );
                return Ok(());
            }
            let error_reason = response.error_reason.enum_value_or_default();
            let upgrade_required =
                registration_error_is_upgrade_required(response.error_code, error_reason, &reason);
            let error_type = if upgrade_required {
                self.runtime
                    .control_session
                    .record_upgrade_required(reason.clone());
                ErrorType::UpgradeRequired
            } else if registration_error_is_auth_pending(error_reason, &reason) {
                ErrorType::AuthPending
            } else {
                // Keep fixed-IP conflicts visible without stopping the runtime
                // as the legacy IpAlreadyExists error packet does.
                ErrorType::RegistrationRejected
            };
            if !upgrade_required {
                self.runtime.control_session.record_reconnect_failure();
            }
            log::warn!(
                "注册被拒绝: handshake_seq={}, nonce_prefix={}, code={}, reason={}",
                hs_seq,
                nonce_prefix,
                response.error_code,
                reason
            );
            self.callback.error(ErrorInfo::new_msg(
                error_type,
                registration_rejection_message(
                    self.runtime.config.ip,
                    response.error_code,
                    &reason,
                ),
            ));
            if upgrade_required {
                log::error!(
                    "registration rejected: client upgrade required (code={}, reason={}); entering long reconnect backoff",
                    response.error_code,
                    reason
                );
                return Ok(());
            }
            if should_retry_registration_with_fresh_handshake(
                response.error_code,
                error_reason,
                &reason,
            ) {
                match self
                    .runtime
                    .control_session
                    .try_send_registration_reject_recovery_handshake()
                {
                    Ok(true) => {
                        log::warn!(
                                    "registration rejected due to stale/missing handshake state, requesting fresh handshake before retry: code={}, route={:?}, reason={}",
                                    response.error_code,
                                    endpoint,
                                    reason
                                );
                    }
                    Ok(false) => {
                        log::debug!(
                                    "registration reject recovery handshake suppressed by cooldown: code={}, route={:?}, reason={}",
                                    response.error_code,
                                    endpoint,
                                    reason
                                );
                    }
                    Err(err) => {
                        log::warn!(
                            "fresh handshake request after registration reject failed: {:?}",
                            err
                        );
                    }
                }
            }
            return Ok(());
        }
        let Some(_registration_apply_guard) = self
            .runtime
            .control_session
            .try_enter_applying_registration()
        else {
            log::warn!(
                "ignoring stale RegistrationResponse because a newer handshake is already awaiting response or another registration is applying"
            );
            return Ok(());
        };
        let virtual_ip = Ipv4Addr::from(response.virtual_ip);
        let virtual_netmask = Ipv4Addr::from(response.virtual_netmask);
        let virtual_gateway = Ipv4Addr::from(response.virtual_gateway);
        self.runtime
            .control_session
            .observe_control_response_time(
                crate::control::session::ControlClockSampleKind::Registration,
                response.server_time_unix_ms,
            );
        let register_info = RegisterInfo::new(virtual_ip, virtual_netmask, virtual_gateway);
        let hs_seq = self.runtime.control_session.current_handshake_seq();
        let nonce_prefix = self
            .runtime
            .control_session
            .current_registration_nonce_prefix();
        log::info!(
            "注册成功: handshake_seq={}, nonce_prefix={}, {:?}",
            hs_seq,
            nonce_prefix,
            register_info
        );
        self.runtime.control_session.clear_upgrade_required();
        let shadow_observation = self.runtime.control_session.shadow_enabled().then(|| {
            let dns_profile = response.dns_profile.as_ref().map(|profile| DnsProfile {
                servers: profile.servers.clone(),
                match_domains: profile.match_domains.clone(),
                peer_name_domain: profile.peer_name_domain.clone(),
            });
            crate::control::manifest_shadow::LegacyObservation {
                self_device_id: self.runtime.config.device_id.clone(),
                virtual_ip,
                virtual_gateway,
                virtual_netmask,
                dns_profile,
                check_network_fields: true,
                peers: response.device_info_list.clone(),
                hint: response.manifest_shadow_hint.as_ref().cloned(),
            }
        });
        let _device_list_update_guard = self.device_list_update_lock.lock();
        if self.runtime.control_session.manifest_authority_negotiated() {
            let hint_auth = response
                .manifest_shadow_hint
                .as_ref()
                .map(|h| h.authority_enabled)
                .unwrap_or(false);
            if response.manifest_authority_enabled || hint_auth {
                let issuer = if !response.manifest_issuer.is_empty() {
                    response.manifest_issuer.as_str()
                } else {
                    response
                        .manifest_shadow_hint
                        .as_ref()
                        .map(|h| h.issuer.as_str())
                        .unwrap_or("")
                };
                let inst_id = if !response.network_instance_id.is_empty() {
                    response.network_instance_id.as_slice()
                } else {
                    response
                        .manifest_shadow_hint
                        .as_ref()
                        .map(|h| h.network_instance_id.as_slice())
                        .unwrap_or(&[])
                };
                if let Err(err) = self
                    .runtime
                    .state
                    .manifest_authority
                    .write()
                    .activate_for_instance(issuer, inst_id)
                {
                    self.runtime.control_session.clear_in_flight_handshake();
                    log::error!("manifest authority activation rejected: {err}");
                    return Ok(());
                }
            }
        }
        let recovering_from_auth_pending =
            self.runtime.reset_peer_epoch_for_auth_pending_recovery();
        if !self.runtime.control_session.is_control_online() {
            // A fresh RegistrationResponse on a newly established Control session
            // (e.g. waking from Dormant after Control restarted with epoch=1) is
            // always authoritative; reset any pre-disconnect in-memory epoch so
            // it is never dropped as "stale".
            self.runtime.state.peers.reset_epoch();
        }
        let Some(device_list_update) =
            self.prepare_device_list_update(response.device_info_list.clone(), response.epoch as _)
        else {
            self.runtime.control_session.clear_in_flight_handshake();
            self.callback.clear_registration_error();
            log::info!(
                "ignore stale device list in duplicate registration response: virtual_ip={}, epoch={}",
                virtual_ip,
                response.epoch
            );
            return Ok(());
        };
        self.apply_gateway_grants(
            &response.gateway_access_grants,
            response.gateway_access_grant.as_ref(),
            response.gateway_policy_rev,
            virtual_ip,
        );
        let dns_profile = response.dns_profile.as_ref().map(|profile| DnsProfile {
            servers: profile.servers.clone(),
            match_domains: profile.match_domains.clone(),
            peer_name_domain: profile.peer_name_domain.clone(),
        });
        if self.callback.register(register_info) {
            let public_ip = response.public_ip.into();
            let public_port = response.public_port as u16;
            let observed_udp_port =
                observed_udp_port_from_registration(endpoint.protocol, public_port);
            // For QUIC/TCP control, the observed remote port belongs to the control-plane
            // connection, not the data-plane UDP socket used for punching.
            self.runtime
                .nat_test
                .update_addr(public_ip, observed_udp_port);
            let old = current_device;
            let dns_changed = self.runtime.state.dns.replace_profile(dns_profile);
            let vip_changed = old.virtual_ip != virtual_ip
                || old.virtual_gateway != virtual_gateway
                || old.virtual_netmask != virtual_netmask;
            let mut cur = *current_device;
            loop {
                let mut new_current_device = cur;
                new_current_device.update(virtual_ip, virtual_netmask, virtual_gateway);
                new_current_device.virtual_ip = virtual_ip;
                new_current_device.virtual_netmask = virtual_netmask;
                new_current_device.virtual_gateway = virtual_gateway;
                new_current_device.status = ConnectStatus::Connected;
                if let Err(c) = self
                    .runtime
                    .state
                    .current_device
                    .compare_exchange(cur, new_current_device)
                {
                    cur = c;
                } else {
                    break;
                }
            }
            let was_control_offline = !self.runtime.control_session.is_control_online();
            self.runtime.control_session.mark_control_online();
            self.runtime
                .data_plane
                .gateway_sessions
                .trigger_connect_now();

            if vip_changed || dns_changed {
                if old.virtual_ip != Ipv4Addr::UNSPECIFIED {
                    log::info!("ip发生变化,old:{:?},response={:?}", old, response);
                }
                if let Err(e) = self.runtime.sync_tun_with_current_device(&self.callback) {
                    log::error!("{:?}", e);
                    self.callback.error(ErrorInfo::new_msg(
                        ErrorType::FailedToCreateDevice,
                        format!("{:?}", e),
                    ));
                }
            } else if was_control_offline {
                self.runtime.force_apply_dns_profile(&self.callback);
            }
            self.set_device_info_list(device_list_update);
            let (punch_cancels, cancelled_workers) = self
                .runtime
                .state
                .autonomous_punch
                .apply_control_schedule(
                    true,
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
            if recovering_from_auth_pending {
                self.runtime.finish_auth_pending_recovery();
            }
            if vip_changed {
                // apply_gateway_grants() may have kicked the gateway session while
                // current_device still held the old/unspecified VIP; trigger again
                // only when the virtual addressing actually changed so wake/reconnect
                // paths use the committed VIP without adding an extra round for
                // unchanged registrations.
                self.runtime
                    .data_plane
                    .gateway_sessions
                    .trigger_connect_now();
            }
            if !response.ondemand_control_effective {
                self.runtime
                    .control_session
                    .request_punch_status_report_with_nat_ready(if was_control_offline {
                        crate::proto::message::PunchTriggerReason::PunchTriggerReconnectRecovery
                    } else {
                        crate::proto::message::PunchTriggerReason::PunchTriggerStatusUpdate
                    });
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
                let mut sync_guard = self.runtime.state.manifest_sync.lock();
                sync_guard.on_authoritative_policy_epoch(response.sync_policy_epoch);
                if let Some(hint) = response.manifest_shadow_hint.as_ref() {
                    if let Ok(inst_id) = <[u8; 16]>::try_from(hint.network_instance_id.as_slice()) {
                        sync_guard.set_scope(&hint.issuer, inst_id);
                        sync_guard.on_control_sync_completed(
                            hint.revision,
                            hint.issuance_seq,
                            response.sync_policy_epoch,
                            std::time::Instant::now(),
                        );
                    }
                }
            }
            let manifest_advanced = response.manifest_shadow_hint.as_ref().is_some_and(|h| {
                let (cur_rev, cur_seq) = self.runtime.state.manifest_sync.lock().local_version();
                (h.revision, h.issuance_seq) > (cur_rev, cur_seq)
            });
            self.runtime
                .control_session
                .on_checkin_completed(manifest_advanced);
            if should_refresh_gateway_grant_after_registration(
                was_control_offline,
                has_gateway_grants(
                    &response.gateway_access_grants,
                    response.gateway_access_grant.as_ref(),
                ),
            ) {
                match self
                    .runtime
                    .control_session
                    .send_refresh_gateway_grant_request(
                        &self.runtime.data_plane.gateway_sessions,
                        false,
                    ) {
                    Ok(_) => {
                        log::info!(
                                    "registration recovered from offline without gateway grant, requested dedicated gateway grant refresh"
                                );
                    }
                    Err(e) => {
                        log::warn!(
                                    "registration recovered from offline but gateway grant refresh failed: {:?}",
                                    e
                                );
                    }
                }
            }
            if was_control_offline {
                self.callback.success();
            }
            drop(_device_list_update_guard);
            if let Some(obs) = shadow_observation {
                self.runtime.control_session.observe_shadow_legacy(obs);
            }
        } else {
            self.runtime.control_session.clear_in_flight_handshake();
        }
        Ok(())
    }
}

pub(super) fn should_refresh_gateway_grant_after_registration(
    was_offline: bool,
    registration_has_gateway_grant: bool,
) -> bool {
    was_offline && !registration_has_gateway_grant
}

pub(super) fn registration_error_is_upgrade_required(
    error_code: u32,
    error_reason: RegistrationErrorReason,
    reason: &str,
) -> bool {
    if error_code == 426 {
        return true;
    }
    if error_reason
        != RegistrationErrorReason::REGISTRATION_ERROR_REASON_MISSING_HANDSHAKE_CAPABILITY
    {
        return false;
    }
    let lowered = reason.trim().to_ascii_lowercase();
    lowered.contains("upgrade required") || lowered.contains("missing required capabilities")
}

pub(super) fn should_retry_registration_with_fresh_handshake(
    error_code: u32,
    error_reason: RegistrationErrorReason,
    reason: &str,
) -> bool {
    if registration_error_is_upgrade_required(error_code, error_reason, reason) {
        return false;
    }
    if error_reason
        == RegistrationErrorReason::REGISTRATION_ERROR_REASON_MISSING_HANDSHAKE_CAPABILITY
    {
        return true;
    }
    if error_code == 0 {
        return false;
    }
    reason
        .trim()
        .to_ascii_lowercase()
        .contains("missing required handshake capability")
}

fn registration_rejection_message(fixed_ip: Option<Ipv4Addr>, code: u32, reason: &str) -> String {
    // Older Control versions report this conflict as a generic rejection.
    if let Some(ip) =
        fixed_ip.filter(|ip| reason.trim() == format!("virtual ip {ip} already in use"))
    {
        return format!("registration rejected: code={code}, fixed virtual IP {ip} is already in use; change or remove the configured IP");
    }
    format!("registration rejected: code={code}, reason={reason}")
}

pub(super) fn registration_error_is_auth_pending(
    error_reason: RegistrationErrorReason,
    reason: &str,
) -> bool {
    if error_reason == RegistrationErrorReason::REGISTRATION_ERROR_REASON_NOT_AUTHED {
        return true;
    }
    let reason = reason.trim().to_ascii_lowercase();
    reason.contains("auth check failed")
        || reason.contains("not_auth")
        || reason.contains("auth_expired")
        || reason.contains("reauth_required")
        || reason.contains("device_key_mismatch")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_ip_conflict_has_an_actionable_status_message() {
        let ip = Ipv4Addr::new(10, 26, 0, 7);
        let reason = "virtual ip 10.26.0.7 already in use";
        assert!(registration_rejection_message(Some(ip), 1999, reason)
            .contains("fixed virtual IP 10.26.0.7 is already in use"));
        assert_eq!(
            registration_rejection_message(None, 1999, reason),
            "registration rejected: code=1999, reason=virtual ip 10.26.0.7 already in use"
        );
    }

    #[test]
    fn refresh_gateway_grant_after_registration_only_for_offline_recovery_without_grant() {
        assert!(should_refresh_gateway_grant_after_registration(true, false));
        assert!(!should_refresh_gateway_grant_after_registration(true, true));
        assert!(!should_refresh_gateway_grant_after_registration(
            false, false
        ));
    }

    #[test]
    fn registration_reject_retries_only_for_stale_handshake_state() {
        assert!(should_retry_registration_with_fresh_handshake(
            1999,
            RegistrationErrorReason::REGISTRATION_ERROR_REASON_MISSING_HANDSHAKE_CAPABILITY,
            "client 203.0.113.10:443 missing required handshake capability \"udp_endpoint_report_v1\""
        ));
        assert!(!should_retry_registration_with_fresh_handshake(
            1002,
            RegistrationErrorReason::REGISTRATION_ERROR_REASON_NOT_AUTHED,
            "device auth check failed"
        ));
        assert!(!should_retry_registration_with_fresh_handshake(
            1999,
            RegistrationErrorReason::REGISTRATION_ERROR_REASON_INTERNAL,
            "address exhausted"
        ));
    }

    #[test]
    fn registration_auth_errors_are_auth_pending() {
        assert!(registration_error_is_auth_pending(
            RegistrationErrorReason::REGISTRATION_ERROR_REASON_NOT_AUTHED,
            "device auth check failed"
        ));
        assert!(registration_error_is_auth_pending(
            RegistrationErrorReason::REGISTRATION_ERROR_REASON_UNSPECIFIED,
            "auth_expired"
        ));
        assert!(!registration_error_is_auth_pending(
            RegistrationErrorReason::REGISTRATION_ERROR_REASON_INTERNAL,
            "address exhausted"
        ));
    }

    #[test]
    fn upgrade_required_registration_rejection_does_not_retry_fresh_handshake() {
        assert!(registration_error_is_upgrade_required(
            426,
            RegistrationErrorReason::REGISTRATION_ERROR_REASON_MISSING_HANDSHAKE_CAPABILITY,
            "client upgrade required: missing required capabilities [noise_only_peer_crypto_v1]"
        ));
        assert!(!should_retry_registration_with_fresh_handshake(
            426,
            RegistrationErrorReason::REGISTRATION_ERROR_REASON_MISSING_HANDSHAKE_CAPABILITY,
            "client upgrade required: missing required capabilities [noise_only_peer_crypto_v1]"
        ));
        assert!(!registration_error_is_upgrade_required(
            1999,
            RegistrationErrorReason::REGISTRATION_ERROR_REASON_MISSING_HANDSHAKE_CAPABILITY,
            "client 203.0.113.10:443 missing required handshake capability \"udp_endpoint_report_v1\""
        ));
    }

    struct ScopedTempDeviceKey {
        _guard: parking_lot::MutexGuard<'static, ()>,
        prev_env: Option<std::ffi::OsString>,
        dir: std::path::PathBuf,
    }

    impl ScopedTempDeviceKey {
        fn new(tag: &str, device_id: &str) -> (Self, Vec<u8>) {
            static LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

            let guard = LOCK.lock();
            let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "sdl-reg-regression-{}-{}-{}",
                tag,
                std::process::id(),
                seq
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create temp test dir");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod 0700 temp test dir");
            }
            let key_path = dir.join("device.key");
            let prev_env = std::env::var_os("SDL_DEVICE_KEY_PATH");
            std::env::set_var("SDL_DEVICE_KEY_PATH", &key_path);
            let pub_key =
                crate::util::load_or_create_device_public_key(device_id)
                    .expect("create test device key");
            (
                Self {
                    _guard: guard,
                    prev_env,
                    dir,
                },
                pub_key,
            )
        }
    }

    impl Drop for ScopedTempDeviceKey {
        fn drop(&mut self) {
            if let Some(prev) = self.prev_env.take() {
                std::env::set_var("SDL_DEVICE_KEY_PATH", prev);
            } else {
                std::env::remove_var("SDL_DEVICE_KEY_PATH");
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn build_handshake_response_wire(nonce: &[u8]) -> Vec<u8> {
        let mut resp = HandshakeResponse::new();
        resp.version = "0.11.2".to_string();
        resp.capabilities = vec![
            CAPABILITY_UDP_ENDPOINT_REPORT_V1.to_string(),
            crate::control::manifest_shadow::MANIFEST_SHADOW_CAPABILITY.to_string(),
            crate::control::manifest_authority::MANIFEST_AUTHORITY_CAPABILITY.to_string(),
            "peer_identity_binding_v1".to_string(),
            "noise_only_peer_crypto_v1".to_string(),
            "gateway_ticket_v1".to_string(),
            "registration_proof_v1".to_string(),
        ];
        resp.registration_nonce = nonce.to_vec();
        resp.manifest_issuer = "ctrl-test".to_string();
        let mut key = crate::proto::message::ManifestTrustKey::new();
        key.key_id = "k1".to_string();
        key.public_key = vec![0x44u8; 32];
        resp.manifest_public_keys.push(key);
        let payload = resp.write_to_bytes().expect("encode HandshakeResponse");
        let mut pkt = NetPacket::new0(12 + payload.len(), vec![0u8; 12 + payload.len()])
            .expect("net packet");
        pkt.set_default_version();
        pkt.set_protocol(Protocol::Service);
        pkt.set_transport_protocol(service_packet::Protocol::HandshakeResponse.into());
        pkt.set_payload(&payload).expect("set payload");
        pkt.into_buffer()
    }

    fn build_registration_response_wire(
        vip: Ipv4Addr,
        netmask: Ipv4Addr,
        gateway: Ipv4Addr,
        epoch: u32,
        instance_id: [u8; 16],
    ) -> Vec<u8> {
        let mut resp = RegistrationResponse::new();
        resp.virtual_ip = u32::from(vip);
        resp.virtual_netmask = u32::from(netmask);
        resp.virtual_gateway = u32::from(gateway);
        resp.epoch = epoch;
        resp.ondemand_control_effective = true;
        resp.manifest_authority_enabled = true;
        resp.manifest_issuer = "ctrl-test".to_string();
        resp.network_instance_id = instance_id.to_vec();
        let payload = resp.write_to_bytes().expect("encode RegistrationResponse");
        let mut pkt = NetPacket::new0(12 + payload.len(), vec![0u8; 12 + payload.len()])
            .expect("net packet");
        pkt.set_default_version();
        pkt.set_protocol(Protocol::Service);
        pkt.set_transport_protocol(service_packet::Protocol::RegistrationResponse.into());
        pkt.set_payload(&payload).expect("set payload");
        pkt.into_buffer()
    }

    #[test]
    fn late_handshake_response_across_timeout_is_dropped_and_cannot_sign_with_stale_nonce() {
        use crate::handle::recv_data::server::device_list::tests::{
            build_test_handler, TestRegisterCallback,
        };
        use crate::transport::http3_channel::{dispatch_h3_frames_if_current, Http3Command};
        use crate::transport::quic_channel::{frame_packet, PacketCallback};
        use crate::transport::ConnectProtocol;
        use ed25519_dalek::{Signature, VerifyingKey};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        let device_id = "dev-late-hs";
        let (key_guard, pub_key) = ScopedTempDeviceKey::new("late-hs", device_id);
        let handler = build_test_handler(
            device_id,
            pub_key.clone(),
            &key_guard.dir,
            TestRegisterCallback {
                allow_register: true,
                register_calls: Arc::new(AtomicUsize::new(0)),
            },
        );
        let control_session = handler.runtime.control_session.clone();
        let mut rx = control_session
            .channel_for_test()
            .take_receiver_for_test()
            .expect("control http3 command receiver");
        let config_rev = control_session.channel_for_test().config_rev_arc_for_test();
        let control_endpoint =
            TransportEndpoint::new(ConnectProtocol::QUIC, control_session.server_addr());

        // 1. Send Handshake A on connection rev_a.
        let t0 = Instant::now();
        assert_eq!(control_session.try_send_handshake_at(t0).unwrap(), Some(1));
        let rev_a = config_rev.load(Ordering::Acquire);
        match rx.try_recv().expect("Handshake A command") {
            Http3Command::Send {
                config_rev: cmd_rev,
                data: bytes,
            } => {
                assert_eq!(cmd_rev, rev_a);
                let pkt = NetPacket::new(bytes).expect("valid net packet");
                assert_eq!(pkt.protocol(), Protocol::Service);
                assert_eq!(
                    pkt.transport_protocol(),
                    Into::<u8>::into(service_packet::Protocol::HandshakeRequest)
                );
            }
            Http3Command::Close { .. } => panic!("unexpected Close before Handshake A"),
        }

        // 2. Handshake A times out -> must reset connection (bump config_rev and queue Close)
        // before sending Handshake B on connection rev_b.
        assert_eq!(
            control_session
                .try_send_handshake_at(t0 + Duration::from_secs(11))
                .unwrap(),
            Some(2)
        );
        let rev_b = config_rev.load(Ordering::Acquire);
        assert_eq!(rev_b, rev_a + 1);
        assert!(
            matches!(rx.try_recv(), Ok(Http3Command::Close { config_rev }) if config_rev == rev_b),
            "timeout retry must queue Close before Handshake B"
        );
        match rx.try_recv().expect("Handshake B command") {
            Http3Command::Send {
                config_rev: cmd_rev,
                data: bytes,
            } => {
                assert_eq!(cmd_rev, rev_b);
                let pkt = NetPacket::new(bytes).expect("valid net packet");
                assert_eq!(pkt.protocol(), Protocol::Service);
                assert_eq!(
                    pkt.transport_protocol(),
                    Into::<u8>::into(service_packet::Protocol::HandshakeRequest)
                );
            }
            Http3Command::Close { .. } => panic!("expected Handshake B Send after Close"),
        }
        assert!(rx.try_recv().is_err(), "no extra commands expected");

        let handler_for_cb = handler.clone();
        let on_packet: PacketCallback = Arc::new(move |mut raw, ep| {
            let mut extend_buf = [0u8; 16];
            let extend = NetPacket::new0(12, &mut extend_buf[..]).expect("extend");
            let net_pkt = NetPacket::new(&mut raw[..]).expect("net packet");
            let cur = handler_for_cb.runtime.state.current_device.load();
            handler_for_cb
                .handle(net_pkt, extend, ep, &cur)
                .expect("handle packet");
        });

        // 3. Late HandshakeResponse A arrives on superseded connection rev_a after timeout:
        // MUST be dropped at the HTTP/3 reader revision gate without storing nonce A or
        // emitting a RegistrationRequest signed with stale nonce A.
        let nonce_a = [0xAAu8; 32];
        let mut framed_a = frame_packet(&build_handshake_response_wire(&nonce_a));
        let delivered_a = dispatch_h3_frames_if_current(
            &mut framed_a,
            rev_a,
            &config_rev,
            control_endpoint,
            &on_packet,
        )
        .expect("dispatch late frame A");
        assert!(!delivered_a, "late HandshakeResponse A must be dropped");
        assert_eq!(control_session.current_registration_nonce_prefix(), "none");
        assert!(!control_session.manifest_authority_negotiated());
        assert!(
            rx.try_recv().is_err(),
            "late HandshakeResponse A must NOT trigger RegistrationRequest"
        );

        // 4. Fresh HandshakeResponse B arrives on active connection rev_b:
        // MUST be accepted and sign RegistrationRequest with nonce B (not nonce A).
        let nonce_b = [0xBBu8; 32];
        let mut framed_b = frame_packet(&build_handshake_response_wire(&nonce_b));
        let delivered_b = dispatch_h3_frames_if_current(
            &mut framed_b,
            rev_b,
            &config_rev,
            control_endpoint,
            &on_packet,
        )
        .expect("dispatch fresh frame B");
        assert!(delivered_b, "fresh HandshakeResponse B must be delivered");
        assert_eq!(
            control_session.current_registration_nonce_prefix(),
            "bbbbbbbb"
        );
        assert!(control_session.manifest_authority_negotiated());

        let reg_bytes = match rx.try_recv().expect("RegistrationRequest after Handshake B") {
            Http3Command::Send {
                config_rev: cmd_rev,
                data: bytes,
            } => {
                assert_eq!(cmd_rev, rev_b);
                bytes
            }
            Http3Command::Close { .. } => panic!("unexpected Close instead of RegistrationRequest"),
        };
        let reg_pkt = NetPacket::new(reg_bytes).expect("registration net packet");
        assert_eq!(reg_pkt.protocol(), Protocol::Service);
        assert_eq!(
            reg_pkt.transport_protocol(),
            Into::<u8>::into(service_packet::Protocol::RegistrationRequest)
        );
        let reg = crate::proto::message::RegistrationRequest::parse_from_bytes(reg_pkt.payload())
            .expect("decode RegistrationRequest");
        let verify_key = VerifyingKey::from_bytes(
            pub_key
                .as_slice()
                .try_into()
                .expect("32-byte ed25519 pubkey"),
        )
        .expect("verifying key");
        let sig = Signature::from_slice(&reg.registration_signature).expect("ed25519 signature");
        let payload_b = crate::control::session::build_registration_signed_payload(
            &nonce_b,
            &reg.token,
            &reg.device_id,
            &reg.device_pub_key,
            &reg.online_kx_pub,
        );
        let payload_a = crate::control::session::build_registration_signed_payload(
            &nonce_a,
            &reg.token,
            &reg.device_id,
            &reg.device_pub_key,
            &reg.online_kx_pub,
        );
        assert!(
            verify_key.verify_strict(&payload_b, &sig).is_ok(),
            "RegistrationRequest must be signed with nonce B"
        );
        assert!(
            verify_key.verify_strict(&payload_a, &sig).is_err(),
            "RegistrationRequest must NOT verify against stale nonce A"
        );

        // 5. Duplicate HandshakeResponse arriving while already in AwaitingRegistration
        // MUST be ignored before mutating nonce/capabilities or sending another RegistrationRequest.
        let nonce_dup = [0xEEu8; 32];
        let mut framed_dup = frame_packet(&build_handshake_response_wire(&nonce_dup));
        let delivered_dup = dispatch_h3_frames_if_current(
            &mut framed_dup,
            rev_b,
            &config_rev,
            control_endpoint,
            &on_packet,
        )
        .expect("dispatch duplicate frame");
        assert!(delivered_dup);
        assert_eq!(
            control_session.current_registration_nonce_prefix(),
            "bbbbbbbb",
            "duplicate HandshakeResponse must not overwrite nonce B"
        );
        assert!(
            rx.try_recv().is_err(),
            "duplicate HandshakeResponse must not emit a second RegistrationRequest"
        );
    }

    #[test]
    fn concurrent_reconnect_handshake_during_registration_processing_is_suppressed() {
        use crate::handle::recv_data::server::device_list::tests::build_test_handler_with_callback;
        use crate::transport::http3_channel::Http3Command;
        use crate::transport::ConnectProtocol;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::mpsc;

        #[derive(Clone)]
        struct BlockingRegisterCallback {
            entered_tx: Arc<Mutex<Option<mpsc::Sender<()>>>>,
            resume_rx: Arc<Mutex<Option<mpsc::Receiver<()>>>>,
            register_calls: Arc<AtomicUsize>,
        }

        impl SdlCallback for BlockingRegisterCallback {
            fn register(&self, _info: RegisterInfo) -> bool {
                self.register_calls.fetch_add(1, Ordering::SeqCst);
                if let Some(tx) = self.entered_tx.lock().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.resume_rx.lock().take() {
                    rx.recv().expect("resume signal from reconnect thread");
                }
                true
            }
        }

        let device_id = "dev-concurrent-reg";
        let (key_guard, pub_key) = ScopedTempDeviceKey::new("concurrent-reg", device_id);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let register_calls = Arc::new(AtomicUsize::new(0));
        let handler = build_test_handler_with_callback(
            device_id,
            pub_key,
            &key_guard.dir,
            BlockingRegisterCallback {
                entered_tx: Arc::new(Mutex::new(Some(entered_tx))),
                resume_rx: Arc::new(Mutex::new(Some(resume_rx))),
                register_calls: register_calls.clone(),
            },
        );
        let control_session = handler.runtime.control_session.clone();
        let mut rx = control_session
            .channel_for_test()
            .take_receiver_for_test()
            .expect("control http3 command receiver");
        let control_endpoint =
            TransportEndpoint::new(ConnectProtocol::QUIC, control_session.server_addr());

        // Pre-populate virtual addressing with Connecting status (simulating reconnect)
        // so registration completion exercises the full state transition without OS TUN setup.
        let vip = Ipv4Addr::new(10, 26, 0, 2);
        let mask = Ipv4Addr::new(255, 255, 255, 0);
        let gw = Ipv4Addr::new(10, 26, 0, 1);
        let mut cur = CurrentDeviceInfo::new0();
        cur.update(vip, mask, gw);
        cur.virtual_ip = vip;
        cur.virtual_netmask = mask;
        cur.virtual_gateway = gw;
        cur.status = ConnectStatus::Connecting;
        handler.runtime.state.current_device.store(cur);

        // 1. Complete handshake -> registration request while handshake_seq=1 remains in flight.
        let config_rev = control_session.channel_for_test().config_rev_arc_for_test();
        let t0 = std::time::Instant::now();
        assert_eq!(control_session.try_send_handshake_at(t0).unwrap(), Some(1));
        let rev_before = config_rev.load(Ordering::Acquire);
        let mut hs_resp = build_handshake_response_wire(&[0xCCu8; 32]);
        let mut extend_buf = [0u8; 16];
        let extend = NetPacket::new0(12, &mut extend_buf[..]).expect("extend");
        handler
            .handle(
                NetPacket::new(&mut hs_resp[..]).expect("hs resp"),
                extend,
                control_endpoint,
                &cur,
            )
            .expect("handle HandshakeResponse");
        assert!(control_session.manifest_authority_negotiated());
        // Drain initial HandshakeRequest + RegistrationRequest.
        while rx.try_recv().is_ok() {}

        // 2. Spawn a concurrent reconnect thread that attempts try_send_handshake()
        // right in the middle of RegistrationResponse processing (while control_online is
        // still false) — including AFTER the 10s handshake timeout has elapsed — AND
        // continuously across mark_control_online() completion.
        let registration_done = Arc::new(AtomicBool::new(false));
        let reconnect_session = control_session.clone();
        let reconnect_done = registration_done.clone();
        let reconnect_config_rev = config_rev.clone();
        let reconnect_thread = std::thread::spawn(move || {
            entered_rx
                .recv()
                .expect("wait until handler enters callback.register");
            assert!(
                !reconnect_session.is_control_online(),
                "control must still be offline mid-registration"
            );
            assert_eq!(
                reconnect_session
                    .try_send_handshake_at(t0 + std::time::Duration::from_secs(1))
                    .unwrap(),
                None,
                "reconnect thread must not acquire handshake slot mid-registration"
            );
            assert_eq!(
                reconnect_session
                    .try_send_handshake_at(t0 + std::time::Duration::from_secs(15))
                    .unwrap(),
                None,
                "handshake timeout must NOT preempt an actively applying RegistrationResponse"
            );
            assert_eq!(
                reconnect_config_rev.load(Ordering::Acquire),
                rev_before,
                "ApplyingRegistration must prevent timeout reset_connection()"
            );
            assert!(
                reconnect_session.manifest_authority_negotiated(),
                "negotiated capabilities must not be wiped mid-registration"
            );
            assert_eq!(reconnect_session.current_handshake_seq(), 1);

            resume_tx.send(()).expect("resume registration handler");

            // Hammer try_send_handshake_at(past timeout) across the mark_control_online()
            // handoff to ensure zero race window between slot release and online=true.
            let mut post_done_checks = 0usize;
            while post_done_checks < 64 {
                assert_eq!(
                    reconnect_session
                        .try_send_handshake_at(t0 + std::time::Duration::from_secs(20))
                        .unwrap(),
                    None,
                    "reconnect thread must not start a duplicate handshake during or after mark_control_online"
                );
                if reconnect_done.load(Ordering::Acquire) {
                    post_done_checks += 1;
                } else {
                    std::thread::yield_now();
                }
            }
        });

        // 3. Process RegistrationResponse on main thread.
        let mut reg_resp = build_registration_response_wire(vip, mask, gw, 1, [0x55u8; 16]);
        let mut extend_buf = [0u8; 16];
        let extend = NetPacket::new0(12, &mut extend_buf[..]).expect("extend");
        handler
            .handle(
                NetPacket::new(&mut reg_resp[..]).expect("reg resp"),
                extend,
                control_endpoint,
                &cur,
            )
            .expect("handle RegistrationResponse");
        registration_done.store(true, Ordering::Release);
        reconnect_thread.join().expect("reconnect thread panicked");

        assert!(control_session.is_control_online());
        assert!(control_session.manifest_authority_negotiated());
        assert_eq!(control_session.current_handshake_seq(), 1);
        assert_eq!(register_calls.load(Ordering::SeqCst), 1);

        // Verify zero duplicate HandshakeRequest packets were enqueued during or after registration.
        while let Ok(cmd) = rx.try_recv() {
            if let Http3Command::Send { data: bytes, .. } = cmd {
                let pkt = NetPacket::new(bytes).expect("queued packet");
                assert!(
                    !(pkt.protocol() == Protocol::Service
                        && pkt.transport_protocol()
                            == Into::<u8>::into(service_packet::Protocol::HandshakeRequest)),
                    "unexpected duplicate HandshakeRequest queued during registration processing"
                );
            }
        }
    }

    #[test]
    fn stale_registration_response_ignored_after_timeout_started_new_handshake() {
        use crate::handle::recv_data::server::device_list::tests::{
            build_test_handler, TestRegisterCallback,
        };
        use crate::transport::ConnectProtocol;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        let device_id = "dev-stale-reg";
        let (key_guard, pub_key) = ScopedTempDeviceKey::new("stale-reg", device_id);
        let register_calls = Arc::new(AtomicUsize::new(0));
        let handler = build_test_handler(
            device_id,
            pub_key,
            &key_guard.dir,
            TestRegisterCallback {
                allow_register: true,
                register_calls: register_calls.clone(),
            },
        );
        let control_session = handler.runtime.control_session.clone();
        let _rx = control_session
            .channel_for_test()
            .take_receiver_for_test()
            .expect("control http3 command receiver");
        let control_endpoint =
            TransportEndpoint::new(ConnectProtocol::QUIC, control_session.server_addr());
        let cur = handler.runtime.state.current_device.load();

        // 1. Handshake 1 -> HandshakeResponse 1 (AwaitingRegistration).
        let t0 = Instant::now();
        assert_eq!(control_session.try_send_handshake_at(t0).unwrap(), Some(1));
        let mut hs_resp = build_handshake_response_wire(&[0xDDu8; 32]);
        let mut extend_buf = [0u8; 16];
        let extend = NetPacket::new0(12, &mut extend_buf[..]).expect("extend");
        handler
            .handle(
                NetPacket::new(&mut hs_resp[..]).expect("hs resp"),
                extend,
                control_endpoint,
                &cur,
            )
            .expect("handle HandshakeResponse");

        // 2. Timeout fires BEFORE RegistrationResponse 1 enters ApplyingRegistration ->
        // transitions to AwaitingHandshake(seq=2) and clears negotiated capabilities.
        assert_eq!(
            control_session
                .try_send_handshake_at(t0 + Duration::from_secs(11))
                .unwrap(),
            Some(2)
        );

        // 3. Stale RegistrationResponse 1 (both success and error) arriving while
        // seq=2 is AwaitingHandshake MUST be ignored without calling callback.register,
        // marking control online, or clearing seq=2's slot.
        let mut stale_ok = build_registration_response_wire(
            Ipv4Addr::new(10, 26, 0, 2),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(10, 26, 0, 1),
            1,
            [0x66u8; 16],
        );
        let mut extend_buf = [0u8; 16];
        let extend = NetPacket::new0(12, &mut extend_buf[..]).expect("extend");
        handler
            .handle(
                NetPacket::new(&mut stale_ok[..]).expect("stale reg resp"),
                extend,
                control_endpoint,
                &cur,
            )
            .expect("stale RegistrationResponse must be ignored cleanly");

        let mut err_resp = RegistrationResponse::new();
        err_resp.error_code = 1003;
        err_resp.error_message = "invalid registration signature".to_string();
        let err_payload = err_resp.write_to_bytes().expect("encode error resp");
        let mut err_pkt =
            NetPacket::new0(12 + err_payload.len(), vec![0u8; 12 + err_payload.len()])
                .expect("err net packet");
        err_pkt.set_default_version();
        err_pkt.set_protocol(Protocol::Service);
        err_pkt.set_transport_protocol(service_packet::Protocol::RegistrationResponse.into());
        err_pkt.set_payload(&err_payload).expect("set err payload");
        let mut stale_err = err_pkt.into_buffer();
        let mut extend_buf = [0u8; 16];
        let extend = NetPacket::new0(12, &mut extend_buf[..]).expect("extend");
        handler
            .handle(
                NetPacket::new(&mut stale_err[..]).expect("stale err resp"),
                extend,
                control_endpoint,
                &cur,
            )
            .expect("stale error RegistrationResponse must be ignored cleanly");

        assert_eq!(register_calls.load(Ordering::SeqCst), 0);
        assert!(!control_session.is_control_online());
        assert_eq!(control_session.current_handshake_seq(), 2);
        assert_eq!(
            control_session
                .try_send_handshake_at(t0 + Duration::from_secs(12))
                .unwrap(),
            None,
            "seq=2 AwaitingHandshake slot must remain held after ignoring stale RegistrationResponse"
        );
    }
}
