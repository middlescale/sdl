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
                ErrorType::Unknown
            };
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
        log::info!("注册成功：{:?}", register_info);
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
                    log::error!("manifest authority activation rejected: {err}");
                    return Ok(());
                }
            }
        }
        let recovering_from_auth_pending =
            self.runtime.reset_peer_epoch_for_auth_pending_recovery();
        let Some(device_list_update) =
            self.prepare_device_list_update(response.device_info_list.clone(), response.epoch as _)
        else {
            log::info!(
                "ignore stale registration response: virtual_ip={}, epoch={}",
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
}
