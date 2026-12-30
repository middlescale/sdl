use super::*;
impl<Call: SdlCallback> ServerPacketHandler<Call> {
    pub(super) fn handle_debug_collect_request(
        &self,
        current_device: &CurrentDeviceInfo,
        net_packet: NetPacket<&mut [u8]>,
    ) -> anyhow::Result<()> {
        let request = DebugCollectRequest::parse_from_bytes(net_packet.payload())
            .map_err(|e| io::Error::other(format!("DebugCollectRequest {:?}", e)))?;
        log::info!(
            "received debug collect request request_id={} sections={:?} reason={}",
            request.request_id,
            request.sections,
            request.reason
        );
        let mut response = DebugCollectResponse::new();
        response.request_id = request.request_id;
        response.collected_at_unix_ms = crate::handle::now_time() as i64;
        match self.runtime.debug_snapshot_json(&request.sections) {
            Ok(snapshot_json) => {
                response.ok = true;
                response.snapshot_json = snapshot_json;
            }
            Err(err) => {
                log::warn!(
                    "debug collect failed request_id={} err={:?}",
                    request.request_id,
                    err
                );
                response.ok = false;
                response.reason = err.to_string();
            }
        }
        let bytes = response
            .write_to_bytes()
            .map_err(|e| io::Error::other(format!("DebugCollectResponse {:?}", e)))?;
        self.send_service_packet(
            current_device,
            service_packet::Protocol::DebugCollectResponse,
            &bytes,
        )?;
        Ok(())
    }
}
