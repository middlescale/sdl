use crate::handle::recv_data::PacketIngress;
use crate::protocol::{control_packet, error_packet, service_packet, NetPacket, Protocol};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Default)]
struct Count {
    frames: u64,
    bytes: u64,
}

#[derive(PartialOrd, Ord, PartialEq, Eq)]
struct FrameClass {
    outcome: &'static str,
    protocol: &'static str,
    subtype: Option<u8>,
}

// Shared by session clones and reconnects, reset only with a new runtime.
pub(crate) struct ControlTraffic {
    generation: u64,
    counts: Mutex<BTreeMap<FrameClass, Count>>,
}

impl Default for ControlTraffic {
    fn default() -> Self {
        Self {
            generation: rand::random(),
            counts: Mutex::default(),
        }
    }
}

impl ControlTraffic {
    pub(crate) fn record_send<B: AsRef<[u8]>>(&self, packet: &NetPacket<B>, queued: bool) {
        self.record(packet, if queued { "queued" } else { "enqueue_failed" });
    }

    pub(crate) fn record_receive<B: AsRef<[u8]>>(
        &self,
        ingress: PacketIngress,
        packet: &NetPacket<B>,
    ) {
        if ingress == PacketIngress::Control {
            self.record(packet, "received");
        }
    }

    fn record<B: AsRef<[u8]>>(&self, packet: &NetPacket<B>, outcome: &'static str) {
        let code = packet.transport_protocol();
        let (protocol, known) = match packet.protocol() {
            Protocol::Control => (
                "control",
                !matches!(
                    control_packet::Protocol::from(code),
                    control_packet::Protocol::Unknown(_)
                ),
            ),
            Protocol::Service => (
                "service",
                !matches!(
                    service_packet::Protocol::from(code),
                    service_packet::Protocol::Unknown(_)
                ),
            ),
            Protocol::Error => (
                "error",
                !matches!(
                    error_packet::Protocol::from(code),
                    error_packet::Protocol::Other(_)
                ),
            ),
            _ => ("other", false),
        };
        let mut counts = self.counts.lock();
        let count = counts
            .entry(FrameClass {
                outcome,
                protocol,
                subtype: known.then_some(code),
            })
            .or_default();
        count.frames += 1;
        count.bytes += packet.data_len() as u64;
    }

    pub(crate) fn snapshot(&self) -> Value {
        let counts = self.counts.lock();
        let rows: Vec<_> = counts.iter().map(|(class, count)| {
            json!({"outcome": class.outcome, "protocol": class.protocol, "subtype": class.subtype,
                "frames": count.frames, "bytes": count.bytes})
        }).collect();
        json!({"generation": format!("{:016x}", self.generation),
            "sampled_at_unix_ms": crate::handle::now_time(), "counts": rows})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_counts_are_cumulative_and_separate_enqueue_failures() {
        let stats = ControlTraffic::default();
        let mut packet = NetPacket::new(vec![0; 40]).unwrap();
        packet.set_protocol(Protocol::Service);
        packet.set_transport_protocol(service_packet::Protocol::RegistrationRequest.into());
        stats.record_send(&packet, true);
        stats.record_send(&packet, false);
        stats.record_receive(PacketIngress::Control, &packet);
        stats.record_receive(PacketIngress::Control, &packet);
        let snapshot = stats.snapshot();
        assert_eq!(snapshot["counts"].as_array().unwrap().len(), 3);
        for row in snapshot["counts"].as_array().unwrap() {
            let n = if row["outcome"] == "received" { 2 } else { 1 };
            assert_eq!(row["frames"], n);
            assert_eq!(row["bytes"], n * 40);
        }
        assert_eq!(stats.snapshot()["counts"], snapshot["counts"]);
        assert_ne!(
            snapshot["generation"],
            ControlTraffic::default().snapshot()["generation"]
        );
    }
    #[test]
    fn only_control_ingress_counts_and_unknown_codes_share_one_bucket() {
        let stats = ControlTraffic::default();
        let mut packet = NetPacket::new(vec![0; 40]).unwrap();
        packet.set_protocol(Protocol::Control);
        stats.record_receive(PacketIngress::Gateway, &packet);
        stats.record_receive(PacketIngress::DirectUdp, &packet);
        assert_eq!(stats.snapshot()["counts"], json!([]));
        for code in [254, 255] {
            packet.set_transport_protocol(code);
            stats.record_receive(PacketIngress::Control, &packet);
        }
        assert_eq!(
            stats.snapshot()["counts"],
            json!([{"outcome":"received","protocol":"control","subtype":null,"frames":2,"bytes":80}])
        );
    }
}
