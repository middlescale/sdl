//! §7.1 Bounded UDP snapshot fragmentation and reassembly.

use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const MAX_CHUNK_PAYLOAD_BYTES: usize = 1_050;
pub const MAX_ENVELOPE_BYTES: usize = 256 * 1024;
pub const MAX_CHUNKS: usize = 512;
pub const MAX_IN_FLIGHT_PER_CHANNEL: usize = 1;
pub const MAX_IN_FLIGHT_GLOBAL: usize = 8;
pub const MAX_TOTAL_REASSEMBLY_BYTES: usize = 2 * 1024 * 1024;
pub const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(10);

const CHUNK_HEADER_LEN: usize = 16 + 8 + 8 + 4 + 2 + 2; // 40 bytes

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestChunkFrame {
    pub network_instance_id: [u8; 16],
    pub handshake_id: u64,
    pub transfer_id: u64,
    pub total_len: u32,
    pub chunk_index: u16,
    pub total_chunks: u16,
    pub data: Vec<u8>,
}

impl ManifestChunkFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CHUNK_HEADER_LEN + self.data.len());
        out.extend_from_slice(&self.network_instance_id);
        out.extend_from_slice(&self.handshake_id.to_be_bytes());
        out.extend_from_slice(&self.transfer_id.to_be_bytes());
        out.extend_from_slice(&self.total_len.to_be_bytes());
        out.extend_from_slice(&self.chunk_index.to_be_bytes());
        out.extend_from_slice(&self.total_chunks.to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < CHUNK_HEADER_LEN {
            return Err("chunk_too_short");
        }
        let mut network_instance_id = [0u8; 16];
        network_instance_id.copy_from_slice(&bytes[0..16]);
        let handshake_id = u64::from_be_bytes(bytes[16..24].try_into().unwrap());
        let transfer_id = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
        let total_len = u32::from_be_bytes(bytes[32..36].try_into().unwrap());
        let chunk_index = u16::from_be_bytes(bytes[36..38].try_into().unwrap());
        let total_chunks = u16::from_be_bytes(bytes[38..40].try_into().unwrap());
        let data = bytes[40..].to_vec();
        Ok(Self {
            network_instance_id,
            handshake_id,
            transfer_id,
            total_len,
            chunk_index,
            total_chunks,
            data,
        })
    }
}

pub fn split_envelope_into_chunks(
    network_instance_id: [u8; 16],
    handshake_id: u64,
    transfer_id: u64,
    envelope: &[u8],
) -> Result<Vec<ManifestChunkFrame>, &'static str> {
    if envelope.is_empty() || envelope.len() > MAX_ENVELOPE_BYTES {
        return Err("envelope_size_out_of_bounds");
    }
    let total_chunks = envelope.len().div_ceil(MAX_CHUNK_PAYLOAD_BYTES);
    if total_chunks == 0 || total_chunks > MAX_CHUNKS {
        return Err("chunk_count_out_of_bounds");
    }
    let mut frames = Vec::with_capacity(total_chunks);
    for (idx, chunk) in envelope.chunks(MAX_CHUNK_PAYLOAD_BYTES).enumerate() {
        frames.push(ManifestChunkFrame {
            network_instance_id,
            handshake_id,
            transfer_id,
            total_len: envelope.len() as u32,
            chunk_index: idx as u16,
            total_chunks: total_chunks as u16,
            data: chunk.to_vec(),
        });
    }
    Ok(frames)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReassemblyChannelKey {
    pub network_instance_id: [u8; 16],
    pub handshake_id: u64,
}

struct InFlightTransfer {
    transfer_id: u64,
    total_len: usize,
    total_chunks: usize,
    started_at: Instant,
    chunks: Vec<Option<Vec<u8>>>,
    received_chunks: usize,
    received_bytes: usize,
}

#[derive(Default)]
pub struct ManifestReassembler {
    transfers: HashMap<ReassemblyChannelKey, InFlightTransfer>,
    total_reserved_bytes: usize,
}

impl ManifestReassembler {
    pub fn total_reserved_bytes(&self) -> usize {
        self.total_reserved_bytes
    }

    pub fn active_transfers(&self) -> usize {
        self.transfers.len()
    }

    pub fn prune_expired(&mut self, now: Instant) {
        let expired: Vec<ReassemblyChannelKey> = self
            .transfers
            .iter()
            .filter_map(|(k, t)| {
                (now.saturating_duration_since(t.started_at) >= REASSEMBLY_TIMEOUT)
                    .then_some(k.clone())
            })
            .collect();
        for key in expired {
            self.remove_transfer(&key);
        }
    }

    pub fn abort_channel(&mut self, key: &ReassemblyChannelKey) {
        self.remove_transfer(key);
    }

    fn remove_transfer(&mut self, key: &ReassemblyChannelKey) {
        if let Some(old) = self.transfers.remove(key) {
            self.total_reserved_bytes = self.total_reserved_bytes.saturating_sub(old.total_len);
        }
    }

    /// Inserts a validated chunk from an authenticated handshake channel.
    /// Validates length, bounds, and quotas BEFORE allocating memory.
    /// Returns `Ok(Some(envelope))` when complete and gap-free.
    pub fn push_chunk(
        &mut self,
        expected_instance_id: &[u8; 16],
        expected_handshake_id: u64,
        frame: ManifestChunkFrame,
        now: Instant,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        self.prune_expired(now);

        if frame.network_instance_id != *expected_instance_id
            || frame.handshake_id != expected_handshake_id
        {
            return Err("chunk_binding_mismatch");
        }
        let total_len = frame.total_len as usize;
        let total_chunks = frame.total_chunks as usize;
        let chunk_index = frame.chunk_index as usize;
        if total_len == 0 || total_len > MAX_ENVELOPE_BYTES {
            return Err("total_len_out_of_bounds");
        }
        if total_chunks == 0 || total_chunks > MAX_CHUNKS {
            return Err("total_chunks_out_of_bounds");
        }
        if chunk_index >= total_chunks {
            return Err("chunk_index_out_of_bounds");
        }
        if frame.data.is_empty() || frame.data.len() > MAX_CHUNK_PAYLOAD_BYTES {
            return Err("chunk_payload_out_of_bounds");
        }
        // Non-final chunks must be full MAX_CHUNK_PAYLOAD_BYTES; final chunk must
        // exactly match the remaining tail length (prevents overlap/offset ambiguity).
        let expected_chunk_len = if chunk_index + 1 < total_chunks {
            MAX_CHUNK_PAYLOAD_BYTES
        } else {
            let prefix = chunk_index * MAX_CHUNK_PAYLOAD_BYTES;
            if prefix >= total_len {
                return Err("chunk_offset_out_of_bounds");
            }
            total_len - prefix
        };
        if frame.data.len() != expected_chunk_len {
            let key = ReassemblyChannelKey {
                network_instance_id: frame.network_instance_id,
                handshake_id: frame.handshake_id,
            };
            self.remove_transfer(&key);
            return Err("chunk_length_mismatch");
        }

        let key = ReassemblyChannelKey {
            network_instance_id: frame.network_instance_id,
            handshake_id: frame.handshake_id,
        };

        if let Some(existing) = self.transfers.get(&key) {
            if existing.transfer_id != frame.transfer_id {
                return Err("per_channel_in_flight_limit_exceeded");
            }
            if existing.total_len != total_len || existing.total_chunks != total_chunks {
                self.remove_transfer(&key);
                return Err("conflicting_transfer_metadata");
            }
        } else {
            if self.transfers.len() >= MAX_IN_FLIGHT_GLOBAL {
                return Err("global_in_flight_limit_exceeded");
            }
            if self.total_reserved_bytes.saturating_add(total_len) > MAX_TOTAL_REASSEMBLY_BYTES {
                return Err("global_reassembly_memory_budget_exceeded");
            }
            self.total_reserved_bytes += total_len;
            self.transfers.insert(
                key.clone(),
                InFlightTransfer {
                    transfer_id: frame.transfer_id,
                    total_len,
                    total_chunks,
                    started_at: now,
                    chunks: vec![None; total_chunks],
                    received_chunks: 0,
                    received_bytes: 0,
                },
            );
        }

        let complete = {
            let transfer = self.transfers.get_mut(&key).unwrap();
            if let Some(prev) = &transfer.chunks[chunk_index] {
                if prev.as_slice() != frame.data.as_slice() {
                    self.remove_transfer(&key);
                    return Err("conflicting_chunk_data");
                }
                // Identical duplicate: no double-charge, no deadline extension.
                return Ok(None);
            }
            transfer.received_bytes += frame.data.len();
            transfer.received_chunks += 1;
            transfer.chunks[chunk_index] = Some(frame.data);
            transfer.received_chunks == transfer.total_chunks
        };

        if !complete {
            return Ok(None);
        }

        let transfer = self.transfers.remove(&key).unwrap();
        self.total_reserved_bytes = self.total_reserved_bytes.saturating_sub(transfer.total_len);
        if transfer.received_bytes != transfer.total_len {
            return Err("reassembled_length_mismatch");
        }
        let mut assembled = Vec::with_capacity(transfer.total_len);
        for part in transfer.chunks {
            let Some(bytes) = part else {
                return Err("missing_chunk_on_assemble");
            };
            assembled.extend_from_slice(&bytes);
        }
        Ok(Some(assembled))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembly_handles_out_of_order_duplicates_conflicts_timeouts_and_quotas() {
        let inst = [0x11u8; 16];
        let payload: Vec<u8> = (0..(MAX_CHUNK_PAYLOAD_BYTES * 3 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let chunks = split_envelope_into_chunks(inst, 7, 100, &payload).unwrap();
        assert_eq!(chunks.len(), 4);

        let mut r = ManifestReassembler::default();
        let t0 = Instant::now();

        // Out-of-order + duplicate (duplicate must NOT extend deadline or double-charge).
        assert_eq!(r.push_chunk(&inst, 7, chunks[2].clone(), t0).unwrap(), None);
        let reserved = r.total_reserved_bytes();
        assert_eq!(reserved, payload.len());
        assert_eq!(
            r.push_chunk(&inst, 7, chunks[2].clone(), t0 + Duration::from_secs(5))
                .unwrap(),
            None
        );
        assert_eq!(r.total_reserved_bytes(), reserved);
        assert_eq!(
            r.push_chunk(&inst, 7, chunks[0].clone(), t0 + Duration::from_secs(1))
                .unwrap(),
            None
        );
        assert_eq!(
            r.push_chunk(&inst, 7, chunks[3].clone(), t0 + Duration::from_secs(2))
                .unwrap(),
            None
        );
        let done = r
            .push_chunk(&inst, 7, chunks[1].clone(), t0 + Duration::from_secs(3))
            .unwrap()
            .expect("reassembled envelope");
        assert_eq!(done, payload);
        assert_eq!(r.active_transfers(), 0);
        assert_eq!(r.total_reserved_bytes(), 0);

        // Conflicting chunk aborts transfer and frees quota.
        assert_eq!(r.push_chunk(&inst, 8, chunks[0].clone(), t0).unwrap_err(), "chunk_binding_mismatch");
        let chunks_h8 = split_envelope_into_chunks(inst, 8, 200, &payload).unwrap();
        assert_eq!(r.push_chunk(&inst, 8, chunks_h8[0].clone(), t0).unwrap(), None);
        let mut bad = chunks_h8[0].clone();
        bad.data[0] ^= 0xff;
        assert_eq!(
            r.push_chunk(&inst, 8, bad, t0 + Duration::from_secs(1)).unwrap_err(),
            "conflicting_chunk_data"
        );
        assert_eq!(r.active_transfers(), 0);
        assert_eq!(r.total_reserved_bytes(), 0);

        // Per-channel limit (max 1 in-flight per channel) & 10s timeout release.
        let c_a = split_envelope_into_chunks(inst, 9, 1, &payload).unwrap();
        let c_b = split_envelope_into_chunks(inst, 9, 2, &payload).unwrap();
        assert_eq!(r.push_chunk(&inst, 9, c_a[0].clone(), t0).unwrap(), None);
        assert_eq!(
            r.push_chunk(&inst, 9, c_b[0].clone(), t0 + Duration::from_secs(1))
                .unwrap_err(),
            "per_channel_in_flight_limit_exceeded"
        );
        // After 10s, old transfer expires and quota is released.
        assert_eq!(
            r.push_chunk(&inst, 9, c_b[0].clone(), t0 + REASSEMBLY_TIMEOUT)
                .unwrap(),
            None
        );
        assert_eq!(r.active_transfers(), 1);
        r.abort_channel(&ReassemblyChannelKey {
            network_instance_id: inst,
            handshake_id: 9,
        });
        assert_eq!(r.total_reserved_bytes(), 0);

        // Global in-flight limit (max 8) and 2 MiB budget.
        let big = vec![0x5a; MAX_ENVELOPE_BYTES];
        for hs in 1..=MAX_IN_FLIGHT_GLOBAL as u64 {
            let cs = split_envelope_into_chunks(inst, hs, hs, &big).unwrap();
            assert_eq!(r.push_chunk(&inst, hs, cs[0].clone(), t0).unwrap(), None);
        }
        assert_eq!(r.active_transfers(), MAX_IN_FLIGHT_GLOBAL);
        assert_eq!(r.total_reserved_bytes(), MAX_TOTAL_REASSEMBLY_BYTES);
        let extra = split_envelope_into_chunks(inst, 99, 99, &payload).unwrap();
        assert_eq!(
            r.push_chunk(&inst, 99, extra[0].clone(), t0).unwrap_err(),
            "global_in_flight_limit_exceeded"
        );

        // Oversized envelope rejected before splitting.
        let too_big = vec![0u8; MAX_ENVELOPE_BYTES + 1];
        assert_eq!(
            split_envelope_into_chunks(inst, 1, 1, &too_big).unwrap_err(),
            "envelope_size_out_of_bounds"
        );
    }
}
