// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 8446 §8 server-side 0-RTT anti-replay: single-use strike register and bounded
// two-window Bloom filter with explicit wall-clock `now : Int64` (no hidden clock).

///|
/// Checks whether a 0-RTT ClientHello identifier (such as its PSK binder) is fresh
/// and records it atomically. Returning `false` instructs the server to reject early
/// data and gracefully fall back to a 1-RTT handshake without closing the connection.
pub(open) trait AntiReplay {
  fn check_and_record(Self, id : BytesView, now~ : Int64) -> Bool
}

///|
/// A no-op anti-replay implementation that accepts every 0-RTT attempt.
#derive(Default, Eq, Debug)
pub(all) struct NoopAntiReplay {}

///|
pub impl AntiReplay for NoopAntiReplay with fn check_and_record(
  _self,
  _id,
  now~,
) {
  let _ = now
  true
}

///|
pub extend NoopAntiReplay with AntiReplay::{check_and_record}

///|
/// Exact single-use strike register (RFC 8446 §8.1).
///
/// Entries older than `window_ms` are pruned lazily on each check. When `capacity`
/// is reached after pruning, new identifiers are rejected conservatively so memory
/// stays strictly bounded.
pub struct StrikeRegister {
  window_ms : Int64
  capacity : Int32
  seen : Map[Bytes, Int64]
}

///|
pub fn StrikeRegister::new(
  window_ms~ : Int64 = 10_000L,
  capacity~ : Int32 = 16_384,
) -> StrikeRegister {
  {
    window_ms: if window_ms < 1L {
      1L
    } else {
      window_ms
    },
    capacity: if capacity < 1 {
      1
    } else {
      capacity
    },
    seen: Map([]),
  }
}

///|
fn StrikeRegister::prune(self : StrikeRegister, now : Int64) -> Unit {
  let stale : Array[Bytes] = []
  for k, seen_at in self.seen {
    if now - seen_at > self.window_ms || now < seen_at - self.window_ms {
      stale.push(k)
    }
  }
  for k in stale {
    self.seen.remove(k)
  }
}

///|
pub impl AntiReplay for StrikeRegister with fn check_and_record(self, id, now~) {
  self.prune(now)
  let key = id.to_owned()
  if self.seen.contains(key) {
    return false
  }
  if self.seen.length() >= self.capacity {
    return false
  }
  self.seen[key] = now
  true
}

///|
pub extend StrikeRegister with AntiReplay::{check_and_record}

///|
/// Number of active entries currently tracked by the register.
pub fn StrikeRegister::length(self : StrikeRegister) -> Int32 {
  self.seen.length()
}

///|
/// Bounded two-generation rotating Bloom filter (RFC 8446 §8.2).
///
/// Maintains a `current` and `previous` bit-array; when `now` advances by
/// `window_ms`, `previous` is replaced by `current` and a fresh `current` is
/// allocated. Lookup checks both filters so replays straddling a window boundary
/// are still caught.
pub struct BloomAntiReplay {
  window_ms : Int64
  bits : Int32
  hashes : Int32
  mut epoch_start : Int64
  mut current : FixedArray[Byte]
  mut previous : FixedArray[Byte]
}

///|
pub fn BloomAntiReplay::new(
  window_ms~ : Int64 = 10_000L,
  bits~ : Int32 = 8192,
  hashes~ : Int32 = 4,
  now~ : Int64 = 0L,
) -> BloomAntiReplay {
  let safe_bits = if bits < 64 { 64 } else { bits }
  let byte_len = (safe_bits + 7) / 8
  {
    window_ms: if window_ms < 1L {
      1L
    } else {
      window_ms
    },
    bits: byte_len * 8,
    hashes: if hashes < 1 {
      1
    } else {
      hashes
    },
    epoch_start: now,
    current: FixedArray::make(byte_len, b'\x00'),
    previous: FixedArray::make(byte_len, b'\x00'),
  }
}

///|
fn BloomAntiReplay::rotate(self : BloomAntiReplay, now : Int64) -> Unit {
  let elapsed = now - self.epoch_start
  if elapsed < self.window_ms {
    return
  }
  let byte_len = self.current.length()
  if elapsed >= self.window_ms * 2L {
    self.previous = FixedArray::make(byte_len, b'\x00')
    self.current = FixedArray::make(byte_len, b'\x00')
  } else {
    self.previous = self.current
    self.current = FixedArray::make(byte_len, b'\x00')
  }
  self.epoch_start = now
}

///|
fn bloom_index(id : BytesView, seed : Int32, bits : Int32) -> Int32 {
  let mut h : UInt64 = 0xcbf29ce484222325UL ^
    seed.to_int64().reinterpret_as_uint64()
  for b in id {
    h = h ^ b.to_uint64()
    h = h * 0x100000001b3UL
  }
  h = h ^ (h >> 33)
  h = h * 0xff51afd7ed558ccdUL
  h = h ^ (h >> 33)
  (h % bits.to_int64().reinterpret_as_uint64()).to_int()
}

///|
fn bloom_test(buf : FixedArray[Byte], idx : Int32) -> Bool {
  let byte_i = idx / 8
  let mask = 1 << (idx % 8)
  (buf[byte_i].to_int() & mask) != 0
}

///|
fn bloom_set(buf : FixedArray[Byte], idx : Int32) -> Unit {
  let byte_i = idx / 8
  let mask = 1 << (idx % 8)
  buf[byte_i] = (buf[byte_i].to_int() | mask).to_byte()
}

///|
pub impl AntiReplay for BloomAntiReplay with fn check_and_record(self, id, now~) {
  self.rotate(now)
  let mut in_curr = true
  let mut in_prev = true
  for i in 0..<self.hashes {
    let idx = bloom_index(id, i + 1, self.bits)
    if !bloom_test(self.current, idx) {
      in_curr = false
    }
    if !bloom_test(self.previous, idx) {
      in_prev = false
    }
  }
  if in_curr || in_prev {
    return false
  }
  for i in 0..<self.hashes {
    let idx = bloom_index(id, i + 1, self.bits)
    bloom_set(self.current, idx)
  }
  true
}

///|
pub extend BloomAntiReplay with AntiReplay::{check_and_record}
