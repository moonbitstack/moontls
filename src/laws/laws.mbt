///|
/// Clamp a TLS record size limit to `[64, 16384]` bytes.
pub fn clamp_record_limit(
  n : Int32,
) -> Int32 where {
  proof_ensure: r => valid_record_limit(r),
} {
  if n < 64 {
    64
  } else if n > 16384 {
    16384
  } else {
    n
  }
}

///|
/// Compute the remaining TLS handshake fragment bytes from `pos` to `stop`.
pub fn remaining_fragment_bytes(
  pos : Int32,
  stop : Int32,
) -> Int32 where {
  proof_require: pos >= 0 && stop >= 0 && pos <= stop,
  proof_ensure: r => r >= 0 && pos + r == stop,
} {
  stop - pos
}

///|
/// Verify that a TLS 1.x wire minor version lies in `[0, 4]`.
pub fn valid_tls_minor(
  minor : Int32,
) -> Bool where {
  proof_require: minor >= 0 && minor <= 4,
  proof_ensure: r => r,
} {
  minor >= 0 && minor <= 4
}

///|
/// Bound a DTLS 64-bit sliding anti-replay window bit offset into `[0, size)`.
pub fn window_bit_index(
  delta : Int32,
  size : Int32,
) -> Int32 where {
  proof_require: delta >= 0 && size > 0 && size <= 64 && delta < size,
  proof_ensure: r => valid_window_index(r, size),
} {
  delta
}

///|
/// Compute the TLS 1.3 encrypted record length (plaintext + inner content type
/// + padding + AEAD tag) guaranteed to stay within RFC 8446 §5.2's `16640`-byte ceiling.
pub fn tls13_encrypted_size(
  plain : Int32,
  padding : Int32,
  tag : Int32,
) -> Int32 where {
  proof_require: plain >= 0 &&
  padding >= 0 &&
  tag >= 0 &&
  tag <= 16 &&
  plain + 1 + padding + tag <= 16640,
  proof_ensure: r => valid_encrypted_size(r),
} {
  plain + 1 + padding + tag
}

///|
/// Check whether a 0-RTT ticket age falls within the accepted freshness window.
pub fn ticket_age_in_window(
  age : Int32,
  max_age : Int32,
  drift : Int32,
  tolerance : Int32,
) -> Bool where {
  proof_require: max_age >= 0 && tolerance >= 0,
  proof_ensure: r => !r || (age >= 0 && age <= max_age && drift <= tolerance),
} {
  age >= 0 && age <= max_age && drift <= tolerance
}

///|
/// Advance a handshake phase monotonically within `[0, 6]`.
pub fn advance_phase(
  current : Int32,
  target : Int32,
) -> Int32 where {
  proof_require: valid_phase(current) && valid_phase(target),
  proof_ensure: r => valid_phase(r) && r >= current,
} {
  if target > current {
    target
  } else {
    current
  }
}
