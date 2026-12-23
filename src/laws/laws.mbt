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
/// Compute the remaining TLS handshake fragment bytes from `pos` to `len`.
pub fn remaining_fragment_bytes(
  pos : Int32,
  len : Int32,
) -> Int32 where {
  proof_require: pos >= 0 && len >= 0 && pos <= len,
  proof_ensure: r => r >= 0 && pos + r == len,
} {
  len - pos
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
