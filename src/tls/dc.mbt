// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9345 Delegated Credentials for TLS 1.3.

///|
/// Maximum delegated credential lifetime allowed by RFC 9345 §3 (7 days).
pub let max_dc_valid_seconds : Int32 = 7 * 24 * 60 * 60

///|
/// A delegated credential payload (RFC 9345 §3).
#derive(Eq, Debug)
pub(all) struct DelegatedCredential {
  valid_time : Int32
  expected_cert_verify_algorithm : Int32
  asn1_subject_public_key_info : Bytes
  algorithm : Int32
  signature : Bytes
}

///|
pub extend DelegatedCredential with Eq::{equal, not_equal}

///|
pub extend DelegatedCredential with Debug::{to_repr}

///|
fn dc_write_u32(buf : Buffer, value : Int32) -> Unit {
  buf.write_byte(((value >> 24) & 0xff).to_byte())
  buf.write_byte(((value >> 16) & 0xff).to_byte())
  buf.write_byte(((value >> 8) & 0xff).to_byte())
  buf.write_byte((value & 0xff).to_byte())
}

///|
fn dc_read_u32(r : @wire.Reader) -> Int32 raise @wire.Refused {
  let mut v = 0
  for _ in 0..<4 {
    v = (v << 8) | r.u8()
  }
  v
}

///|
/// Encode the unsigned `Credential` fields (RFC 9345 §3).
fn encode_dc_cred(
  valid_time : Int32,
  expected_alg : Int32,
  spki : BytesView,
) -> Bytes {
  let out = Buffer()
  dc_write_u32(out, valid_time)
  @wire.u16(out, expected_alg)
  @wire.u24(out, spki.length())
  out.write_bytesview(spki)
  out.to_bytes()
}

///|
/// Encode a complete `DelegatedCredential` structure.
pub fn encode_dc(dc : DelegatedCredential) -> Bytes {
  let out = Buffer()
  out.write_bytesview(
    encode_dc_cred(
      dc.valid_time,
      dc.expected_cert_verify_algorithm,
      dc.asn1_subject_public_key_info[:],
    )[:],
  )
  @wire.u16(out, dc.algorithm)
  @wire.u16(out, dc.signature.length())
  out.write_bytesview(dc.signature[:])
  out.to_bytes()
}

///|
/// Decode a `DelegatedCredential` structure, or `None` if malformed.
pub fn decode_dc(view : BytesView) -> DelegatedCredential? {
  @wire.try_decode(view, r => {
    let valid_time = dc_read_u32(r)
    let expected_cert_verify_algorithm = r.u16()
    let asn1_subject_public_key_info = r.vec(3, min=1).rest().to_owned()
    let algorithm = r.u16()
    let signature = r.vec(2, min=1).rest().to_owned()
    {
      valid_time,
      expected_cert_verify_algorithm,
      asn1_subject_public_key_info,
      algorithm,
      signature,
    }
  })
}

///|
/// Construct the exact bytes signed by the end-entity certificate key (RFC 9345 §4):
/// 64 spaces, `"TLS, server DelegatedCredentials"` or `"TLS, client DelegatedCredentials"`,
/// `0x00`, the leaf certificate DER, the encoded `Credential`, and the `SignatureScheme`.
pub fn dc_signed_message(
  is_server : Bool,
  leaf_cert_der : BytesView,
  valid_time : Int32,
  expected_alg : Int32,
  spki : BytesView,
  alg : Int32,
) -> Bytes {
  let context = if is_server {
    "TLS, server DelegatedCredentials"
  } else {
    "TLS, client DelegatedCredentials"
  }
  let out = Buffer()
  out.write_bytesview(Bytes::make(64, b'\x20')[:])
  out.write_bytesview(@utf8.encode(context)[:])
  out.write_byte(b'\x00')
  out.write_bytesview(leaf_cert_der)
  out.write_bytesview(encode_dc_cred(valid_time, expected_alg, spki)[:])
  @wire.u16(out, alg)
  out.to_bytes()
}

///|
/// Validate RFC 9345 lifetime, expiry, and `expected_cert_verify_algorithm` checks.
///
/// `cert_not_before_unix` and `now_unix` are explicit Unix timestamps in seconds.
pub fn dc_time_and_alg_valid(
  dc : DelegatedCredential,
  cert_not_before_unix : Int64,
  now_unix : Int64,
  offered_schemes : ArrayView[Int32],
) -> Bool {
  if dc.valid_time <= 0 || dc.valid_time > max_dc_valid_seconds {
    return false
  }
  let expires = cert_not_before_unix + dc.valid_time.to_int64()
  if now_unix > expires {
    return false
  }
  if offered_schemes.length() > 0 &&
    !offered_schemes.contains(dc.expected_cert_verify_algorithm) {
    return false
  }
  true
}

///|
/// Verify a delegated credential's signature against the leaf certificate's public key
/// in addition to lifetime and algorithm checks.
pub fn verify_dc(
  dc : DelegatedCredential,
  leaf : @x509.Cert,
  leaf_cert_der : BytesView,
  is_server : Bool,
  cert_not_before_unix : Int64,
  now_unix : Int64,
  offered_schemes : ArrayView[Int32],
) -> Bool {
  if !dc_time_and_alg_valid(dc, cert_not_before_unix, now_unix, offered_schemes) {
    return false
  }
  let msg = dc_signed_message(
    is_server,
    leaf_cert_der,
    dc.valid_time,
    dc.expected_cert_verify_algorithm,
    dc.asn1_subject_public_key_info[:],
    dc.algorithm,
  )
  verified(leaf, dc.algorithm, msg, dc.signature)
}
