// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9849 §5 client-side ECH payload codec, GREASE generation,
// retry_configs extraction, and accept_confirmation verification.

///|
/// `ECHClientHello` wire variant (`outer = 0`, `inner = 1`).
pub let ech_type_outer : Int32 = 0

///|
pub let ech_type_inner : Int32 = 1

///|
/// Length of the `accept_confirmation` sentinel in `ServerHello.random[24..32]`.
pub let accept_confirm_len : Int32 = 8

///|
/// Outer `encrypted_client_hello` extension payload (RFC 9849 §5).
#derive(Eq, Debug)
pub(all) struct EchPayload {
  suite : CipherSuite
  config_id : Int32
  enc : Bytes
  payload : Bytes
}

///|
pub extend EchPayload with Eq::{equal, not_equal}

///|
pub extend EchPayload with Debug::{to_repr}

///|
/// Encode an outer `ECHClientHello` extension payload.
pub fn EchPayload::encode_outer(self : EchPayload) -> Bytes {
  let out = Buffer()
  out.write_byte((ech_type_outer & 0xff).to_byte())
  @wire.u16(out, self.suite.kdf_id)
  @wire.u16(out, self.suite.aead_id)
  out.write_byte((self.config_id & 0xff).to_byte())
  @wire.u16(out, self.enc.length())
  out.write_bytesview(self.enc[:])
  @wire.u16(out, self.payload.length())
  out.write_bytesview(self.payload[:])
  out.to_bytes()
}

///|
/// Encode the inner `ECHClientHello` extension payload (`type = inner`, empty body).
pub fn encode_inner_marker() -> Bytes {
  b"\x01"
}

///|
/// Decode an outer `ECHClientHello` extension payload, or `None` if malformed.
pub fn decode_outer_payload(view : BytesView) -> EchPayload? {
  @wire.try_decode(view, r => {
    if r.u8() != ech_type_outer {
      raise @wire.Refused
    }
    let kdf_id = r.u16()
    let aead_id = r.u16()
    let config_id = r.u8()
    let enc = r.vec(2).rest().to_owned()
    let payload = r.vec(2, min=1).rest().to_owned()
    { suite: { kdf_id, aead_id, }, config_id, enc, payload, }
  })
}

///|
/// Build a GREASE ECH outer payload to prevent ossification when no real
/// `EchConfig` is available (RFC 9849 §6.2).
pub fn grease_ech(
  rand : (Int32) -> Bytes,
  payload_len~ : Int32 = 144,
) -> EchPayload {
  let id_byte = rand(1)[0].to_int()
  let safe_len = if payload_len < 16 { 16 } else { payload_len }
  {
    suite: CipherSuite::hkdf_sha256_aes128(),
    config_id: id_byte,
    enc: rand(32),
    payload: rand(safe_len),
  }
}

///|
/// Encrypt `encoded_inner` into an `EchPayload` using the first supported cipher
/// suite advertised in `config`.
pub fn encrypt_inner(
  config : EchConfig,
  eph_sk : BytesView,
  aad : BytesView,
  encoded_inner : BytesView,
) -> EchPayload raise @alert.Alert {
  let selected = for cs in config.cipher_suites {
    if hpke_suite_of(config.kem_id, cs) is Some(_) {
      break Some(cs)
    }
  } nobreak {
    None
  }
  guard selected is Some(cs) else { raise @alert.fatal(IllegalParameter) }
  let (enc, payload) = hpke_seal_inner(config, cs, eph_sk, aad, encoded_inner)
  { suite: cs, config_id: config.config_id, enc, payload, }
}

///|
/// Verify the server's 8-byte `accept_confirmation` embedded in
/// `ServerHello.random[24..32]` in constant time (RFC 9849 §7.2).
pub fn verify_accept_confirmation(
  server_hello_random : BytesView,
  expected : BytesView,
) -> Bool {
  if server_hello_random.length() != 32 ||
    expected.length() != accept_confirm_len {
    return false
  }
  ct_eq(server_hello_random[24:32], expected)
}

///|
/// Encode `retry_configs` for the server's EncryptedExtensions response when
/// rejecting ECH (RFC 9849 §7.1).
pub fn encode_retry_configs(configs : ArrayView[EchConfig]) -> Bytes {
  encode_config_list(configs)
}

///|
/// Extract authenticated `retry_configs` from the server's
/// `encrypted_client_hello` EncryptedExtensions payload.
pub fn extract_retry_configs(view : BytesView) -> Array[EchConfig]? {
  decode_config_list(view)
}
