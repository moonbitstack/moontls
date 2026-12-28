// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9849 §6.1 HPKE bridge over @mooncrypt/hpke.

///|
/// Map ECH wire KEM/KDF/AEAD IDs to a `@hpke.Suite`, or `None` if unsupported.
pub fn hpke_suite_of(kem_id : Int32, cs : CipherSuite) -> @hpke.Suite? {
  let kem : @hpke.KemId? = match kem_id {
    0x0020 => Some(DhkemX25519HkdfSha256)
    0x0010 => Some(DhkemP256HkdfSha256)
    _ => None
  }
  let kdf : @hpke.KdfId? = match cs.kdf_id {
    0x0001 => Some(HkdfSha256)
    0x0002 => Some(HkdfSha384)
    0x0003 => Some(HkdfSha512)
    _ => None
  }
  let aead : @hpke.AeadId? = match cs.aead_id {
    0x0001 => Some(Aes128Gcm)
    0x0002 => Some(Aes256Gcm)
    0x0003 => Some(ChaCha20Poly1305)
    _ => None
  }
  match (kem, kdf, aead) {
    (Some(kem), Some(kdf), Some(aead)) => Some({ kem, kdf, aead, })
    _ => None
  }
}

///|
/// Compute the RFC 9849 §6.1 HPKE `info` string: `"tls ech\0" || ECHConfig`.
pub fn ech_info(config : EchConfig) -> Bytes {
  let out = Buffer()
  out.write_bytesview(b"tls ech\x00"[:])
  out.write_bytesview(config.encode()[:])
  out.to_bytes()
}

///|
/// Seal `encoded_inner` under `config` using ephemeral key seed `eph_sk`,
/// returning `(enc, payload)`.
pub fn hpke_seal_inner(
  config : EchConfig,
  cs : CipherSuite,
  eph_sk : BytesView,
  aad : BytesView,
  encoded_inner : BytesView,
) -> (Bytes, Bytes) raise @alert.Alert {
  guard hpke_suite_of(config.kem_id, cs) is Some(suite) else {
    raise @alert.fatal(IllegalParameter)
  }
  let info = ech_info(config)
  let (enc, ctx) = @hpke.setup_base_s_with(
    suite,
    config.public_key[:],
    info[:],
    eph_sk,
  ) catch {
    _ => raise @alert.fatal(InternalError)
  }
  let payload = ctx.seal(aad, encoded_inner) catch {
    _ => raise @alert.fatal(InternalError)
  }
  (enc, payload)
}

///|
/// Open an ECH payload on the server using the server's static KEM secret key.
pub fn hpke_open_inner(
  config : EchConfig,
  cs : CipherSuite,
  server_sk : BytesView,
  enc : BytesView,
  aad : BytesView,
  payload : BytesView,
) -> Bytes raise @alert.Alert {
  guard hpke_suite_of(config.kem_id, cs) is Some(suite) else {
    raise @alert.fatal(IllegalParameter)
  }
  let info = ech_info(config)
  let ctx = @hpke.setup_base_r(suite, enc, server_sk, info[:]) catch {
    _ => raise @alert.fatal(DecryptError)
  }
  ctx.open(aad, payload) catch {
    _ => raise @alert.fatal(DecryptError)
  }
}

///|
/// Check whether two byte slices match in constant time.
pub fn ct_eq(a : BytesView, b : BytesView) -> Bool {
  @spec.eq(a, b)
}
