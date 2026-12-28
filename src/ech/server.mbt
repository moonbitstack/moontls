// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9849 §7 server-side ECH decryption and accept_confirmation computation.

///|
/// Server-side ECH configuration paired with its static HPKE private key.
#derive(Eq, Debug)
pub(all) struct ServerKey {
  config : EchConfig
  secret_key : Bytes
}

///|
pub extend ServerKey with Eq::{equal, not_equal}

///|
pub extend ServerKey with Debug::{to_repr}

///|
/// Compute the 8-byte `accept_confirmation` signal (RFC 9849 §7.2):
/// `HKDF-Expand-Label(HKDF-Extract(0, client_inner_random), "ech accept confirmation", transcript_hash, 8)`.
pub fn accept_confirmation(
  client_inner_random : BytesView,
  transcript_hash : BytesView,
  digest~ : @keys.Digest = @keys.digest,
) -> Bytes {
  let zero = Bytes::make(digest.size(), b'\x00')
  let prk = @keys.extract(zero[:], client_inner_random, digest~)
  @keys.expand_label(
    prk[:],
    b"ech accept confirmation"[:],
    transcript_hash,
    len=accept_confirm_len,
    digest~,
  )
}

///|
/// Stamp `confirmation` into the last 8 bytes of a 32-byte `ServerHello.random`.
pub fn apply_accept_confirmation(
  server_random : BytesView,
  confirmation : BytesView,
) -> Bytes raise @alert.Alert {
  if server_random.length() != 32 || confirmation.length() != accept_confirm_len {
    raise @alert.fatal(InternalError)
  }
  let out = Buffer()
  out.write_bytesview(server_random[0:24])
  out.write_bytesview(confirmation[0:8])
  out.to_bytes()
}

///|
/// Attempt to decrypt an incoming outer ECH payload against the server's
/// configured `(EchConfig, server_sk)`. Returns `None` if `config_id` does not
/// match or decryption fails (allowing graceful outer-handshake + `retry_configs`).
pub fn decrypt_inner(
  config : EchConfig,
  server_sk : BytesView,
  outer : EchPayload,
  aad : BytesView,
) -> Bytes? {
  if outer.config_id != config.config_id {
    return None
  }
  if !config.cipher_suites.contains(outer.suite) {
    return None
  }
  let plain = hpke_open_inner(
    config,
    outer.suite,
    server_sk,
    outer.enc[:],
    aad,
    outer.payload[:],
  ) catch {
    _ => return None
  }
  Some(plain)
}

///|
/// Build an `encrypted_client_hello` EncryptedExtensions entry containing
/// `retry_configs` for ECH rejection fallback (RFC 9849 §7.1).
pub fn retry_configs_ext(configs : ArrayView[EchConfig]) -> @ext.Ext {
  { kind: EncryptedClientHello, data: encode_retry_configs(configs), }
}
