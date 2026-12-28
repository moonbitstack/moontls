// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9849 §4 EchConfig / EchConfigList codec (compatible with DNS HTTPS `ech`).

///|
/// ECH draft-13 / RFC 9849 version code.
pub let ech_version : Int32 = 0xfe0d

///|
/// Extension code point for `encrypted_client_hello` (RFC 9849 §5).
pub let ech_extension : Int32 = 0xfe0d

///|
/// Extension code point for `ech_outer_extensions` (RFC 9849 §5).
pub let ech_outer_extensions : Int32 = 0xfd00

///|
/// One HPKE symmetric cipher suite listed in an `EchConfig`.
#derive(Eq, Debug)
pub(all) struct CipherSuite {
  kdf_id : Int32
  aead_id : Int32
}

///|
pub extend CipherSuite with Eq::{equal, not_equal}

///|
pub extend CipherSuite with Debug::{to_repr}

///|
/// Parsed `ECHConfig` (RFC 9849 §4).
#derive(Eq, Debug)
pub(all) struct EchConfig {
  config_id : Int32
  kem_id : Int32
  public_key : Bytes
  cipher_suites : Array[CipherSuite]
  maximum_name_length : Int32
  public_name : String
  extensions : Array[@ext.Ext]
}

///|
pub extend EchConfig with Eq::{equal, not_equal}

///|
pub extend EchConfig with Debug::{to_repr}

///|
/// Construct the default X25519 + HKDF-SHA256 + AES-128-GCM ECH cipher suite.
pub fn CipherSuite::hkdf_sha256_aes128() -> CipherSuite {
  { kdf_id: 0x0001, aead_id: 0x0001, }
}

///|
/// Construct the X25519 + HKDF-SHA256 + ChaCha20-Poly1305 ECH cipher suite.
pub fn CipherSuite::hkdf_sha256_chacha() -> CipherSuite {
  { kdf_id: 0x0001, aead_id: 0x0003, }
}

///|
/// Encode the body of a single `ECHConfigContents` (without version/length prefix).
pub fn EchConfig::encode_contents(self : EchConfig) -> Bytes {
  let out = Buffer()
  out.write_byte((self.config_id & 0xff).to_byte())
  @wire.u16(out, self.kem_id)
  @wire.u16(out, self.public_key.length())
  out.write_bytesview(self.public_key[:])
  @wire.u16(out, self.cipher_suites.length() * 4)
  for cs in self.cipher_suites {
    @wire.u16(out, cs.kdf_id)
    @wire.u16(out, cs.aead_id)
  }
  out.write_byte((self.maximum_name_length & 0xff).to_byte())
  let name = @utf8.encode(self.public_name)
  out.write_byte((name.length() & 0xff).to_byte())
  out.write_bytesview(name[:])
  out.write_bytesview(@ext.encode(self.extensions[:])[:])
  out.to_bytes()
}

///|
/// Encode a single `ECHConfig` (`version || length || contents`).
pub fn EchConfig::encode(self : EchConfig) -> Bytes {
  let contents = self.encode_contents()
  let out = Buffer()
  @wire.u16(out, ech_version)
  @wire.u16(out, contents.length())
  out.write_bytesview(contents[:])
  out.to_bytes()
}

///|
/// Encode an `ECHConfigList` (RFC 9849 §4).
pub fn encode_config_list(configs : ArrayView[EchConfig]) -> Bytes {
  let body = Buffer()
  for cfg in configs {
    body.write_bytesview(cfg.encode()[:])
  }
  let raw = body.to_bytes()
  let out = Buffer()
  @wire.u16(out, raw.length())
  out.write_bytesview(raw[:])
  out.to_bytes()
}

///|
/// Decode an `ECHConfigList`, skipping unrecognized versions as RFC 9849 §4
/// requires and returning `None` if the list framing itself is malformed.
pub fn decode_config_list(view : BytesView) -> Array[EchConfig]? {
  @wire.try_decode(view, r => {
    let list = r.vec(2, min=4)
    let out : Array[EchConfig] = []
    while !list.is_empty() {
      let version = list.u16()
      let contents = list.vec(2)
      if version != ech_version {
        continue
      }
      let config_id = contents.u8()
      let kem_id = contents.u16()
      let public_key = contents.vec(2, min=1).rest().to_owned()
      let cs_reader = contents.vec(2, min=4, unit=4)
      let cipher_suites : Array[CipherSuite] = []
      while !cs_reader.is_empty() {
        let kdf_id = cs_reader.u16()
        let aead_id = cs_reader.u16()
        cipher_suites.push({ kdf_id, aead_id, })
      }
      let maximum_name_length = contents.u8()
      let public_name = @utf8.decode_lossy(contents.vec(1, min=1).rest())
      let extensions = if contents.is_empty() {
        []
      } else {
        @ext.decode(contents.rest())
      }
      out.push({
        config_id,
        kem_id,
        public_key,
        cipher_suites,
        maximum_name_length,
        public_name,
        extensions,
      })
    }
    out
  })
}
