// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The TLS 1.3 version code `supported_versions` selects (RFC 8446 §4.2.1).
pub let version_13 : Int32 = 0x0304

///|
/// The code DTLS 1.3 is named by in `supported_versions` (RFC 9147 §4.2.1). DTLS has its own
/// numbers for the versions it shares with TLS, and 1.3 is no exception: a ClientHello over a
/// datagram that lists 0x0304 is not offering DTLS 1.3 at all, and no other implementation
/// accepts a datagram handshake that names it that way.
pub let version_13_datagram : Int32 = 0xfefc

///|
/// x25519, the group RFC 8446 §4.2.7 lists first and TLS 1.3 offers first.
pub let x25519 : Int32 = 0x001d

///|
/// secp256r1 (NIST P-256).
pub let secp256r1 : Int32 = 0x0017

///|
/// secp384r1 (NIST P-384).
pub let secp384r1 : Int32 = 0x0018

///|
/// secp521r1 (NIST P-521).
pub let secp521r1 : Int32 = 0x0019

///|
/// x448 (RFC 7748).
pub let x448 : Int32 = 0x001e

///|
/// brainpoolP256r1 (RFC 7027), a TLS 1.2 key-exchange group.
pub let brainpool_p256 : Int32 = 0x001a

///|
/// brainpoolP384r1 (RFC 7027).
pub let brainpool_p384 : Int32 = 0x001b

///|
/// brainpoolP512r1 (RFC 7027).
pub let brainpool_p512 : Int32 = 0x001c

///|
/// brainpoolP256r1tls13 (RFC 8734 §2): the same curve under the code point TLS 1.3 negotiates it by.
pub let brainpool_p256_tls13 : Int32 = 0x001f

///|
/// brainpoolP384r1tls13 (RFC 8734 §2).
pub let brainpool_p384_tls13 : Int32 = 0x0020

///|
/// brainpoolP512r1tls13 (RFC 8734 §2).
pub let brainpool_p512_tls13 : Int32 = 0x0021

///|
/// X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem): ML-KEM-768 and X25519 in one share, the ML-KEM
/// half first. What browsers offer first.
pub let x25519mlkem768 : Int32 = 0x11ec

///|
/// SecP256r1MLKEM768: P-256 and ML-KEM-768, the curve half first.
pub let secp256r1mlkem768 : Int32 = 0x11eb

///|
/// SecP384r1MLKEM1024: P-384 and ML-KEM-1024, the curve half first.
pub let secp384r1mlkem1024 : Int32 = 0x11ed

///|
/// ML-KEM alone (draft-ietf-tls-mlkem), by parameter set.
pub let mlkem512 : Int32 = 0x0200

///|
pub let mlkem768 : Int32 = 0x0201

///|
pub let mlkem1024 : Int32 = 0x0202

///|
/// The five finite-field groups of RFC 7919, by size.
pub let ffdhe2048 : Int32 = 0x0100

///|
pub let ffdhe3072 : Int32 = 0x0101

///|
pub let ffdhe4096 : Int32 = 0x0102

///|
pub let ffdhe6144 : Int32 = 0x0103

///|
pub let ffdhe8192 : Int32 = 0x0104

///|
/// rsa_pss_rsae_sha256, the signature scheme RFC 8446 §9.1 requires.
pub let rsa_pss_rsae_sha256 : Int32 = 0x0804

///|
/// ecdsa_secp256r1_sha256, the other scheme §9.1 requires.
pub let ecdsa_secp256r1_sha256 : Int32 = 0x0403

///|
/// ecdsa_secp384r1_sha384 (RFC 8446 §4.2.3).
pub let ecdsa_secp384r1_sha384 : Int32 = 0x0503

///|
/// ecdsa_secp521r1_sha512.
pub let ecdsa_secp521r1_sha512 : Int32 = 0x0603

///|
/// ecdsa_brainpoolP256r1tls13_sha256 (RFC 8734).
pub let ecdsa_brainpool_p256 : Int32 = 0x081a

///|
/// ecdsa_brainpoolP384r1tls13_sha384 (RFC 8734).
pub let ecdsa_brainpool_p384 : Int32 = 0x081b

///|
/// ecdsa_brainpoolP512r1tls13_sha512 (RFC 8734).
pub let ecdsa_brainpool_p512 : Int32 = 0x081c

///|
/// rsa_pss_rsae_sha384.
pub let rsa_pss_rsae_sha384 : Int32 = 0x0805

///|
/// rsa_pss_rsae_sha512.
pub let rsa_pss_rsae_sha512 : Int32 = 0x0806

///|
/// rsa_pss_pss_sha256 (RFC 8446 §4.2.3): RSASSA-PSS by a key whose certificate names RSASSA-PSS
/// rather than rsaEncryption.
pub let rsa_pss_pss_sha256 : Int32 = 0x0809

///|
/// rsa_pss_pss_sha384.
pub let rsa_pss_pss_sha384 : Int32 = 0x080a

///|
/// rsa_pss_pss_sha512.
pub let rsa_pss_pss_sha512 : Int32 = 0x080b

///|
/// ed25519.
pub let ed25519 : Int32 = 0x0807

///|
/// mldsa44 (draft-ietf-tls-mldsa).
pub let mldsa44 : Int32 = 0x0904

///|
/// mldsa65 (draft-ietf-tls-mldsa).
pub let mldsa65 : Int32 = 0x0905

///|
/// mldsa87 (draft-ietf-tls-mldsa).
pub let mldsa87 : Int32 = 0x0906

///|
/// rsa_pkcs1_sha256: not for a TLS 1.3 handshake signature (RFC 8446 §4.2.3), but what most
/// certificate chains are signed with, which the same list speaks for when no
/// signature_algorithms_cert is sent.
pub let rsa_pkcs1_sha256 : Int32 = 0x0401

///|
/// rsa_pkcs1_sha384, for certificates only.
pub let rsa_pkcs1_sha384 : Int32 = 0x0501

///|
/// rsa_pkcs1_sha512, for certificates only.
pub let rsa_pkcs1_sha512 : Int32 = 0x0601

///|
/// rsa_pkcs1_sha224, which TLS 1.2 alone has.
pub let rsa_pkcs1_sha224 : Int32 = 0x0301

///|
/// rsa_pkcs1_sha1: what a TLS 1.2 client means by leaving signature_algorithms out. RFC 9155 forbids
/// it in new work.
pub let rsa_pkcs1_sha1 : Int32 = 0x0201

///|
/// ecdsa_sha224, which TLS 1.2 alone has.
pub let ecdsa_sha224 : Int32 = 0x0303

///|
/// ecdsa_sha1, `rsa_pkcs1_sha1`'s counterpart.
pub let ecdsa_sha1 : Int32 = 0x0203

///|
/// dsa_sha256 (RFC 5246 §7.4.1.4.1). DSA signs in TLS 1.2 only; TLS 1.3 dropped it.
pub let dsa_sha256 : Int32 = 0x0402

///|
/// dsa_sha384.
pub let dsa_sha384 : Int32 = 0x0502

///|
/// dsa_sha512.
pub let dsa_sha512 : Int32 = 0x0602

///|
/// dsa_sha224.
pub let dsa_sha224 : Int32 = 0x0302

///|
/// dsa_sha1, which RFC 9155 forbids in new work.
pub let dsa_sha1 : Int32 = 0x0202

///|
/// HTTP/3's ALPN identifier (RFC 9114 §3.1).
pub let h3 : String = "h3"

///|
/// HTTP/2 over TLS's ALPN identifier (RFC 7540 §3.3).
pub let h2 : String = "h2"

///|
/// HTTP/1.1's ALPN identifier (RFC 7301 §6).
pub let http11 : String = "http/1.1"

// ---------------------------------------------------------------- the list

///|
/// A ClientHello's `supported_versions` payload (RFC 8446 §4.2.1): a one-octet
/// length, then each version as two octets, most preferred first.
pub fn versions(offered : ArrayView[Int32]) -> Bytes {
  let inner = Buffer()
  for v in offered {
    @wire.u16(inner, v)
  }
  let body = inner.to_bytes()
  let out = Buffer()
  out.write_byte((body.length() & 0xff).to_byte())
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// The versions such a payload offers, in order (`versions<2..254>`).
pub fn read_versions(view : BytesView) -> Array[Int32]? {
  @wire.try_decode(view, r => r.vec(1, min=2, unit=2).codes())
}

///|
/// A ServerHello's `supported_versions` payload: the selected version alone,
/// with no list prefix (RFC 8446 §4.2.1).
pub fn selected_version(version : Int32) -> Bytes {
  let out = Buffer()
  @wire.u16(out, version)
  out.to_bytes()
}

///|
/// The version such a payload selected, or `None` if it is not two octets.
pub fn read_selected_version(view : BytesView) -> Int32? {
  if view.length() != 2 {
    return None
  }
  Some(@wire.read_u16(view, 0))
}

///|
/// A `supported_groups` payload (RFC 8446 §4.2.7).
pub fn groups(offered : ArrayView[Int32]) -> Bytes {
  u16_list(offered)
}

///|
/// The groups such a payload offers.
pub fn read_groups(view : BytesView) -> Array[Int32]? {
  read_u16_list(view)
}

///|
/// A `signature_algorithms` payload (RFC 8446 §4.2.3).
pub fn schemes(offered : ArrayView[Int32]) -> Bytes {
  u16_list(offered)
}

///|
/// The schemes such a payload offers.
pub fn read_schemes(view : BytesView) -> Array[Int32]? {
  read_u16_list(view)
}

///|
/// An ALPN `ProtocolNameList` payload (RFC 7301 §3.1): a two-octet length of
/// the name list, then each protocol as a one-octet length and its octets.
pub fn protocols(names : ArrayView[String]) -> Bytes {
  let inner = Buffer()
  for name in names {
    let octets = @utf8.encode(name)
    inner.write_byte((octets.length() & 0xff).to_byte())
    inner.write_bytesview(octets)
  }
  let body = inner.to_bytes()
  let out = Buffer()
  @wire.u16(out, body.length())
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// The protocol names such a payload carries: at least one, none empty (RFC 7301 §3.1).
pub fn read_protocols(view : BytesView) -> Array[String]? {
  @wire.try_decode(view, r => {
    let list = r.vec(2, min=2)
    let names = []
    while !list.is_empty() {
      names.push(@utf8.decode_lossy(list.vec(1, min=1).rest()))
    }
    names
  })
}

///|
/// One `KeyShareEntry`: the named group, the key's length, then the key
/// (RFC 8446 §4.2.8).
pub fn share(group : Int32, key : BytesView) -> Bytes {
  let out = Buffer()
  @wire.u16(out, group)
  @wire.u16(out, key.length())
  out.write_bytesview(key)
  out.to_bytes()
}

///|
/// One `KeyShareEntry` off `r`: the group and its key. An empty key is read rather than refused
/// here: it is not a valid key for any group, and RFC 8446 §4.2.8 makes that the group's
/// illegal_parameter, which is what OpenSSL and tlsfuzzer have, not a decode_error.
fn read_entry(r : @wire.Reader) -> (Int32, Bytes) raise @wire.Refused {
  let group = r.u16()
  (group, r.vec(2).rest().to_owned())
}

///|
/// A ServerHello's `key_share` payload: one `KeyShareEntry`.
pub fn selected_share(group : Int32, key : BytesView) -> Bytes {
  share(group, key)
}

///|
/// The group and key such a payload selected: one entry and nothing after it.
pub fn read_selected_share(view : BytesView) -> (Int32, Bytes)? {
  @wire.try_decode(view, read_entry)
}

///|
/// A ClientHello's `key_share` payload: the `client_shares` length, then the
/// `KeyShareEntry` list.
pub fn shares(entries : ArrayView[(Int32, Bytes)]) -> Bytes {
  let inner = Buffer()
  for e in entries {
    inner.write_bytesview(share(e.0, e.1[:]))
  }
  let body = inner.to_bytes()
  let out = Buffer()
  @wire.u16(out, body.length())
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// The shares such a payload offers, in order; an empty list asks the server to pick a group
/// and retry (RFC 8446 §4.2.8).
pub fn read_shares(view : BytesView) -> Array[(Int32, Bytes)]? {
  @wire.try_decode(view, r => {
    let list = r.vec(2)
    let out = []
    while !list.is_empty() {
      out.push(read_entry(list))
    }
    out
  })
}
