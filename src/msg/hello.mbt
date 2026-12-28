// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A ClientHello (RFC 8446 §4.1.2; RFC 5246 §7.4.1.2 for TLS 1.2).
///
/// `version` is the legacy_version: `0x0303` from a TLS 1.3 client, whose real offer is in
/// supported_versions, and the highest version a TLS 1.2 client speaks. `compression` is the
/// list of compression methods, which TLS 1.3 fixes at the null method alone.
#derive(Eq, Debug)
pub(all) struct Hello {
  version : Int32
  random : Bytes
  session_id : Bytes
  /// DTLS 1.2's anti-spoofing cookie (RFC 6347 §4.2.1). TLS and DTLS 1.3 carry the cookie as an
  /// extension instead, so this is empty there and the field is not on the wire at all.
  cookie : Bytes
  suites : Array[Int32]
  compression : Bytes
  extensions : Array[@ext.Ext]
}

///|
pub extend Hello with Eq::{equal, not_equal}

///|
pub extend Hello with Debug::{to_repr}

///|
/// Encode a ClientHello as a whole handshake message.
///
/// `cookie` writes DTLS 1.2's `cookie` field (RFC 6347 §4.2.1), which no other version has: a
/// DTLS 1.2 server reads the field whatever it holds, so a hello without it is a hello whose
/// cipher suite list starts where the cookie length should be, and one it cannot parse.
pub fn hello(ch : Hello, cookie~ : Bool = false) -> Bytes {
  let body = Buffer()
  @wire.u16(body, ch.version)
  body.write_bytesview(ch.random)
  body.write_byte(ch.session_id.length().to_byte())
  body.write_bytesview(ch.session_id)
  if cookie {
    body.write_byte(ch.cookie.length().to_byte())
    body.write_bytesview(ch.cookie)
  }
  @wire.u16(body, ch.suites.length() * 2)
  for suite in ch.suites {
    @wire.u16(body, suite)
  }
  body.write_byte(ch.compression.length().to_byte())
  body.write_bytesview(ch.compression)
  body.write_bytesview(@ext.encode(ch.extensions[:]))
  frame(ClientHello, body.to_bytes()[:])
}

///|
/// A legacy_session_id: at most 32 octets in every version.
fn read_session_id(r : @wire.Reader) -> Bytes raise @wire.Refused {
  let id = r.vec(1).rest()
  if id.length() > 32 {
    raise @wire.Refused
  }
  id.to_owned()
}

///|
/// The extension block that ends a hello, or none at all: a TLS 1.2 hello may stop before it.
fn read_tail(r : @wire.Reader) -> Array[@ext.Ext] raise @wire.Refused {
  if r.is_empty() {
    return []
  }
  @ext.decode(r.rest())
}

///|
/// Decode a ClientHello from a handshake body, or `None` when it does not fit its lengths: a
/// suite list empty or of odd length, no compression method, a session_id past 32 octets.
pub fn read_hello(body : BytesView, cookie~ : Bool = false) -> Hello? {
  @wire.try_decode(body, r => {
    let version = r.u16()
    let random = r.take(32).to_owned()
    let session_id = read_session_id(r)
    let value = if cookie { r.vec(1).rest().to_owned() } else { b"" }
    let suites = r.vec(2, min=2, unit=2).codes()
    let compression = r.vec(1, min=1).rest().to_owned()
    let extensions = read_tail(r)
    {
      version,
      random,
      session_id,
      cookie: value,
      suites,
      compression,
      extensions,
    }
  })
}

///|
/// A HelloVerifyRequest (RFC 6347 §4.2.1): the server's version and the cookie the client has to
/// echo in its next ClientHello.
///
/// It is not in the transcript and does not advance the handshake — it is the answer to a hello
/// the server decided not to keep any state for.
pub fn hello_verify_request(version : Int32, cookie : BytesView) -> Bytes {
  let body = Buffer()
  @wire.u16(body, version)
  body.write_byte(cookie.length().to_byte())
  body.write_bytesview(cookie)
  frame(HelloVerifyRequest, body.to_bytes()[:])
}

///|
/// The cookie a HelloVerifyRequest carries, or `None` when the body does not fit its lengths.
pub fn read_hello_verify_request(body : BytesView) -> Bytes? {
  @wire.try_decode(body, r => {
    let _ = r.u16()
    r.vec(1).rest().to_owned()
  })
}

///|
/// A ServerHello (RFC 8446 §4.1.3): one chosen cipher suite and one compression method, both
/// of which TLS 1.3 fixes, the version at `0x0303` and the method at null.
#derive(Eq, Debug)
pub(all) struct Server {
  version : Int32
  random : Bytes
  session_id : Bytes
  suite : Int32
  compression : Int32
  extensions : Array[@ext.Ext]
}

///|
pub extend Server with Eq::{equal, not_equal}

///|
pub extend Server with Debug::{to_repr}

///|
/// Encode a ServerHello as a whole handshake message.
pub fn server_hello(sh : Server) -> Bytes {
  let body = Buffer()
  @wire.u16(body, sh.version)
  body.write_bytesview(sh.random)
  body.write_byte(sh.session_id.length().to_byte())
  body.write_bytesview(sh.session_id)
  @wire.u16(body, sh.suite)
  body.write_byte(sh.compression.to_byte())
  body.write_bytesview(@ext.encode(sh.extensions[:]))
  frame(ServerHello, body.to_bytes()[:])
}

///|
/// Decode a ServerHello from a handshake body, or `None` when it does not fit its lengths.
pub fn read_server_hello(body : BytesView) -> Server? {
  @wire.try_decode(body, r => {
    let version = r.u16()
    let random = r.take(32).to_owned()
    let session_id = read_session_id(r)
    let suite = r.u16()
    let compression = r.u8()
    let extensions = read_tail(r)
    { version, random, session_id, suite, compression, extensions, }
  })
}

///|
/// An EncryptedExtensions body (RFC 8446 §4.3.1): an extension list, and the
/// first message the server sends under handshake encryption.
///
/// It carries every negotiated extension not needed to establish the
/// cryptographic context — the selected ALPN protocol, and for a QUIC server
/// the `quic_transport_parameters` RFC 9001 §8.2 requires.
pub fn encrypted_extensions(exts : ArrayView[@ext.Ext]) -> Bytes {
  @ext.encode(exts)
}

///|
/// Decode an EncryptedExtensions body, or `None` if it is truncated.
pub fn read_encrypted_extensions(body : BytesView) -> Array[@ext.Ext]? {
  Some(@ext.decode(body)) catch {
    @wire.Refused => None
  }
}
