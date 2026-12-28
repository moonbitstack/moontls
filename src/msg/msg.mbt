// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Which handshake message this is (RFC 8446 §4, and IANA's TLS
/// HandshakeType registry).
///
/// `Other` keeps a type this package has no codec for. A handshake message is
/// framed by a type and a 24-bit length, so one it does not understand can
/// still be measured, skipped and fed to the transcript — which is what a
/// receiver has to do, since the transcript hash covers every message whether
/// or not it was understood.
#derive(Eq, Debug)
pub(all) enum Kind {
  ClientHello
  ServerHello
  NewSessionTicket
  /// end_of_early_data, which closes a client's 0-RTT data (RFC 8446 §4.5).
  EndOfEarlyData
  /// compressed_certificate, a Certificate under one of RFC 8879's algorithms.
  CompressedCertificate
  EncryptedExtensions
  Certificate
  CertificateRequest
  CertificateVerify
  Finished
  KeyUpdate
  /// DTLS 1.2's stateless cookie exchange (RFC 6347 §4.2.1). It has no TLS counterpart.
  HelloVerifyRequest
  /// TLS 1.2's three (RFC 5246 §7.3); 1.3 folded them into the rest.
  ServerKeyExchange
  ServerHelloDone
  ClientKeyExchange
  /// A type this package has no codec for, kept as its number.
  Other(Int32)
}

///|
pub extend Kind with Eq::{equal, not_equal}

///|
pub extend Kind with Debug::{to_repr}

///|
/// The octet this message type goes on the wire as.
pub fn Kind::code(self : Kind) -> Int32 {
  match self {
    ClientHello => 1
    ServerHello => 2
    NewSessionTicket => 4
    EndOfEarlyData => 5
    CompressedCertificate => 25
    EncryptedExtensions => 8
    Certificate => 11
    CertificateRequest => 13
    CertificateVerify => 15
    Finished => 20
    KeyUpdate => 24
    HelloVerifyRequest => 3
    ServerKeyExchange => 12
    ServerHelloDone => 14
    ClientKeyExchange => 16
    Other(code) => code
  }
}

///|
/// The message type an octet names. Never fails: one without a codec here
/// becomes `Other`.
pub fn Kind::of(code : Int32) -> Kind {
  match code {
    1 => ClientHello
    2 => ServerHello
    4 => NewSessionTicket
    5 => EndOfEarlyData
    25 => CompressedCertificate
    8 => EncryptedExtensions
    11 => Certificate
    13 => CertificateRequest
    15 => CertificateVerify
    20 => Finished
    24 => KeyUpdate
    3 => HelloVerifyRequest
    12 => ServerKeyExchange
    14 => ServerHelloDone
    16 => ClientKeyExchange
    other => Other(other)
  }
}

// -------------------------------------------------------------- the framing

///|
/// Frame a handshake body: the message type, then a 24-bit big-endian length
/// (RFC 8446 §4).
pub fn frame(kind : Kind, body : BytesView) -> Bytes {
  let out = Buffer()
  out.write_byte(kind.code().to_byte())
  @wire.u24(out, body.length())
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// One handshake message's type and body, or `None` while the view is short of
/// a whole message.
///
/// The framing is all this reads. What a body means is the codec for that type,
/// below — which is why a message this package has no codec for still comes
/// back rather than failing.
pub fn unframe(view : BytesView) -> (Kind, Bytes)? {
  if view.length() < 4 {
    return None
  }
  let len = @wire.read_u24(view, 1)
  if view.length() < 4 + len {
    return None
  }
  Some((Kind::of(view[0].to_int()), view[4:4 + len].to_owned()))
}

// -------------------------------------------------------------- the messages
