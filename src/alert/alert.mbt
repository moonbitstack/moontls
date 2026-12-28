// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// An alert's level (RFC 8446 §6).
///
/// TLS 1.3 acts on the description rather than the level: only `CloseNotify`
/// and `UserCanceled` leave a connection usable, whichever level carries them.
/// The level is still on the wire, so it is still read and written.
#derive(Eq, Debug)
pub(all) enum Level {
  Warning
  Fatal
}

///|
pub extend Level with Eq::{equal, not_equal}

///|
pub extend Level with Debug::{to_repr}

///|
/// The octet this level goes on the wire as.
pub fn Level::code(self : Level) -> Int32 {
  match self {
    Warning => 1
    Fatal => 2
  }
}

///|
/// The level an octet names, or `None` for one RFC 8446 does not assign.
pub fn Level::of(code : Int32) -> Level? {
  match code {
    1 => Some(Warning)
    2 => Some(Fatal)
    _ => None
  }
}

///|
/// What an endpoint says went wrong (RFC 8446 §6.1, §6.2).
///
/// The description is the only diagnostic a peer ever receives, so it is what
/// makes a failed handshake readable from the other end — a connection that
/// simply goes away tells the client nothing.
///
/// `Other` carries a code the RFC does not assign. An unrecognised description
/// still arrives, and dropping the number would lose the only thing it said.
#derive(Eq, Debug)
pub(all) enum Kind {
  /// The sender is done writing — a clean shutdown, not a failure.
  CloseNotify
  /// A message arrived that the state machine was not waiting for, or out of order.
  UnexpectedMessage
  /// A record failed to decrypt or to authenticate.
  BadRecordMac
  /// A record's plaintext ran past the 2^14-octet limit.
  RecordOverflow
  /// No parameters both endpoints support — no shared group, suite or signature scheme.
  HandshakeFailure
  /// A certificate was corrupt, or carried a signature that did not verify.
  BadCertificate
  /// The certificate was of a type the receiver does not support.
  UnsupportedCertificate
  /// The signer revoked the certificate.
  CertificateRevoked
  /// The certificate has expired, or is not yet valid.
  CertificateExpired
  /// Some other problem with the certificate, with no more precise description.
  CertificateUnknown
  /// A field was well-formed on its own but contradicts the rest of the message.
  IllegalParameter
  /// The chain verified but ended at no trusted anchor.
  UnknownCa
  /// The certificate verified, but the receiver declines to proceed with this peer.
  AccessDenied
  /// A message could not be parsed: a length overran, or a field was out of range.
  DecodeError
  /// A handshake signature or a Finished MAC failed to verify.
  DecryptError
  /// The peer offered no protocol version this endpoint supports.
  ProtocolVersion
  /// handshake_failure, narrowed: the peer's parameters are weaker than accepted.
  InsufficientSecurity
  /// A local failure, unrelated to the peer or to the protocol.
  InternalError
  /// The peer fell back to an older version for an unacceptable reason.
  InappropriateFallback
  /// The handshake is being abandoned for a reason outside the protocol.
  UserCanceled
  /// A peer asked to renegotiate a TLS 1.2 connection, which this library does not do.
  NoRenegotiation
  /// A message lacked an extension RFC 8446 §9.2 makes mandatory for it.
  MissingExtension
  /// A server sent back an extension the ClientHello never offered.
  UnsupportedExtension
  /// No server exists for the name `server_name` asked for.
  UnrecognizedName
  /// The stapled OCSP response was invalid.
  BadCertificateStatusResponse
  /// The PSK identity offered is unknown and no full handshake will be run.
  UnknownPskIdentity
  /// The client sent no certificate where the server requires one.
  CertificateRequired
  /// None of the ALPN protocols offered is one this server speaks (RFC 7301 §3.2).
  NoApplicationProtocol
  /// A description RFC 8446 does not assign, carried through as its number.
  Other(Int32)
}

///|
pub extend Kind with Eq::{equal, not_equal}

///|
pub extend Kind with Debug::{to_repr}

///|
/// The octet this description goes on the wire as.
pub fn Kind::code(self : Kind) -> Int32 {
  match self {
    CloseNotify => 0
    UnexpectedMessage => 10
    BadRecordMac => 20
    RecordOverflow => 22
    HandshakeFailure => 40
    BadCertificate => 42
    UnsupportedCertificate => 43
    CertificateRevoked => 44
    CertificateExpired => 45
    CertificateUnknown => 46
    IllegalParameter => 47
    UnknownCa => 48
    AccessDenied => 49
    DecodeError => 50
    DecryptError => 51
    ProtocolVersion => 70
    InsufficientSecurity => 71
    InternalError => 80
    InappropriateFallback => 86
    UserCanceled => 90
    NoRenegotiation => 100
    MissingExtension => 109
    UnsupportedExtension => 110
    UnrecognizedName => 112
    BadCertificateStatusResponse => 113
    UnknownPskIdentity => 115
    CertificateRequired => 116
    NoApplicationProtocol => 120
    Other(code) => code
  }
}

///|
/// The description's name as RFC 8446 §6 writes it; an unassigned one is `alert_<code>`.
pub fn Kind::name(self : Kind) -> String {
  match self {
    CloseNotify => "close_notify"
    UnexpectedMessage => "unexpected_message"
    BadRecordMac => "bad_record_mac"
    RecordOverflow => "record_overflow"
    HandshakeFailure => "handshake_failure"
    BadCertificate => "bad_certificate"
    UnsupportedCertificate => "unsupported_certificate"
    CertificateRevoked => "certificate_revoked"
    CertificateExpired => "certificate_expired"
    CertificateUnknown => "certificate_unknown"
    IllegalParameter => "illegal_parameter"
    UnknownCa => "unknown_ca"
    AccessDenied => "access_denied"
    DecodeError => "decode_error"
    DecryptError => "decrypt_error"
    ProtocolVersion => "protocol_version"
    InsufficientSecurity => "insufficient_security"
    InternalError => "internal_error"
    InappropriateFallback => "inappropriate_fallback"
    UserCanceled => "user_canceled"
    NoRenegotiation => "no_renegotiation"
    MissingExtension => "missing_extension"
    UnsupportedExtension => "unsupported_extension"
    UnrecognizedName => "unrecognized_name"
    BadCertificateStatusResponse => "bad_certificate_status_response"
    UnknownPskIdentity => "unknown_psk_identity"
    CertificateRequired => "certificate_required"
    NoApplicationProtocol => "no_application_protocol"
    Other(code) => "alert_\{code}"
  }
}

///|
/// The description an octet names. Never fails: one the RFC does not assign
/// becomes `Other`.
pub fn Kind::of(code : Int32) -> Kind {
  match code {
    0 => CloseNotify
    10 => UnexpectedMessage
    20 => BadRecordMac
    22 => RecordOverflow
    40 => HandshakeFailure
    42 => BadCertificate
    43 => UnsupportedCertificate
    44 => CertificateRevoked
    45 => CertificateExpired
    46 => CertificateUnknown
    47 => IllegalParameter
    48 => UnknownCa
    49 => AccessDenied
    50 => DecodeError
    51 => DecryptError
    70 => ProtocolVersion
    71 => InsufficientSecurity
    80 => InternalError
    86 => InappropriateFallback
    90 => UserCanceled
    100 => NoRenegotiation
    109 => MissingExtension
    110 => UnsupportedExtension
    112 => UnrecognizedName
    113 => BadCertificateStatusResponse
    115 => UnknownPskIdentity
    116 => CertificateRequired
    120 => NoApplicationProtocol
    other => Other(other)
  }
}

///|
/// Whether this description ends the connection (RFC 8446 §6.1).
///
/// Everything but `CloseNotify` and `UserCanceled`, whatever level the sender
/// put on it — the level is advisory and the description is not.
pub fn Kind::is_fatal(self : Kind) -> Bool {
  self != CloseNotify && self != UserCanceled
}

///|
/// An alert (RFC 8446 §6).
///
/// It is also the error a handshake raises, so one value carries both the
/// reason a caller branches on and the two octets to put on the wire.
#derive(Eq, Debug)
pub(all) suberror Alert {
  Alert(level~ : Level, kind~ : Kind)
}

///|
pub extend Alert with Eq::{equal, not_equal}

///|
pub extend Alert with Debug::{to_repr}

///|
/// `fatal alert handshake_failure (40)`: what an error message needs, the level, the name and the
/// number a packet capture shows.
pub impl Show for Alert with fn output(self, logger) {
  let Alert(level~, kind~) = self
  let word = match level {
    Warning => "warning"
    Fatal => "fatal"
  }
  logger.write_string("\{word} alert \{kind.name()} (\{kind.code()})")
}

///|
pub extend Alert with Show::{output, to_string}

///|
/// Classify an alert for upstream retry, backpressure, and breaker policies.
pub impl @moonward.ErrorClassified for Alert with fn error_class(self) {
  let Alert(kind~, ..) = self
  match kind {
    InternalError => @moonward.Broken
    CloseNotify | UserCanceled => @moonward.Refused
    _ => @moonward.Refused
  }
}

///|
pub extend Alert with @moonward.ErrorClassified::{error_class}

///|
/// A fatal alert carrying `kind` — every way a TLS 1.3 handshake can fail.
pub fn fatal(kind : Kind) -> Alert {
  Alert(level=Fatal, kind~)
}

///|
/// What a decoder read, or a fatal decode_error when it did not fit its lengths (§6.2): the
/// step from a codec's `None` to the alert a peer is owed.
pub fn[T] decoded(read : T?) -> T raise Alert {
  match read {
    Some(v) => v
    None => raise fatal(DecodeError)
  }
}

///|
/// A warning alert carrying `kind`: `CloseNotify` and `UserCanceled`, the two a
/// peer may act on without tearing the connection down.
pub fn warning(kind : Kind) -> Alert {
  Alert(level=Warning, kind~)
}

///|
/// The two octets an alert goes on the wire as (RFC 8446 §6).
pub fn encode(alert : Alert) -> Bytes {
  let Alert(level~, kind~) = alert
  let out = Buffer()
  out.write_byte((level.code() & 0xff).to_byte())
  out.write_byte((kind.code() & 0xff).to_byte())
  out.to_bytes()
}

///|
/// Why some octets are not an alert: fewer than the two octets §6 gives it, or a level the RFC
/// does not assign. A peer is owed a decode_error for either.
#derive(Eq, Debug)
pub(all) suberror Refused

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
/// Read an alert back off the wire, refusing octets that are not one.
///
/// A level the RFC does not assign is refused rather than guessed at; an
/// unassigned description is carried through as [`Kind::Other`], because the
/// description is the diagnostic and losing it loses the message.
pub fn decode(view : BytesView) -> Alert raise Refused {
  if view.length() < 2 {
    raise Refused
  }
  match Level::of(view[0].to_int()) {
    Some(level) => Alert(level~, kind=Kind::of(view[1].to_int()))
    None => raise Refused
  }
}
