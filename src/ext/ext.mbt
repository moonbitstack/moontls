// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Which extension this is (RFC 8446 §4.2, and IANA's TLS ExtensionType
/// registry).
///
/// `Other` keeps a type this package has no codec for. An extension is
/// self-describing — a type and a length — so one it does not understand can be
/// carried, forwarded and counted without being parsed, which is what
/// RFC 8446 §4.2 asks a receiver to do with an extension it does not recognise.
#derive(Eq, Debug)
pub(all) enum Kind {
  /// server_name, the SNI a client asks a virtual host by (RFC 6066 §3).
  ServerName
  /// supported_groups, the named groups offered for key exchange (§4.2.7).
  SupportedGroups
  /// signature_algorithms, the schemes offered for CertificateVerify (§4.2.3).
  SignatureAlgorithms
  /// application_layer_protocol_negotiation (RFC 7301 §3.1).
  Alpn
  /// supported_versions, which is what actually negotiates TLS 1.3 (§4.2.1).
  SupportedVersions
  /// key_share, the ephemeral public keys (§4.2.8).
  KeyShare
  /// quic_transport_parameters (RFC 9001 §8.2). The payload is QUIC's and is
  /// carried here without being read.
  QuicTransportParameters
  /// use_srtp, the SRTP protection profiles a DTLS-SRTP peer offers
  /// (RFC 5764 §4.1.1).
  UseSrtp
  /// padding, the filler some clients add to the ClientHello (RFC 7685).
  Padding
  /// pre_shared_key, the PSK identities offered and the one chosen (§4.2.11).
  PreSharedKey
  /// early_data, a client's 0-RTT offer (§4.2.10).
  EarlyData
  /// psk_key_exchange_modes, which says whether a PSK is bound to a key exchange (§4.2.9).
  PskKeyExchangeModes
  /// ec_point_formats (RFC 8422 §5.1.2), which only TLS 1.2 sends.
  EcPointFormats
  /// extended_master_secret (RFC 7627 §5.1).
  ExtendedMasterSecret
  /// renegotiation_info (RFC 5746 §3.2).
  RenegotiationInfo
  /// encrypt_then_mac (RFC 7366 §2), which only CBC suites have a use for.
  EncryptThenMac
  /// session_ticket, a TLS 1.2 ticket the server reads and the client hands back (RFC 5077 §3.2).
  SessionTicket
  /// status_request, the certificate's revocation status stapled to the handshake (RFC 6066 §8).
  StatusRequest
  /// record_size_limit, the largest record this end will read (RFC 8449 §4).
  RecordSizeLimit
  /// heartbeat, which this library refuses: see `Conn`'s handling of a heartbeat record.
  Heartbeat
  /// compress_certificate, the algorithms a client will take a Certificate compressed with
  /// (RFC 8879 §3).
  CompressCertificate
  /// cookie, which a HelloRetryRequest hands back to prove the client can
  /// receive at the address it claimed (§4.2.2). DTLS leans on it as its
  /// denial-of-service countermeasure (RFC 9147 §5.1).
  Cookie
  /// certificate_authorities, the anchors a server will take a client
  /// certificate from (§4.2.4).
  CertificateAuthorities
  /// post_handshake_auth, a client saying it will answer a CertificateRequest
  /// that arrives after the handshake (§4.2.6).
  PostHandshakeAuth
  /// srp, the user name a TLS 1.2 client logs in with over SRP (RFC 5054 §2.8.1).
  Srp
  /// application_settings (ALPS, draft-vvv-tls-alps-01).
  ApplicationSettings
  /// client_certificate_type (RFC 7250 Raw Public Keys).
  ClientCertificateType
  /// server_certificate_type (RFC 7250 Raw Public Keys).
  ServerCertificateType
  /// delegated_credential (RFC 9345).
  DelegatedCredential
  /// encrypted_client_hello (RFC 9849).
  EncryptedClientHello
  /// ech_outer_extensions (RFC 9849 §5).
  EchOuterExtensions
  /// A type this package has no codec for, kept as its number.
  Other(Int32)
}

///|
pub extend Kind with Eq::{equal, not_equal}

///|
pub extend Kind with Debug::{to_repr}

///|
/// The two octets this extension type goes on the wire as.
pub fn Kind::code(self : Kind) -> Int32 {
  match self {
    ServerName => 0x0000
    SupportedGroups => 0x000a
    SignatureAlgorithms => 0x000d
    Alpn => 0x0010
    SupportedVersions => 0x002b
    KeyShare => 0x0033
    QuicTransportParameters => 0x0039
    UseSrtp => 0x000e
    EcPointFormats => 0x000b
    EncryptThenMac => 0x0016
    SessionTicket => 0x0023
    StatusRequest => 0x0005
    RecordSizeLimit => 0x001c
    Heartbeat => 0x000f
    CompressCertificate => 0x001b
    ExtendedMasterSecret => 0x0017
    RenegotiationInfo => 0xff01
    Padding => 0x0015
    PreSharedKey => 0x0029
    EarlyData => 0x002a
    PskKeyExchangeModes => 0x002d
    Cookie => 0x002c
    CertificateAuthorities => 0x002f
    PostHandshakeAuth => 0x0031
    Srp => 0x000c
    ApplicationSettings => 0x44cd
    ClientCertificateType => 0x0013
    ServerCertificateType => 0x0014
    DelegatedCredential => 0x0022
    EncryptedClientHello => 0xfe0d
    EchOuterExtensions => 0xfd00
    Other(code) => code
  }
}

///|
/// The extension type a code names. Never fails: one without a codec here
/// becomes `Other`.
pub fn Kind::of(code : Int32) -> Kind {
  match code {
    0x0000 => ServerName
    0x000a => SupportedGroups
    0x000d => SignatureAlgorithms
    0x0010 => Alpn
    0x002b => SupportedVersions
    0x0033 => KeyShare
    0x0039 => QuicTransportParameters
    0x000e => UseSrtp
    0x000b => EcPointFormats
    0x0016 => EncryptThenMac
    0x0023 => SessionTicket
    0x0005 => StatusRequest
    0x001c => RecordSizeLimit
    0x000f => Heartbeat
    0x001b => CompressCertificate
    0x0017 => ExtendedMasterSecret
    0xff01 => RenegotiationInfo
    0x0015 => Padding
    0x0029 => PreSharedKey
    0x002a => EarlyData
    0x002d => PskKeyExchangeModes
    0x002c => Cookie
    0x002f => CertificateAuthorities
    0x0031 => PostHandshakeAuth
    0x000c => Srp
    0x44cd => ApplicationSettings
    0x0013 => ClientCertificateType
    0x0014 => ServerCertificateType
    0x0022 => DelegatedCredential
    0xfe0d => EncryptedClientHello
    0xfd00 => EchOuterExtensions
    other => Other(other)
  }
}

///|
/// The srp extension's payload: the user name, one to 255 octets (RFC 5054 §2.8.1).
pub fn srp(identity : BytesView) -> Bytes {
  let out = Buffer()
  out.write_byte((identity.length() & 0xff).to_byte())
  out.write_bytesview(identity)
  out.to_bytes()
}

///|
/// The user name an srp extension carries, `None` when the payload is not exactly one.
pub fn read_srp(view : BytesView) -> Bytes? {
  let r = @wire.Reader::new(view)
  try {
    let identity = r.vec(1, min=1).rest().to_owned()
    r.end()
    Some(identity)
  } catch {
    _ => None
  }
}

///|
/// One extension: its type and its still-unparsed payload (RFC 8446 §4.2).
#derive(Eq, Debug)
pub(all) struct Ext {
  kind : Kind
  data : Bytes
}

///|
pub extend Ext with Eq::{equal, not_equal}

///|
pub extend Ext with Debug::{to_repr}

///|
/// Encode an extension block: a two-octet total length, then each extension as
/// a two-octet type, a two-octet length, and its payload.
pub fn encode(exts : ArrayView[Ext]) -> Bytes {
  let inner = Buffer()
  for e in exts {
    @wire.u16(inner, e.kind.code())
    @wire.u16(inner, e.data.length())
    inner.write_bytesview(e.data)
  }
  let body = inner.to_bytes()
  let out = Buffer()
  @wire.u16(out, body.length())
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// Decode an extension block, refusing one that does not fit its lengths or carries one type
/// twice, which RFC 8446 §4.2 forbids: nothing says which of the two to believe.
pub fn decode(view : BytesView) -> Array[Ext] raise @wire.Refused {
  @wire.decode(view, r => {
    let len = r.u16()
    match read_block(r.take(len)) {
      Some(exts) => exts
      None => raise @wire.Refused
    }
  })
}

///|
/// Decode an extension block whose two-octet total length has already been read — what a structure
/// that frames the block itself, like a TLS 1.3 Certificate entry, needs.
pub fn read_block(view : BytesView) -> Array[Ext]? {
  @wire.try_decode(view, list => {
    let out : Array[Ext] = []
    let seen : Map[Int32, Unit] = Map([])
    while !list.is_empty() {
      let code = list.u16()
      if seen.contains(code) {
        raise @wire.Refused
      }
      seen[code] = ()
      out.push({ kind: Kind::of(code), data: list.vec(2).rest().to_owned(), })
    }
    out
  })
}

///|
/// The first extension of a given type, or `None`.
pub fn find(exts : ArrayView[Ext], kind : Kind) -> Ext? {
  exts.iter().find_first(fn(e) { e.kind == kind })
}

// ------------------------------------------------------------- the payloads

///|
/// A two-octet-length-prefixed list of 16-bit codes — the body shape
/// `supported_groups` and `signature_algorithms` share.
fn u16_list(values : ArrayView[Int32]) -> Bytes {
  let inner = Buffer()
  for v in values {
    @wire.u16(inner, v)
  }
  let body = inner.to_bytes()
  let out = Buffer()
  @wire.u16(out, body.length())
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// The codes in such a list: at least one, and a whole number of them.
fn read_u16_list(view : BytesView) -> Array[Int32]? {
  @wire.try_decode(view, r => r.vec(2, min=2, unit=2).codes())
}

///|
/// A ClientHello's `status_request` (RFC 6066 §8): the OCSP status of the leaf, please. The two
/// empty vectors are the ones that extension gives a client that has no preferences to state.
pub fn status_request() -> Bytes {
  b"\x01\x00\x00\x00\x00"
}

///|
/// Whether such a payload asks for OCSP at all, and `None` when it does not parse. The responder
/// list and the request extensions are read and dropped: this server staples one response.
pub fn read_status_request(view : BytesView) -> Bool? {
  @wire.try_decode(view, r => {
    let kind = r.u8()
    r.vec(2).rest() |> ignore
    r.vec(2).rest() |> ignore
    kind == 1
  })
}

///|
/// The `status_request` extension a TLS 1.3 Certificate entry carries (RFC 8446 §4.4.2.1): the
/// OCSP response, length-prefixed.
pub fn certificate_status(response : BytesView) -> Bytes {
  let out = Buffer()
  out.write_byte(b'\x01')
  @wire.u24(out, response.length())
  out.write_bytesview(response)
  out.to_bytes()
}

///|
/// The OCSP response such an extension carries, or `None` when it does not fit its length.
pub fn read_certificate_status(view : BytesView) -> Bytes? {
  @wire.try_decode(view, r => {
    if r.u8() != 1 {
      raise @wire.Refused
    }
    r.vec(3, min=1).rest().to_owned()
  })
}

///|
/// A TLS 1.2 CertificateStatus body (RFC 6066 §8): the same shape without the extension framing.
pub fn certificate_status12(response : BytesView) -> Bytes {
  let out = Buffer()
  out.write_byte(b'\x01')
  @wire.u24(out, response.length())
  out.write_bytesview(response)
  out.to_bytes()
}

///|
/// The response a TLS 1.2 CertificateStatus carries.
pub fn read_certificate_status12(view : BytesView) -> Bytes? {
  read_certificate_status(view)
}

///|
/// A `record_size_limit` payload (RFC 8449 §4): the largest record, header and tag included, this
/// end will read.
///
/// The extension is not a negotiation: each end states its own and applies the other's. A limit
/// below 64 is refused by the receiver (§4), since a record that small cannot carry anything.
pub fn record_size_limit(limit : Int32) -> Bytes {
  let out = Buffer()
  @wire.u16(out, limit)
  out.to_bytes()
}

///|
/// The limit such a payload states, or `None` when it is not two octets in 64..2^14+1.
pub fn read_record_size_limit(view : BytesView) -> Int32? {
  guard view.length() == 2 else { return None }
  let limit = @wire.read_u16(view, 0)
  Some(limit)
}

// ------------------------------------------------------ certificate compression

///|
/// zlib, RFC 8879 §4.2's first algorithm — DEFLATE with the Adler-32 a zlib stream carries.
pub let zlib_compression : Int32 = 1

///|
/// brotli, §4.2's second.
pub let brotli_compression : Int32 = 2

///|
/// zstd, §4.2's third.
pub let zstd_compression : Int32 = 3

///|
/// A `compress_certificate` payload (RFC 8879 §3): the algorithms a client will accept, best first.
pub fn compression_algorithms(ids : ArrayView[Int32]) -> Bytes {
  let out = Buffer()
  out.write_byte(((ids.length() * 2) & 0xff).to_byte())
  for id in ids {
    @wire.u16(out, id)
  }
  out.to_bytes()
}

///|
/// The algorithms such a payload names: at least one, each two octets, or `None` when it does not
/// fit its own length.
pub fn read_compression_algorithms(view : BytesView) -> Array[Int32]? {
  @wire.try_decode(view, r => r.vec(1, min=2, unit=2).codes())
}
