// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A server's configuration: its chain (DER, leaf first) and the leaf's private key, the
/// application protocols it speaks in preference order, the suites of each version and the groups
/// it accepts, and `early_limit`, the most declined 0-RTT data it skips before treating what follows
/// as an attack (RFC 8446 §4.2.10).
///
/// The scheme a CertificateVerify is signed under follows from the key: an ECDSA key signs with its
/// curve's own hash, an RSA key with RSASSA-PSS.
///
/// `alternatives` are further credentials, tried in order after `chain` and `key` (RFC 8446
/// §4.4.2.2): the first whose key the client's signature algorithms allow, whose suites and curve a
/// TLS 1.2 client accepts, and whose leaf is for the host the client named by SNI goes out. With
/// none fitting, `chain` does, and the handshake ends as it would without alternatives.
pub(all) struct Server {
  chain : Array[Bytes]
  key : @x509.PrivateKey
  alternatives : Array[Credential]
  alpn : Array[String]
  suites : Array[@record.Suite]
  suites12 : Array[@record.Suite12]
  schemes12 : Array[Int32]
  groups : Array[Int32]
  early_limit : Int32
  versions : Array[Version]
  client_auth : ClientAuth
  renegotiation : Bool
  /// Whether a Certificate is compressed when the client offered an algorithm for it
  /// (RFC 8879 §4), and one is configured here.
  compress : Bool
  /// The algorithms this server may compress with, in preference order; the client's offer
  /// decides which of them is actually used.
  compressions : Array[Int32]
  /// Whether a `compress_certificate` whose payload is not the grammar RFC 8879 §3 gives it —
  /// an empty list, an odd length, a truncated or padded one — is `decode_error` instead of an
  /// offer that named no algorithm. See `Server::new`.
  strict : Bool
  /// The OCSP response stapled to the leaf certificate, when a client asks for one (RFC 6066 §8).
  ocsp : Bytes?
  /// The largest record this server will read, or zero for the 2^14 every TLS has
  /// (RFC 8449 §4).
  record_limit : Int32
  tickets : Tickets
  sessions : Sessions?
  /// The SRTP protection profiles this server will answer `use_srtp` with
  /// (RFC 5764 §4.1). Empty means it does not speak DTLS-SRTP.
  srtp : Array[@srtp.Profile]
  /// The pre-shared keys this server accepts, by identity (RFC 8446 §4.2.11). Empty leaves the
  /// tickets it issues as its only PSKs.
  psk : Array[Psk]
  /// The modes a PSK may be used in, by preference. `psk_dhe_ke` alone by default: `psk_ke` keys
  /// the handshake from the secret alone, with no forward secrecy.
  psk_modes : Array[Int32]
  /// The users this server lets log in over SRP (RFC 5054), by name.
  srp : Array[SrpUser]
  /// Maximum decompressed Certificate size (RFC 8879); `0` uses `max_uncompressed_cert`.
  max_cert_size : Int32
  /// Pluggable 0-RTT anti-replay guard (RFC 8446 §8); defaults to `NoopAntiReplay`.
  anti_replay : &AntiReplay
  /// Zero-I/O `SSLKEYLOGFILE` diagnostic sink; defaults to `NoopKeyLog`.
  keylog : &KeyLog
  /// Optional ALPS `(protocol, settings)` entries; empty emits no extension.
  alps : Array[(String, Bytes)]
  /// Opt-in RFC 7250 Raw Public Key mode (`server_certificate_type = 2`).
  raw_pk : Bool
  /// Optional RFC 9345 Delegated Credential and its signing private key.
  delegated_cred : DelegatedCredential?
  dc_key : @x509.PrivateKey?
  /// Opt-in RFC 9849 ECH server static keys.
  ech_keys : Array[@ech.ServerKey]
}

///|
/// Refuses an empty chain and a key that is not the leaf's: either would only show up later, as a
/// client's alert in the middle of a handshake. A server that asks for a client certificate must
/// also say which anchors it takes.
///
/// `strict` decides what a `compress_certificate` payload outside the grammar of RFC 8879 §3 is.
/// Off, it is an offer that named no algorithm: the certificate goes out uncompressed and the
/// handshake goes on, which is what a peer that sent one by mistake, or that reads the extension
/// from an older draft, is best served by. On, it is a field out of its own range, which RFC 8446
/// §4 answers with `decode_error`. The two readings cannot both hold in one server, and both have
/// a peer that expects them: `certificate-compression` sends the six malformed shapes and asks for
/// the alert, `large-number-of-extensions` sends an empty and a random payload under the same
/// extension number — its list of unassigned extensions still counts 27 as one — and asks for the
/// handshake to carry on.
pub fn Server::new(
  chain : Array[Bytes],
  key : @x509.PrivateKey,
  alpn? : Array[String],
  suites~ : Array[@record.Suite] = suites,
  suites12~ : Array[@record.Suite12] = suites12,
  schemes12~ : Array[Int32] = schemes12,
  groups~ : Array[Int32] = groups,
  early_limit~ : Int32 = early_limit,
  versions~ : Array[Version] = versions,
  client_auth~ : ClientAuth = client_auth,
  renegotiation~ : Bool = false,
  ocsp? : Bytes,
  compress~ : Bool = false,
  compressions~ : Array[Int32] = compressions,
  strict~ : Bool = false,
  record_limit~ : Int32 = 0,
  tickets~ : Tickets = tickets,
  sessions? : Sessions,
  srtp~ : Array[@srtp.Profile] = [],
  psk~ : Array[Psk] = [],
  psk_modes~ : Array[Int32] = psk_modes,
  alternatives~ : Array[Credential] = [],
  srp~ : Array[SrpUser] = [],
  max_cert_size~ : Int32 = 0,
  anti_replay~ : &AntiReplay = NoopAntiReplay::{ },
  keylog~ : &KeyLog = NoopKeyLog::{ },
  alps~ : Array[(String, Bytes)] = [],
  raw_pk~ : Bool = false,
  delegated_cred? : DelegatedCredential,
  dc_key? : @x509.PrivateKey,
  ech_keys~ : Array[@ech.ServerKey] = [],
) -> Server raise @asn1.Refused {
  owned(chain, key)
  for c in alternatives {
    owned(c.chain, c.key)
  }
  if client_auth.mode is (Requested | Required | Deferred) &&
    client_auth.roots is None {
    raise @asn1.Malformed("client certificates need trust anchors")
  }
  {
    chain,
    key,
    alternatives,
    alpn: alpn.unwrap_or([]),
    suites,
    suites12,
    schemes12,
    groups,
    early_limit,
    versions,
    client_auth,
    renegotiation,
    ocsp,
    compress,
    compressions,
    strict,
    record_limit,
    tickets,
    sessions,
    srtp,
    psk,
    psk_modes,
    srp,
    max_cert_size,
    anti_replay,
    keylog,
    alps,
    raw_pk,
    delegated_cred,
    dc_key,
    ech_keys,
  }
}

///|
/// A client's configuration: the trust anchors, the application protocols it offers, the suites of
/// each version and the groups it offers, how it judges the chain, the path-validation policy, and
/// `dh_bits`, the smallest prime it takes from a server.
///
/// `cert` and `cert_key` are the certificate chain (DER, leaf first) and key a server's
/// CertificateRequest is answered with; empty means the client has none to show. A client with one
/// also offers post_handshake_auth, so a server may ask for it after the handshake (RFC 8446 §4.6.2).
pub(all) struct Client {
  roots : @x509.Roots
  alpn : Array[String]
  suites : Array[@record.Suite]
  suites12 : Array[@record.Suite12]
  schemes12 : Array[Int32]
  groups : Array[Int32]
  shares : Int32
  verify : Verify
  policy : @x509.Policy
  versions : Array[Version]
  dh_bits : Int32
  cert : Array[Bytes]
  cert_key : @x509.PrivateKey?
  sessions : Sessions?
  early : Bool
  renegotiation : Bool
  /// Whether the ClientHello asks for the leaf's OCSP status (RFC 6066 §8).
  ocsp : Bool
  /// Whether the ClientHello says it will take a compressed Certificate (RFC 8879 §3).
  compress : Bool
  /// The algorithms the ClientHello says it will take, best first (RFC 8879 §3).
  compressions : Array[Int32]
  /// The largest record this client will read, or zero for 2^14 (RFC 8449 §4).
  record_limit : Int32
  /// The SRTP protection profiles this client offers (RFC 5764 §4.1). Empty
  /// means it does not ask for DTLS-SRTP.
  srtp : Array[@srtp.Profile]
  /// The pre-shared keys this client offers, in order (RFC 8446 §4.2.11). A ticket
  /// the session store holds is offered after them.
  psk : Array[Psk]
  /// The modes these PSKs may be used in, which is what the ClientHello declares.
  psk_modes : Array[Int32]
  /// The user name and password this client logs in with over SRP (RFC 5054). Without one its
  /// SRP suites are not offered.
  srp : SrpLogin?
  /// Maximum decompressed Certificate size (RFC 8879); `0` uses `max_uncompressed_cert`.
  max_cert_size : Int32
  /// Zero-I/O `SSLKEYLOGFILE` diagnostic sink; defaults to `NoopKeyLog`.
  keylog : &KeyLog
  /// Optional ALPS `(protocol, settings)` entries; empty emits no extension.
  alps : Array[(String, Bytes)]
  /// Opt-in RFC 7250 Raw Public Key mode (`server_certificate_type = 2`).
  raw_pk : Bool
  /// Opt-in RFC 7250 SHA-256 SPKI fingerprint allowlist for Raw Public Keys.
  raw_pk_pins : Array[Bytes]
  /// Opt-in RFC 9345 Delegated Credentials acceptance.
  accept_dc : Bool
  /// Opt-in RFC 9849 encoded `ECHConfigList` bytes.
  ech_configs : Bytes?
  /// Emit a GREASE ECH outer extension when `ech_configs` is absent.
  ech_grease : Bool
}

///|
pub fn Client::new(
  roots : @x509.Roots,
  alpn? : Array[String],
  suites~ : Array[@record.Suite] = suites,
  suites12~ : Array[@record.Suite12] = suites12,
  schemes12~ : Array[Int32] = schemes12,
  groups~ : Array[Int32] = groups,
  shares~ : Int32 = shares,
  verify~ : Verify = Chain,
  policy~ : @x509.Policy = @x509.policy,
  versions~ : Array[Version] = versions,
  dh_bits~ : Int32 = dh_bits,
  cert? : Array[Bytes],
  cert_key? : @x509.PrivateKey,
  sessions? : Sessions,
  early~ : Bool = false,
  renegotiation~ : Bool = false,
  ocsp~ : Bool = false,
  compress~ : Bool = false,
  compressions~ : Array[Int32] = compressions,
  record_limit~ : Int32 = 0,
  srtp~ : Array[@srtp.Profile] = [],
  psk~ : Array[Psk] = [],
  psk_modes~ : Array[Int32] = psk_modes,
  srp? : SrpLogin,
  max_cert_size~ : Int32 = 0,
  keylog~ : &KeyLog = NoopKeyLog::{ },
  alps~ : Array[(String, Bytes)] = [],
  raw_pk~ : Bool = false,
  raw_pk_pins~ : Array[Bytes] = [],
  accept_dc~ : Bool = false,
  ech_configs? : Bytes,
  ech_grease~ : Bool = false,
) -> Client {
  {
    roots,
    alpn: alpn.unwrap_or([]),
    suites,
    suites12,
    schemes12,
    groups,
    shares,
    verify,
    policy,
    versions,
    dh_bits,
    cert: cert.unwrap_or([]),
    cert_key,
    sessions,
    early,
    renegotiation,
    ocsp,
    compress,
    compressions,
    record_limit,
    srtp,
    psk,
    psk_modes,
    srp,
    max_cert_size,
    keylog,
    alps,
    raw_pk,
    raw_pk_pins,
    accept_dc,
    ech_configs,
    ech_grease,
  }
}

///|
/// A user a server lets log in over SRP (RFC 5054 §2.4): the name, the group and salt the verifier
/// was made in, and the verifier. The password itself is not kept.
pub(all) struct SrpUser {
  identity : Bytes
  group : @srp.Group
  salt : Bytes
  verifier : Bytes
}

///|
/// The group a verifier is made in unless another is named: RFC 5054's 2048-bit one, the smallest
/// that meets `dh_bits`, which is what a client of this library takes by default.
pub let srp_group : @srp.Group = G2048

///|
/// A user whose verifier is made here from the password. `salt` should be fresh random octets;
/// the user name and password are the UTF-8 octets after SASLprep (RFC 5054 §2.3).
pub fn SrpUser::new(
  identity : BytesView,
  password : BytesView,
  salt : BytesView,
  group~ : @srp.Group = srp_group,
) -> SrpUser {
  {
    identity: identity.to_owned(),
    group,
    salt: salt.to_owned(),
    verifier: @srp.verifier(group, identity, password, salt),
  }
}

///|
/// What a client logs in with over SRP: the user name the srp extension carries, and the
/// password.
pub(all) struct SrpLogin {
  identity : Bytes
  password : Bytes
}
