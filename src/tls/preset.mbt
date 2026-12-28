// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// How a client judges the server's certificate chain. There is no switch that turns checking
/// off: a self-signed server is trusted by putting its certificate in the roots, or by a `Custom`
/// judge that raises to refuse.
pub(all) enum Verify {
  /// RFC 5280 path validation to the roots, and the leaf naming the host.
  Chain
  /// The caller's judgement over the chain (DER, leaf first) and the host.
  Custom((Array[Bytes], String) -> Unit raise)
}

///|
/// The suites offered or accepted, in preference order: all three of TLS 1.3's, ChaCha20-Poly1305
/// first. The AES here is software, several times slower than ChaCha20 and with table lookups a
/// cache can time; BoringSSL puts ChaCha20 first on hardware without AES instructions for the
/// same two reasons.
pub let suites : Array[@record.Suite] = [ChaCha20Poly1305, Aes128Gcm, Aes256Gcm]

///|
/// All five suites of RFC 8446 §B.4: `suites` and the two AES-CCM ones, which OpenSSL also leaves
/// out of its default and Go and rustls do not implement. A constrained peer that speaks only
/// CCM is reached by naming them.
pub let all_suites : Array[@record.Suite] = [..suites, Aes128Ccm, Aes128Ccm8]

///|
/// The TLS 1.2 suites offered or accepted, in preference order: ECDHE with an AEAD. The rest of what
/// this library speaks, `@record.all12`, is there for a peer that has nothing better, and asking for
/// it is a decision: RSA key exchange has no forward secrecy and CBC has a history.
pub let suites12 : Array[@record.Suite12] = @record.suites12

///|
/// The signature schemes TLS 1.2 may use, offered or accepted: SHA-2 with ECDSA, RSASSA-PSS,
/// Ed25519 and the PKCS#1 pairs a chain is signed with.
///
/// RFC 8446 §4.2.3 gives the names TLS 1.3 added — RFC 8734's three brainpool schemes and the
/// ML-DSA ones — and TLS 1.2 cannot express them: there a scheme is a hash and a signature
/// algorithm, and the curve comes from the key. So they are left out, both from the offer and from
/// a CertificateRequest this library sends, which would otherwise ask a TLS 1.2 peer for something
/// that version has no way to answer.
pub let schemes12 : Array[Int32] = [
  @ext.ecdsa_secp256r1_sha256, @ext.ecdsa_secp384r1_sha384, @ext.ecdsa_secp521r1_sha512,
  @ext.ed25519, @ext.rsa_pss_rsae_sha256, @ext.rsa_pss_rsae_sha384, @ext.rsa_pss_rsae_sha512,
  @ext.rsa_pss_pss_sha256, @ext.rsa_pss_pss_sha384, @ext.rsa_pss_pss_sha512, @ext.rsa_pkcs1_sha256,
  @ext.rsa_pkcs1_sha384, @ext.rsa_pkcs1_sha512,
]

///|
/// Every scheme this library speaks in TLS 1.2. The SHA-1 and SHA-224 ones are what a peer that
/// sends no signature_algorithms is taken to mean (RFC 5246 §7.4.1.4.1), and a collision in SHA-1
/// has been computed, so RFC 9155 forbids them in new work. DSA is gone from FIPS 186-5 and from
/// TLS 1.3. Asking for any of them is for old peers.
pub let all_schemes12 : Array[Int32] = [
  ..schemes12, @ext.dsa_sha256, @ext.dsa_sha384, @ext.dsa_sha512, @ext.rsa_pkcs1_sha224,
  @ext.ecdsa_sha224, @ext.dsa_sha224, @ext.rsa_pkcs1_sha1, @ext.ecdsa_sha1, @ext.dsa_sha1,
]

///|
/// The smallest finite-field prime a client takes from a server, in bits: what OpenSSL's security
/// level 2 asks for. A TLS 1.2 server names its own group, and Logjam was servers naming small ones.
pub let dh_bits : Int32 = 2048

///|
/// The key-exchange groups, in preference order: X25519MLKEM768, X25519, the NIST curves, then
/// X448 — the hybrid first, as Chrome, Firefox, Go, OpenSSL 3.5 and rustls now put it. The other
/// two hybrids and ML-KEM alone are implemented and left out, as they are by those five. The
/// finite-field groups of RFC 7919 are left out too: a peer that picks ffdhe8192 costs a server
/// thousands of times what X25519 does. Pass any of them in `groups` to accept them.
pub let groups : Array[Int32] = [
  @ext.x25519mlkem768, @ext.x25519, @ext.secp256r1, @ext.secp384r1, @ext.secp521r1,
  @ext.x448,
]

///|
/// RFC 7027's three brainpool groups, for a TLS 1.2 peer that asks for them.
/// They are not in `groups`: a client offers them by naming them.
pub let brainpool : Array[Int32] = [
  @ext.brainpool_p256, @ext.brainpool_p384, @ext.brainpool_p512,
]

///|
/// How many of `groups`, from the front, a first ClientHello carries a key share for. Two is what
/// Go and OpenSSL 3.5 send — X25519MLKEM768 and X25519 — so a server that has no hybrid answers
/// at once instead of with a HelloRetryRequest.
pub let shares : Int32 = 2

///|
/// How much 0-RTT data a server reads past when it declines it: OpenSSL's default for
/// `SSL_CTX_set_recv_max_early_data`, one full record.
pub let early_limit : Int32 = 16384

///|
/// A pre-shared key and the identity that names it (RFC 8446 §4.2.11).
///
/// The key never goes on the wire; the identity does, and it is what a server matches to find the
/// key. `digest` is the hash the PSK is bound to, and it fixes the suite: a PSK under SHA-256 can
/// only be used with a suite whose hash is SHA-256, because the binder and the early secret are
/// derived over that hash.
///
/// This is the configuration side of an out-of-band secret — a value two ends already share, from
/// a file, a provisioning system, or an earlier connection. A ticket is the same mechanism with
/// the secret derived from a handshake instead.
pub(all) struct Psk {
  identity : Bytes
  key : Bytes
  digest : @keys.Digest
}

///|
/// `key` should be at least as long as the hash it is bound to — 32 octets for SHA-256 — which is
/// what RFC 8446 §4.2.11 says of a PSK's entropy. A shorter one is accepted: what a peer does with
/// a key it was given is the caller's decision, not this library's.
pub fn Psk::new(
  identity : BytesView,
  key : BytesView,
  digest~ : @keys.Digest = @keys.digest,
) -> Psk {
  { identity: identity.to_owned(), key: key.to_owned(), digest, }
}

///|
/// The certificate compression algorithms this library speaks, in preference order (RFC 8879 §4.2):
/// zlib, brotli, zstd. A client advertises them in this order; a server takes the first it is
/// offered that also makes the message shorter.
pub let compressions : Array[Int32] = [
  @ext.zlib_compression, @ext.brotli_compression, @ext.zstd_compression,
]

///|
/// The key-exchange modes a PSK may be used with, default: `psk_dhe_ke` alone.
///
/// The key exchange is what makes a recorded handshake useless to whoever replays it later, so a
/// PSK alone — `psk_ke` — is off until a caller asks for it.
pub let psk_modes : Array[Int32] = [@ext.psk_dhe_ke]

///|
/// How much the server asks of the client's certificate (RFC 8446 §4.4.2).
#derive(Eq, Debug)
pub(all) enum Ask {
  /// No CertificateRequest is sent, and one that arrives is an unexpected_message.
  Off
  /// One is sent; a client with nothing to show answers with an empty Certificate.
  Requested
  /// One is sent; a client with nothing to show is given certificate_required.
  Required
  /// None in the handshake; one whenever the application asks, with `Conn::request_certificate`
  /// (RFC 8446 §4.6.2). TLS 1.2 has no such request and never asks.
  Deferred
}

///|
pub extend Ask with Eq::{equal, not_equal}

///|
pub extend Ask with Debug::{to_repr}

///|
/// A server's side of client authentication: whether it asks, and how it judges
/// the chain it is shown.
///
/// A client chain is verified to `roots` with the `Client` usage, which is what
/// makes a certificate issued for a server fail here (RFC 5280 §4.2.1.12). A
/// server that asks for a certificate must name its anchors: `Server::new`
/// refuses one that does not, because the alternative is accepting whatever
/// arrives.
pub(all) struct ClientAuth {
  mode : Ask
  roots : @x509.Roots?
  policy : @x509.Policy
}

///|
pub fn ClientAuth::new(
  mode~ : Ask = Off,
  roots? : @x509.Roots,
  policy~ : @x509.Policy = client_policy,
) -> ClientAuth {
  { mode, roots, policy, }
}

///|
/// The path-validation policy for a client chain: RFC 5280 with the client
/// usage, so an end-entity certificate issued for a server is refused.
pub let client_policy : @x509.Policy = @x509.Policy::new(usage=Client)

///|
/// The default: no certificate is asked for, as every server did before.
pub let client_auth : ClientAuth = {
  mode: Off,
  roots: None,
  policy: client_policy,
}

// ------------------------------------------------------------ security presets

///|
/// Named TLS security profile for 3-layer `@moonknob` resolution
/// (`Preset < Config < Flat`).
#derive(Eq, Debug)
pub(all) enum Profile {
  /// TLS 1.3 + TLS 1.2 with AEAD suites and hybrid post-quantum key exchange first.
  Modern
  /// Broad compatibility including TLS 1.2 CBC suites alongside TLS 1.3.
  Compatible
  /// Post-quantum strict: TLS 1.3 only, hybrid/ML-KEM groups only.
  PqStrict
}

///|
pub extend Profile with Eq::{equal, not_equal}

///|
pub extend Profile with Debug::{to_repr}

///|
/// Resolved security parameters produced by `resolve_settings` under
/// `Preset < Config < Flat` precedence.
#derive(Eq, Debug)
pub(all) struct Settings {
  versions : Array[Version]
  suites : Array[@record.Suite]
  groups : Array[Int32]
  early : Bool
  compress : Bool
  record_limit : Int32
}

///|
pub extend Settings with Eq::{equal, not_equal}

///|
pub extend Settings with Debug::{to_repr}

///|
/// Materialize the baseline defaults for a named security profile.
pub fn Profile::settings(self : Profile) -> Settings {
  match self {
    Modern =>
      {
        versions: [Tls13, Tls12],
        suites,
        groups,
        early: false,
        compress: false,
        record_limit: 0,
      }
    Compatible =>
      {
        versions: [Tls13, Tls12],
        suites: all_suites,
        groups: [..groups, ..brainpool],
        early: false,
        compress: false,
        record_limit: 0,
      }
    PqStrict =>
      {
        versions: [Tls13],
        suites: [Aes256Gcm, ChaCha20Poly1305, Aes128Gcm],
        groups: [
          @ext.x25519mlkem768, @ext.secp256r1mlkem768, @ext.secp384r1mlkem1024, @ext.mlkem768,
          @ext.mlkem1024,
        ],
        early: false,
        compress: false,
        record_limit: 0,
      }
  }
}

///|
fn merge_settings(
  base : Settings,
  extra : Settings,
  merge : @moonknob.Merge,
  prefix : String,
) -> Settings {
  {
    versions: merge.pick(
      @moonknob.Merge::scoped_name(prefix, "versions"),
      base.versions,
      Some(extra.versions),
    ),
    suites: merge.pick(
      @moonknob.Merge::scoped_name(prefix, "suites"),
      base.suites,
      Some(extra.suites),
    ),
    groups: merge.pick(
      @moonknob.Merge::scoped_name(prefix, "groups"),
      base.groups,
      Some(extra.groups),
    ),
    early: merge.pick(
      @moonknob.Merge::scoped_name(prefix, "early"),
      base.early,
      Some(extra.early),
    ),
    compress: merge.pick(
      @moonknob.Merge::scoped_name(prefix, "compress"),
      base.compress,
      Some(extra.compress),
    ),
    record_limit: merge.pick(
      @moonknob.Merge::scoped_name(prefix, "record_limit"),
      base.record_limit,
      Some(extra.record_limit),
    ),
  }
}

///|
/// Resolve TLS settings using `@moonknob` 3-layer precedence:
/// `Preset < Config < Flat`.
#callsite(autofill(loc))
pub fn resolve_settings(
  preset~ : Profile = Modern,
  config? : Settings,
  versions? : Array[Version],
  suites? : Array[@record.Suite],
  groups? : Array[Int32],
  early? : Bool,
  compress? : Bool,
  record_limit? : Int32,
  wins~ : @moonknob.Wins = Extra,
  loc~ : SourceLoc,
) -> Settings {
  let base = preset.settings()
  let (_, _) = (wins, loc)
  let chain = @moonknob.Chain::of(base, origin=Preset)
  let chain = match config {
    Some(cfg) =>
      chain.layer(Record("config"), fn(cur, m, _p) {
        merge_settings(cur, cfg, m, "tls")
      })
    None => chain
  }
  let chain = chain.layer(Flat(param="flat", loc=""), fn(cur, m, _p) {
    {
      versions: m.pick("tls.versions", cur.versions, versions),
      suites: m.pick("tls.suites", cur.suites, suites),
      groups: m.pick("tls.groups", cur.groups, groups),
      early: m.pick("tls.early", cur.early, early),
      compress: m.pick("tls.compress", cur.compress, compress),
      record_limit: m.pick("tls.record_limit", cur.record_limit, record_limit),
    }
  })
  let (resolved, _) = chain.settle(wins~)
  resolved
}
