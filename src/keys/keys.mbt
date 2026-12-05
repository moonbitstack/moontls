// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The hash a cipher suite fixes the key schedule to.
///
/// RFC 8446 §7.1 writes the whole ladder over `Hash`, the hash named in the
/// negotiated cipher suite — SHA-256 for `TLS_AES_128_GCM_SHA256` and
/// `TLS_CHACHA20_POLY1305_SHA256`, SHA-384 for `TLS_AES_256_GCM_SHA384`. Every
/// output length in the schedule is that hash's, so it is one parameter rather
/// than a number repeated down the file.
#derive(Eq, Debug)
pub(all) enum Digest {
  Sha256
  Sha384
  /// TLS 1.0 and 1.1's pair: the handshake hash is MD5 and SHA-1 one after the other, and the PRF
  /// runs both (RFC 2246 §5, §8.1). Nothing in TLS 1.2 or 1.3 uses it.
  Md5Sha1
}

///|
pub extend Digest with Eq::{equal, not_equal}

///|
pub extend Digest with Debug::{to_repr}

///|
/// The digest of the suite TLS 1.3 makes mandatory (RFC 8446 §9.1:
/// `TLS_AES_128_GCM_SHA256` must be implemented), so leaving it out is the
/// common case rather than a guess.
pub let digest : Digest = Sha256

///|
/// How many octets this hash, and so every secret in the schedule, occupies.
pub fn Digest::size(self : Digest) -> Int32 {
  match self {
    Sha256 => 32
    Sha384 => 48
    Md5Sha1 => 36
  }
}

///|
/// The hash as `mooncrypt` wants it: a factory it can run more than once.
pub fn Digest::hasher(self : Digest) -> () -> &@spec.Hash {
  match self {
    Sha256 => fn() { @sha2.Hasher::new() }
    Sha384 => fn() { @sha2.Hasher::new(kind=Sha384) }
    // The handshake hash is a pair for these versions and the PRF runs both; a single hasher would
    // be a different answer, so there is none.
    Md5Sha1 => abort("moontls: Md5Sha1 is a pair of hashes, not one")
  }
}

///|
/// This hash over one message.
pub fn Digest::hash(self : Digest, message : BytesView) -> Bytes {
  match self {
    Sha256 => @sha2.hash(message)
    Sha384 => @sha2.hash(message, kind=Sha384)
    Md5Sha1 => {
      let out = Buffer()
      out.write_bytesview(@md5.hash(message))
      out.write_bytesview(@sha1.hash(message))
      out.to_bytes()
    }
  }
}

// ----------------------------------------------------------------------- HKDF

///|
/// HKDF-Extract (RFC 5869 §2.2). An empty salt becomes `HashLen` zero octets,
/// which is what the RFC says and what `mooncrypt` already does.
pub fn extract(
  salt : BytesView,
  ikm : BytesView,
  digest~ : Digest = digest,
) -> Bytes {
  @hkdf.extract(ikm, digest.hasher(), salt~).bytes()
}

///|
/// HKDF-Expand (RFC 5869 §2.3).
pub fn expand(
  prk : BytesView,
  info : BytesView,
  len~ : Int32,
  digest~ : Digest = digest,
) -> Bytes {
  @hkdf.expand(@hkdf.Prk::new(prk, digest.hasher()), info~, len~)
}

///|
/// The prefix every label in the key schedule carries (RFC 8446 §7.1).
pub let prefix : Bytes = b"tls13 "

///|
/// What DTLS 1.3 uses instead — no trailing space (RFC 9147 §5.9).
///
/// Everything a DTLS association derives goes through this one. The TLS prefix
/// still interoperates with itself, so a round trip against your own code
/// cannot tell you that you used the wrong one; only another implementation
/// can.
pub let datagram : Bytes = b"dtls13"

///|
/// HKDF-Expand-Label (RFC 8446 §7.1): expand under the structured HkdfLabel
///
///     struct { uint16 length; opaque label<7..255>; opaque context<0..255>; }
///
/// QUIC reuses it unchanged (RFC 9001 §5.2), which is why it sits here rather
/// than in the KDF: the prefix and the framing are the protocol's, not HKDF's.
pub fn expand_label(
  secret : BytesView,
  label : BytesView,
  context : BytesView,
  len~ : Int32,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  let name = Buffer()
  name.write_bytesview(prefix)
  name.write_bytesview(label)
  let full = name.to_bytes()
  let info = Buffer()
  info.write_byte(((len >> 8) & 0xff).to_byte())
  info.write_byte((len & 0xff).to_byte())
  info.write_byte(full.length().to_byte())
  info.write_bytesview(full)
  info.write_byte(context.length().to_byte())
  info.write_bytesview(context)
  expand(secret, info.to_bytes()[:], len~, digest~)
}

// ------------------------------------------------------------------- schedule

///|
/// Derive-Secret(Secret, Label, Messages) (RFC 8446 §7.1): HKDF-Expand-Label
/// with the transcript hash as context and the hash length as output.
///
/// `transcript` is the Transcript-Hash of the messages — [`Transcript::hash`],
/// or the hash of the empty string for the `"derived"` steps.
pub fn derive_secret(
  secret : BytesView,
  label : BytesView,
  transcript : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  expand_label(secret, label, transcript, len=digest.size(), digest~, prefix~)
}

///|
/// The Early Secret: `HKDF-Extract(0, PSK)`, with an all-zero PSK when none is
/// used — which is the only case until session resumption lands.
pub fn early(psk? : BytesView, digest~ : Digest = digest) -> Bytes {
  let zero = Bytes::make(digest.size(), b'\x00')
  let ikm = match psk {
    Some(psk) => psk
    None => zero[:]
  }
  extract(zero[:], ikm, digest~)
}

///|
/// The Handshake Secret: `HKDF-Extract` over the ECDHE shared secret, salted by
/// the Early Secret run through the `"derived"` step (RFC 8446 §7.1).
pub fn handshake(
  early : BytesView,
  ecdhe : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  let salt = derive_secret(
    early,
    b"derived",
    digest.hash(b""),
    digest~,
    prefix~,
  )
  extract(salt[:], ecdhe, digest~)
}

///|
/// The Master Secret: `HKDF-Extract` over an all-zero IKM, salted by the
/// Handshake Secret run through the `"derived"` step (RFC 8446 §7.1).
pub fn master(
  handshake : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  let salt = derive_secret(
    handshake,
    b"derived",
    digest.hash(b""),
    digest~,
    prefix~,
  )
  extract(salt[:], Bytes::make(digest.size(), b'\x00')[:], digest~)
}

///|
/// The client handshake traffic secret, `Derive-Secret(Handshake Secret,
/// "c hs traffic", ClientHello..ServerHello)` (RFC 8446 §7.1).
pub fn client_handshake(
  handshake : BytesView,
  transcript : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  derive_secret(handshake, b"c hs traffic", transcript, digest~, prefix~)
}

///|
/// The server handshake traffic secret, `Derive-Secret(Handshake Secret,
/// "s hs traffic", ClientHello..ServerHello)`.
pub fn server_handshake(
  handshake : BytesView,
  transcript : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  derive_secret(handshake, b"s hs traffic", transcript, digest~, prefix~)
}

///|
/// The client application (1-RTT) traffic secret, `Derive-Secret(Master Secret,
/// "c ap traffic", ClientHello..server Finished)`.
pub fn client_application(
  master : BytesView,
  transcript : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  derive_secret(master, b"c ap traffic", transcript, digest~, prefix~)
}

///|
/// The server application (1-RTT) traffic secret, `Derive-Secret(Master Secret,
/// "s ap traffic", ClientHello..server Finished)`.
pub fn server_application(
  master : BytesView,
  transcript : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  derive_secret(master, b"s ap traffic", transcript, digest~, prefix~)
}

///|
/// The binder key a PSK's ClientHello is authenticated with (RFC 8446 §7.1): `Derive-Secret(Early
/// Secret, "res binder" | "ext binder", "")`. Its Finished-like MAC is what stops a ticket, or a
/// key two ends already shared, being used by anyone who only saw it go past.
///
/// The two labels are not interchangeable: a handshake is offered `res binder` when the PSK came
/// from a ticket and `ext binder` when it was configured, so the two kinds of secret cannot be
/// confused for one another.
pub fn binder_key(
  early : BytesView,
  external~ : Bool = false,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  let label = if external { b"ext binder" } else { b"res binder" }
  derive_secret(early, label, digest.hash(b""), digest~, prefix~)
}

///|
/// The PSK a NewSessionTicket stands for: `HKDF-Expand-Label(Resumption Master Secret,
/// "resumption", ticket_nonce, Hash.length)` (RFC 8446 §4.6.1). The nonce is what makes two
/// tickets from one connection two different PSKs.
pub fn resumption(
  master : BytesView,
  ticket_nonce : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  expand_label(
    master,
    b"resumption",
    ticket_nonce,
    len=digest.size(),
    digest~,
    prefix~,
  )
}

///|
/// The client's early (0-RTT) traffic secret, `Derive-Secret(Early Secret, "c e traffic",
/// ClientHello)` (RFC 8446 §7.1). Only the client writes under it.
pub fn client_early(
  early : BytesView,
  transcript : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  derive_secret(early, b"c e traffic", transcript, digest~, prefix~)
}

///|
/// The exporter master secret, `Derive-Secret(Master Secret, "exp master",
/// ClientHello..server Finished)` (RFC 8446 §7.1).
pub fn exporter_master(
  master : BytesView,
  transcript : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  derive_secret(master, b"exp master", transcript, digest~, prefix~)
}

///|
/// The resumption master secret, `Derive-Secret(Master Secret, "res master",
/// ClientHello..client Finished)` (RFC 8446 §7.1).
pub fn resumption_master(
  master : BytesView,
  transcript : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  derive_secret(master, b"res master", transcript, digest~, prefix~)
}

///|
/// TLS-Exporter (RFC 8446 §7.5): key material a protocol running over this
/// connection can derive without the two ends exchanging anything more.
///
/// `secret` is [`exporter_master`]'s output. The context is hashed even when it
/// is empty — §7.5 hashes `context_value` unconditionally, so an absent context
/// and an empty one give the same material, which is why the API takes one
/// argument rather than an option.
///
/// `len` is part of the HkdfLabel, not a cut taken afterwards: two exports that
/// differ only in length share no octet. Asking for a short key and a long one
/// under the same label gives two unrelated keys, which is the safe direction
/// but surprises anyone expecting a stream.
///
/// DTLS-SRTP is the first caller (RFC 5764 §4.2), under the label
/// `"EXTRACTOR-dtls_srtp"`.
pub fn exporter(
  secret : BytesView,
  label : BytesView,
  context : BytesView,
  len~ : Int32,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  let base = derive_secret(secret, label, digest.hash(b""), digest~, prefix~)
  expand_label(
    base[:],
    b"exporter",
    digest.hash(context)[:],
    len~,
    digest~,
    prefix~,
  )
}

// ----------------------------------------------------------------- transcript

///|
/// A running transcript hash over the handshake messages seen so far
/// (RFC 8446 §4.4.1).
///
/// A handshake progresses by feeding each message into it; where a Finished is
/// sent or checked, [`finished`] MACs this hash.
pub struct Transcript {
  messages : Buffer
  digest : Digest
}

///|
/// A fresh, empty transcript.
pub fn Transcript::new(digest~ : Digest = digest) -> Transcript {
  { messages: Buffer(), digest, }
}

///|
/// Append a handshake message — its full `HandshakeType ‖ Length ‖ body`
/// encoding, which is what the transcript is defined over.
pub fn Transcript::add(self : Transcript, message : BytesView) -> Unit {
  self.messages.write_bytesview(message)
}

///|
/// The transcript hash over every message added so far.
pub fn Transcript::hash(self : Transcript) -> Bytes {
  self.digest.hash(self.messages.to_bytes()[:])
}

///|
/// The messages themselves, in order, as a peer wrote them.
///
/// TLS 1.2 signs this and not its hash: a CertificateVerify there covers `handshake_messages`
/// (RFC 5246 §7.4.8), which is why the running bytes have to be kept as well as the running hash.
pub fn Transcript::messages(self : Transcript) -> Bytes {
  self.messages.to_bytes()
}

///|
/// The Finished key: `HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)`
/// (RFC 8446 §4.4.4), the key that MACs a Finished message's `verify_data`.
pub fn finished_key(
  base : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  expand_label(base, b"finished", b"", len=digest.size(), digest~, prefix~)
}

///|
/// A Finished message's `verify_data` (RFC 8446 §4.4.4):
/// `HMAC(finished_key, transcript_hash)`.
pub fn finished(
  base : BytesView,
  transcript : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bytes {
  @hmac.mac(
    finished_key(base, digest~, prefix~)[:],
    transcript,
    digest.hasher(),
  )
}

///|
/// Whether a received Finished carries the `verify_data` expected for `base`
/// over `transcript`.
///
/// The comparison is constant-time. A Finished is an authenticator, and an
/// early-exit `==` on an authenticator tells an attacker how many leading
/// octets it guessed right.
pub fn finished_ok(
  base : BytesView,
  transcript : BytesView,
  verify_data : BytesView,
  digest~ : Digest = digest,
  prefix~ : BytesView = prefix[:],
) -> Bool {
  @spec.eq(finished(base, transcript, digest~, prefix~)[:], verify_data)
}
