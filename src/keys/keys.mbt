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
