// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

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
