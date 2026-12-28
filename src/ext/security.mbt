// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A `use_srtp` payload (RFC 5764 §4.1.2): the protection profiles offered,
/// then the master key identifier.
///
/// A client sends every profile it will accept; a server answers with exactly
/// one, which is why the same codec serves both ends and the count is left to
/// the caller. The MKI is empty in every profile this family implements —
/// RFC 5764 §4.1.2 allows one, and nothing here needs it.
pub fn use_srtp(profiles : ArrayView[Int32], mki : BytesView) -> Bytes {
  let out = Buffer()
  @wire.u16(out, profiles.length() * 2)
  for p in profiles {
    @wire.u16(out, p)
  }
  out.write_byte(mki.length().to_byte())
  out.write_bytesview(mki)
  out.to_bytes()
}

///|
/// The profiles and MKI such a payload carries, or `None` when it does not fit its lengths.
///
/// A profile list of odd length is a decode failure rather than a list with the
/// last octet dropped: RFC 5764 §4.1.2 makes each profile two octets, so an odd
/// length means the sender and the receiver disagree about the structure.
pub fn read_use_srtp(view : BytesView) -> (Array[Int32], Bytes)? {
  @wire.try_decode(view, r => {
    let profiles = r.vec(2, min=2, unit=2).codes()
    (profiles, r.vec(1).rest().to_owned())
  })
}

///|
/// A `cookie` payload (RFC 8446 §4.2.2): opaque octets, length-prefixed.
///
/// The server puts whatever it needs into it and the client hands it back
/// untouched. Over datagrams that round trip is the whole defence
/// (RFC 9147 §5.1): a server that answers a ClientHello with a cookie has
/// committed no memory, and an address that cannot receive never comes back.
pub fn cookie(value : BytesView) -> Bytes {
  let out = Buffer()
  @wire.u16(out, value.length())
  out.write_bytesview(value)
  out.to_bytes()
}

///|
/// The octets such a payload carries, or `None` when it does not fit its lengths.
///
/// An empty cookie is refused rather than read as an empty one: §4.2.2 gives
/// the field a minimum of one octet, and a cookie proving nothing is worse than
/// no cookie, because it looks like proof.
pub fn read_cookie(view : BytesView) -> Bytes? {
  @wire.try_decode(view, r => r.vec(2, min=1).rest().to_owned())
}

///|
/// A server_name payload (RFC 6066 §3): one host_name entry. TLS carries no IP literal here.
pub fn server_name(host : String) -> Bytes {
  let name = @utf8.encode(host)
  let entry = Buffer()
  entry.write_byte(b'\x00')
  @wire.u16(entry, name.length())
  entry.write_bytesview(name)
  let body = entry.to_bytes()
  let out = Buffer()
  @wire.u16(out, body.length())
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// The host_name a server_name payload carries, or `None` when it is malformed. RFC 6066 §3
/// defines no other name type, and gives one no length a reader could skip it by, so an entry
/// of another type is malformed too.
pub fn read_server_names(data : BytesView) -> Array[String]? {
  @wire.try_decode(data, r => {
    let list = r.vec(2, min=1)
    let names : Array[String] = []
    while !list.is_empty() {
      let kind = list.u8()
      let name = list.vec(2, min=1).rest()
      if kind == 0 {
        names.push(@utf8.decode_lossy(name))
      }
    }
    names
  })
}

///|
/// ec_point_formats naming the uncompressed form, the only one RFC 8422 §5.1.2 leaves.
pub fn point_formats() -> Bytes {
  b"\x01\x00"
}

///|
/// The formats in an ec_point_formats body, or `None` when it does not fit its length or names none.
pub fn read_point_formats(data : BytesView) -> Bytes? {
  @wire.try_decode(data, r => r.vec(1, min=1).rest().to_owned())
}

///|
/// renegotiation_info for an initial handshake: the empty `renegotiated_connection` (RFC 5746 §3.4).
pub fn no_renegotiation() -> Bytes {
  b"\x00"
}

///|
/// renegotiation_info for a renegotiation (RFC 5746 §3.4): the previous handshake's client and
/// server Finished verify_data, one after the other.
///
/// The two values are what makes a renegotiation safe: they tie the new handshake to the old one,
/// so a ClientHello recorded from another connection cannot be spliced in.
pub fn renegotiation(client : BytesView, server : BytesView) -> Bytes {
  let out = Buffer()
  out.write_byte(((client.length() + server.length()) & 0xff).to_byte())
  out.write_bytesview(client)
  out.write_bytesview(server)
  out.to_bytes()
}

///|
/// The two verify_data a renegotiation_info payload carries, either of which may be empty, or
/// `None` when it does not fit its length.
pub fn read_renegotiation(view : BytesView) -> (Bytes, Bytes)? {
  @wire.try_decode(view, r => {
    let body = r.vec(1).rest().to_owned()
    // §3.4: the two are each twelve octets, or the whole thing is empty on an initial handshake.
    // A ClientHello carries the client's half alone — the ServerHello is where both appear — and
    // OpenSSL, BoringSSL and every other implementation send twelve octets there.
    if body.length() == 0 {
      (b"", b"")
    } else if body.length() == 12 {
      (body[0:12].to_owned(), b"")
    } else if body.length() == 24 {
      (body[0:12].to_owned(), body[12:24].to_owned())
    } else {
      raise @wire.Refused
    }
  })
}

///|
/// A certificate_authorities payload (RFC 8446 §4.2.4, RFC 5246 §7.4.4): the
/// DER names of the anchors this endpoint takes a certificate from.
///
/// The names are carried opaque. What a distinguished name says is the
/// certificate library's question, and a client that cannot name one from the
/// list is free to send a certificate anyway — the list is a hint.
pub fn authorities(names : ArrayView[Bytes]) -> Bytes {
  let inner = Buffer()
  for name in names {
    @wire.u16(inner, name.length())
    inner.write_bytesview(name)
  }
  let body = inner.to_bytes()
  let out = Buffer()
  @wire.u16(out, body.length())
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// The names such a payload carries: at least one, each at least one octet
/// (`DistinguishedName<1..2^16-1>`), or `None` when it does not fit its lengths.
pub fn read_authorities(view : BytesView) -> Array[Bytes]? {
  @wire.try_decode(view, r => {
    let list = r.vec(2, min=1)
    let names : Array[Bytes] = []
    while !list.is_empty() {
      names.push(list.vec(2, min=1).rest().to_owned())
    }
    names
  })
}

// ------------------------------------------------------------- resumption

///|
/// A `session_ticket` payload (RFC 5077 §3.2): the ticket the client hands back, or nothing at all,
/// which is a server saying it will send one.
pub fn session_ticket(ticket : BytesView) -> Bytes {
  let out = Buffer()
  @wire.u16(out, ticket.length())
  out.write_bytesview(ticket)
  out.to_bytes()
}

///|
/// The ticket such a payload carries: empty is a legitimate value, and `None` means only that it
/// does not fit its own length.
pub fn read_session_ticket(view : BytesView) -> Bytes? {
  if view.length() < 2 {
    return Some(b"")
  }
  // RFC 5077 §3.2 writes the ticket as `opaque ticket<0..2^16-1>`, with a length its own extension
  // header already gives — but not every stack writes that second length. OpenSSL 3.5 sends the
  // ticket raw, so a first attempt to read a length out of it finds the ticket's own first two
  // octets and gets zero, which is how a resumption became an empty ticket. A length that does not
  // describe the rest of the extension is not a length, so the whole payload is the ticket.
  let declared = (view[0].to_int() << 8) | view[1].to_int()
  if declared == view.length() - 2 {
    Some(view[2:].to_owned())
  } else {
    Some(view.to_owned())
  }
}

///|
/// `psk_ke`, the mode where a PSK alone keys the handshake, with no Diffie-Hellman
/// (RFC 8446 §4.2.9). This library does not offer it: without a key exchange there is
/// no forward secrecy at all, and a stolen ticket would open every connection made
/// with it.
pub let psk_ke : Int32 = 0

///|
/// `psk_dhe_ke`, the mode RFC 8446 §4.2.9 expects: the PSK authenticates the handshake
/// and a key exchange gives it forward secrecy.
pub let psk_dhe_ke : Int32 = 1

///|
/// A `psk_key_exchange_modes` payload: one length octet, then the modes (RFC 8446 §4.2.9).
pub fn psk_modes(modes : ArrayView[Int32]) -> Bytes {
  let out = Buffer()
  out.write_byte((modes.length() & 0xff).to_byte())
  for mode in modes {
    out.write_byte((mode & 0xff).to_byte())
  }
  out.to_bytes()
}

///|
/// The modes such a payload offers, or `None` when it names none or does not fit its length.
pub fn read_psk_modes(view : BytesView) -> Array[Int32]? {
  @wire.try_decode(view, r => {
    let list = r.vec(1, min=1)
    let out = []
    while !list.is_empty() {
      out.push(list.u8())
    }
    out
  })
}

///|
/// One `PskIdentity`: an opaque identity and the age the client reports for it, obfuscated
/// by adding the ticket's own `ticket_age_add` (RFC 8446 §4.2.11.1).
#derive(Eq, Debug)
pub(all) struct Identity {
  identity : Bytes
  age : Int32
}

///|
pub extend Identity with Eq::{equal, not_equal}

///|
pub extend Identity with Debug::{to_repr}

///|
/// An `OfferedPsks` payload (RFC 8446 §4.2.11): the identities, then one binder per
/// identity, in the same order.
///
/// The binders are the authentication, and they cover a truncated ClientHello — see
/// [`binder_offset`] for where that truncation falls.
pub fn pre_shared_key(
  identities : ArrayView[Identity],
  binders : ArrayView[Bytes],
) -> Bytes {
  let list = Buffer()
  for one in identities {
    @wire.u16(list, one.identity.length())
    list.write_bytesview(one.identity)
    let age = one.age
    list.write_byte(((age >> 24) & 0xff).to_byte())
    list.write_byte(((age >> 16) & 0xff).to_byte())
    list.write_byte(((age >> 8) & 0xff).to_byte())
    list.write_byte((age & 0xff).to_byte())
  }
  let offered = list.to_bytes()
  let out = Buffer()
  @wire.u16(out, offered.length())
  out.write_bytesview(offered)
  let tail = Buffer()
  for binder in binders {
    tail.write_byte((binder.length() & 0xff).to_byte())
    tail.write_bytesview(binder)
  }
  let body = tail.to_bytes()
  @wire.u16(out, body.length())
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// The identities and binders such a payload carries: at least one of each, the same number of
/// both, each identity at least one octet and each binder in `32..255` (§4.2.11), or `None`.
pub fn read_pre_shared_key(
  view : BytesView,
) -> (Array[Identity], Array[Bytes])? {
  match
    @wire.try_decode(view, r => {
      let list = r.vec(2, min=7)
      let identities : Array[Identity] = []
      while !list.is_empty() {
        let identity = list.vec(2, min=1).rest().to_owned()
        let mut age = 0
        for _ in 0..<4 {
          age = (age << 8) | list.u8()
        }
        identities.push({ identity, age, })
      }
      let binders = r.vec(2, min=33)
      let proofs : Array[Bytes] = []
      while !binders.is_empty() {
        proofs.push(binders.vec(1, min=32).rest().to_owned())
      }
      (identities, proofs)
    }) {
    Some((identities, proofs)) =>
      if identities.length() == proofs.length() {
        Some((identities, proofs))
      } else {
        None
      }
    None => None
  }
}

///|
/// Where a ClientHello's binders start, given a whole ClientHello handshake message whose
/// `pre_shared_key` extension is last, a binder of `hash` octets, and `n` binders offered
/// (RFC 8446 §4.2.11.2).
///
/// The binder covers the ClientHello up to this offset, which is where the binders list begins —
/// its two-octet length field included in what follows, excluded from what is hashed. The message's
/// own length fields are as if the binders were there, which is what makes the offset a subtraction
/// from the end rather than a field to search for: a server has the whole message and knows how
/// long a binder for its suite is.
pub fn binder_offset(hello : BytesView, hash : Int32, n~ : Int32 = 1) -> Int32? {
  let tail = 2 + n * (1 + hash)
  if hello.length() < tail {
    return None
  }
  Some(hello.length() - tail)
}

///|
/// `early_data` in a ClientHello or an EncryptedExtensions: no payload at all
/// (RFC 8446 §4.2.10).
pub fn early_data() -> Bytes {
  b""
}

///|
/// `early_data` in a NewSessionTicket: the `max_early_data_size` a client may send under it
/// (§4.6.1). The ticket's own name is what says the field is a number rather than nothing.
pub fn max_early_data(size : Int32) -> Bytes {
  let out = Buffer()
  out.write_byte(((size >> 24) & 0xff).to_byte())
  out.write_byte(((size >> 16) & 0xff).to_byte())
  out.write_byte(((size >> 8) & 0xff).to_byte())
  out.write_byte((size & 0xff).to_byte())
  out.to_bytes()
}

///|
/// The `max_early_data_size` such a payload carries, or `None` when it is not four octets.
pub fn read_max_early_data(view : BytesView) -> Int32? {
  guard view.length() == 4 else { return None }
  Some(
    (view[0].to_int() << 24) |
    (view[1].to_int() << 16) |
    (view[2].to_int() << 8) |
    view[3].to_int(),
  )
}

// -------------------------------------------------------- status and limits
