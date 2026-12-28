// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// What a ServerKeyExchange's signature covers besides the two randoms (RFC 8422 §5.4): the curve
/// type, the named curve, and the server's public value.
pub fn key_params(group : Int32, public : BytesView) -> Bytes {
  let out = Buffer()
  out.write_byte(b'\x03')
  @wire.u16(out, group)
  out.write_byte((public.length() & 0xff).to_byte())
  out.write_bytesview(public)
  out.to_bytes()
}

///|
/// What a DHE ServerKeyExchange's signature covers besides the two randoms (RFC 5246 §7.4.3): the
/// prime, the generator and the server's public value.
pub fn dh_params(
  prime : BytesView,
  generator : BytesView,
  public : BytesView,
) -> Bytes {
  let out = Buffer()
  for value in [prime, generator, public] {
    @wire.u16(out, value.length())
    out.write_bytesview(value)
  }
  out.to_bytes()
}

///|
/// A ServerKeyExchange body: the parameters, the signature scheme and the signature.
pub fn server_key_exchange(
  params : BytesView,
  scheme : Int32,
  signature : BytesView,
) -> Bytes {
  let out = Buffer()
  out.write_bytesview(params)
  @wire.u16(out, scheme)
  @wire.u16(out, signature.length())
  out.write_bytesview(signature)
  out.to_bytes()
}

///|
/// An ECDHE ServerKeyExchange's group, public value, signature scheme and signature, or `None`
/// for anything else: a named curve is the only `curve_type` TLS still has.
pub fn read_server_key_exchange(
  body : BytesView,
) -> (Int32, Bytes, Int32, Bytes)? {
  let r = @wire.Reader::new(body)
  try {
    guard r.u8() == 3 else { return None }
    let group = r.u16()
    let public = r.vec(1, min=1).rest().to_owned()
    let scheme = r.u16()
    let signature = r.vec(2, min=1).rest().to_owned()
    r.end()
    Some((group, public, scheme, signature))
  } catch {
    _ => None
  }
}

///|
/// A DHE ServerKeyExchange's prime, generator, public value, signature scheme and signature, as
/// they were written, since the signature covers them that way.
pub fn read_dh_key_exchange(
  body : BytesView,
) -> (Bytes, Bytes, Bytes, Int32, Bytes)? {
  let r = @wire.Reader::new(body)
  try {
    let prime = r.vec(2, min=1).rest().to_owned()
    let generator = r.vec(2, min=1).rest().to_owned()
    let public = r.vec(2, min=1).rest().to_owned()
    let scheme = r.u16()
    let signature = r.vec(2, min=1).rest().to_owned()
    r.end()
    Some((prime, generator, public, scheme, signature))
  } catch {
    _ => None
  }
}

///|
/// The parameters of an ECDHE ServerKeyExchange that carries no signature, as the PSK exchanges
/// send them after the identity hint (RFC 5489 §2): the group and the public value.
pub fn read_key_params(body : BytesView) -> (Int32, Bytes)? {
  let r = @wire.Reader::new(body)
  try {
    guard r.u8() == 3 else { return None }
    let group = r.u16()
    let public = r.vec(1, min=1).rest().to_owned()
    r.end()
    Some((group, public))
  } catch {
    _ => None
  }
}

///|
/// The parameters of a DHE ServerKeyExchange that carries no signature (RFC 4279 §3): the prime,
/// the generator and the public value.
pub fn read_dh_params(body : BytesView) -> (Bytes, Bytes, Bytes)? {
  let r = @wire.Reader::new(body)
  try {
    let prime = r.vec(2, min=1).rest().to_owned()
    let generator = r.vec(2, min=1).rest().to_owned()
    let public = r.vec(2, min=1).rest().to_owned()
    r.end()
    Some((prime, generator, public))
  } catch {
    _ => None
  }
}

///|
/// ServerSRPParams (RFC 5054 §2.8.2): the prime, the generator, the salt and the server's public
/// value, which a ServerKeyExchange signs when a certificate came before it.
pub fn srp_params(
  prime : BytesView,
  generator : BytesView,
  salt : BytesView,
  public : BytesView,
) -> Bytes {
  let out = Buffer()
  for value in [prime, generator] {
    @wire.u16(out, value.length())
    out.write_bytesview(value)
  }
  out.write_byte((salt.length() & 0xff).to_byte())
  out.write_bytesview(salt)
  @wire.u16(out, public.length())
  out.write_bytesview(public)
  out.to_bytes()
}

///|
/// An SRP ServerKeyExchange: the prime, generator, salt and public value, and when `signed` the
/// scheme and signature after them (zero and empty otherwise).
pub fn read_srp_exchange(
  body : BytesView,
  signed~ : Bool,
) -> (Bytes, Bytes, Bytes, Bytes, Int32, Bytes)? {
  let r = @wire.Reader::new(body)
  try {
    let prime = r.vec(2, min=1).rest().to_owned()
    let generator = r.vec(2, min=1).rest().to_owned()
    let salt = r.vec(1, min=1).rest().to_owned()
    let public = r.vec(2, min=1).rest().to_owned()
    let (scheme, signature) = if signed {
      (r.u16(), r.vec(2, min=1).rest().to_owned())
    } else {
      (0, b"")
    }
    r.end()
    Some((prime, generator, salt, public, scheme, signature))
  } catch {
    _ => None
  }
}

///|
/// A PSK message (RFC 4279 §2): the identity a ClientKeyExchange names, or the hint a
/// ServerKeyExchange gives, ahead of whatever else the exchange carries.
pub fn psk_identity(identity : BytesView, rest : BytesView) -> Bytes {
  let out = Buffer()
  @wire.u16(out, identity.length())
  out.write_bytesview(identity)
  out.write_bytesview(rest)
  out.to_bytes()
}

///|
/// The identity or hint at the front of a PSK message and what follows it.
pub fn read_psk_identity(body : BytesView) -> (Bytes, BytesView)? {
  let r = @wire.Reader::new(body)
  try {
    let identity = r.vec(2).rest().to_owned()
    Some((identity, r.rest()))
  } catch {
    _ => None
  }
}

///|
/// A ClientKeyExchange body. `wide` is the two-octet length DHE and RSA use; ECDHE's is one octet
/// (RFC 5246 §7.4.7, RFC 8422 §5.7).
pub fn client_key_exchange(public : BytesView, wide~ : Bool = false) -> Bytes {
  let out = Buffer()
  if wide {
    @wire.u16(out, public.length())
  } else {
    out.write_byte((public.length() & 0xff).to_byte())
  }
  out.write_bytesview(public)
  out.to_bytes()
}

///|
/// The value in a ClientKeyExchange body, `wide` as in `client_key_exchange`.
pub fn read_client_key_exchange(
  body : BytesView,
  wide~ : Bool = false,
) -> Bytes? {
  let r = @wire.Reader::new(body)
  try {
    let public = r.vec(if wide { 2 } else { 1 }, min=1).rest().to_owned()
    r.end()
    Some(public)
  } catch {
    _ => None
  }
}

// ------------------------------------------------------ TLS 1.2 client auth

///|
/// `rsa_sign`, the client certificate type of an RSA key (RFC 5246 §7.4.4).
pub let rsa_sign : Int32 = 1

///|
/// `ecdsa_sign`, the client certificate type of an ECDSA key (RFC 8422 §5.8).
pub let ecdsa_sign : Int32 = 64

///|
/// `dss_sign`, the client certificate type of a DSA key (RFC 5246 §7.4.4).
pub let dss_sign : Int32 = 2

///|
/// A TLS 1.2 CertificateRequest body (RFC 5246 §7.4.4): the certificate types
/// accepted, optionally the signature and hash algorithms, then the anchors.
///
/// `schemes` is absent for TLS 1.0 and 1.1, which have no
/// supported_signature_algorithms: there the pair is fixed by the certificate
/// type, and a sender that wrote a list anyway would be writing a field the
/// peer reads as its first anchor.
pub fn certificate_request12(
  types : ArrayView[Int32],
  names~ : ArrayView[Bytes] = [][:],
  schemes? : ArrayView[Int32],
) -> Bytes {
  let out = Buffer()
  out.write_byte((types.length() & 0xff).to_byte())
  for t in types {
    out.write_byte((t & 0xff).to_byte())
  }
  match schemes {
    Some(schemes) => {
      let inner = Buffer()
      for s in schemes {
        @wire.u16(inner, s)
      }
      let body = inner.to_bytes()
      @wire.u16(out, body.length())
      out.write_bytesview(body)
    }
    None => ()
  }
  let anchors = Buffer()
  for name in names {
    @wire.u16(anchors, name.length())
    anchors.write_bytesview(name)
  }
  let body = anchors.to_bytes()
  @wire.u16(out, body.length())
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// Decode a TLS 1.2 CertificateRequest body into its types, schemes and anchors,
/// or `None` when it does not fit its lengths.
///
/// `schemes` is false for a request written by TLS 1.0 or 1.1, which has no
/// field there; the scheme such a peer will sign under follows from the type.
pub fn read_certificate_request12(
  body : BytesView,
  schemes~ : Bool = true,
) -> (Array[Int32], Array[Int32], Array[Bytes])? {
  @wire.try_decode(body, r => {
    let types = []
    let list = r.vec(1, min=1)
    while !list.is_empty() {
      types.push(list.u8())
    }
    let accepted = if schemes { r.vec(2, min=2, unit=2).codes() } else { [] }
    let anchors = []
    let names = r.vec(2)
    while !names.is_empty() {
      anchors.push(names.vec(2, min=1).rest().to_owned())
    }
    (types, accepted, anchors)
  })
}

// -------------------------------------------------------------- resumption

///|
/// A TLS 1.3 NewSessionTicket (RFC 8446 §4.6.1): how long the ticket lasts, the number that hides
/// a client's own clock from the server, the nonce that makes this ticket's PSK its own, the
/// opaque ticket, and the extensions — of which `early_data` is the one that matters.
#derive(Eq, Debug)
pub(all) struct Ticket {
  lifetime : Int32
  age_add : Int32
  nonce : Bytes
  ticket : Bytes
  extensions : Array[@ext.Ext]
}

///|
pub extend Ticket with Eq::{equal, not_equal}

///|
pub extend Ticket with Debug::{to_repr}

///|
/// Encode a NewSessionTicket as a whole handshake message.
pub fn new_session_ticket(t : Ticket) -> Bytes {
  let out = Buffer()
  out.write_byte(((t.lifetime >> 24) & 0xff).to_byte())
  out.write_byte(((t.lifetime >> 16) & 0xff).to_byte())
  out.write_byte(((t.lifetime >> 8) & 0xff).to_byte())
  out.write_byte((t.lifetime & 0xff).to_byte())
  out.write_byte(((t.age_add >> 24) & 0xff).to_byte())
  out.write_byte(((t.age_add >> 16) & 0xff).to_byte())
  out.write_byte(((t.age_add >> 8) & 0xff).to_byte())
  out.write_byte((t.age_add & 0xff).to_byte())
  out.write_byte((t.nonce.length() & 0xff).to_byte())
  out.write_bytesview(t.nonce)
  @wire.u16(out, t.ticket.length())
  out.write_bytesview(t.ticket)
  out.write_bytesview(@ext.encode(t.extensions[:]))
  frame(NewSessionTicket, out.to_bytes()[:])
}

///|
/// Decode a NewSessionTicket body, or `None` when it does not fit its lengths: a ticket of no
/// octets is not one (`ticket<1..2^16-1>`).
pub fn read_new_session_ticket(body : BytesView) -> Ticket? {
  @wire.try_decode(body, r => {
    let mut lifetime = 0
    for _ in 0..<4 {
      lifetime = (lifetime << 8) | r.u8()
    }
    let mut age_add = 0
    for _ in 0..<4 {
      age_add = (age_add << 8) | r.u8()
    }
    let nonce = r.vec(1).rest().to_owned()
    let ticket = r.vec(2, min=1).rest().to_owned()
    let extensions = if r.is_empty() { [] } else { @ext.decode(r.rest()) }
    { lifetime, age_add, nonce, ticket, extensions, }
  })
}

///|
/// A TLS 1.2 NewSessionTicket (RFC 5077 §3.3): the lifetime in seconds, and the ticket.
pub fn new_session_ticket12(lifetime : Int32, ticket : BytesView) -> Bytes {
  let out = Buffer()
  out.write_byte(((lifetime >> 24) & 0xff).to_byte())
  out.write_byte(((lifetime >> 16) & 0xff).to_byte())
  out.write_byte(((lifetime >> 8) & 0xff).to_byte())
  out.write_byte((lifetime & 0xff).to_byte())
  @wire.u16(out, ticket.length())
  out.write_bytesview(ticket)
  frame(NewSessionTicket, out.to_bytes()[:])
}

///|
/// The lifetime and ticket a TLS 1.2 NewSessionTicket carries, or `None` when it does not fit its
/// lengths.
pub fn read_new_session_ticket12(body : BytesView) -> (Int32, Bytes)? {
  @wire.try_decode(body, r => {
    let mut lifetime = 0
    for _ in 0..<4 {
      lifetime = (lifetime << 8) | r.u8()
    }
    (lifetime, r.vec(2).rest().to_owned())
  })
}

///|
/// An EndOfEarlyData body: nothing at all (RFC 8446 §4.5). The message exists so the server knows
/// where a client's 0-RTT data stops, and so the transcript has a point to fold it in.
pub fn end_of_early_data() -> Bytes {
  b""
}
