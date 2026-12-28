// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// TLS 1.3 resumption (RFC 8446 §4.6.1, §4.2.11, §4.5): a ticket a server hands out, a
// pre_shared_key a client offers back, the binder that ties the two to this handshake, and the
// 0-RTT data a resumption may carry before the handshake completes.

///|
/// The session this client would offer for `host`, out of the store its configuration names.
fn Conn::pick_session(
  self : Conn,
  config : Client,
  host : String,
  version : Version,
) -> Session? {
  match config.sessions {
    Some(store) => store.get(host~, version~, now=self.now)
    None => None
  }
}

///|
/// One identity a client offers in `pre_shared_key` (RFC 8446 §4.2.11.1): what names it, the age
/// it reports, the secret behind it, and the suite whose hash binds it.
priv struct Offer {
  identity : Bytes
  age : Int32
  key : Bytes
  suite : Int32
  /// Whether the secret was configured rather than resuming a ticket, which is what tells the two
  /// binder labels of §7.1 apart.
  external : Bool
  /// How much 0-RTT data the identity allows, negative for the unbounded figure a QUIC ticket
  /// carries. A configured key allows none: what it permits is the caller's to say, and TLS has
  /// no field for it.
  early : Int32
}

///|
/// The offers a ClientHello carries, or empty when there is nothing to offer: the configured
/// pre-shared keys, then a ticket the session store holds.
///
/// One ClientHello names one hash, because the binder offsets are measured against a single binder
/// length, so a PSK under another hash is left out rather than offered and refused. A ticket is
/// offered after the keys the caller configured, and only under the same hash.
fn Conn::psk_offers(
  self : Conn,
  config : Client,
  session : Session?,
) -> Array[Offer] {
  let offers : Array[Offer] = []
  let base = match
    config.psk
    .iter()
    .find_first(p => config.suites.iter().any(s => s.digest() == p.digest)) {
    Some(first) => first.digest
    None =>
      match session {
        Some(s) =>
          match @record.Suite::of(s.suite) {
            Some(suite) => suite.digest()
            None => return offers
          }
        None => return offers
      }
  }
  for psk in config.psk {
    if psk.digest == base {
      match config.suites.iter().find_first(s => s.digest() == base) {
        Some(suite) =>
          offers.push({
            identity: psk.identity,
            age: 0,
            key: psk.key,
            suite: suite.code(),
            external: true,
            early: 0,
          })
        None => ()
      }
    }
  }
  match session {
    Some(s) =>
      match @record.Suite::of(s.suite) {
        Some(suite) =>
          if suite.digest() == base {
            // §4.2.11.1: the age is the ticket's own age plus its age_add, both taken modulo
            // 2^32, so the server learns how long a client held a ticket without learning when
            // it connected.
            let age = (((self.now - s.born) * 1000L) & 0xffff_ffffL).to_int() +
              s.age_add
            offers.push({
              identity: s.ticket,
              age,
              key: s.secret,
              suite: s.suite,
              external: false,
              early: s.early,
            })
          }
        None => ()
      }
    None => ()
  }
  offers
}

///|
/// The ClientHello with a `pre_shared_key` offer appended and its binders computed
/// (RFC 8446 §4.2.11.2).
///
/// A binder is a Finished-style MAC over the ClientHello truncated at the binders, so the message
/// has to exist twice: once with binder-shaped holes, which is what is hashed, and once with the
/// answers in them, which is what goes out. After a HelloRetryRequest both earlier messages come
/// before the truncated ClientHello in the same hash, which is why `hrr` is read here.
fn Conn::hello_with_offers(
  self : Conn,
  base : @msg.Hello,
  offers : Array[Offer],
) -> Bytes raise @alert.Alert {
  let first = offers[0]
  let d = match @record.Suite::of(first.suite) {
    Some(suite) => suite.digest()
    None => raise @alert.fatal(InternalError)
  }
  let identities : Array[@ext.Identity] = offers.map(o => {
    identity: o.identity,
    age: o.age,
  })
  let holes : Array[Bytes] = offers.map(_ => Bytes::make(d.size(), b'\x00'))
  let hole = @ext.pre_shared_key(identities[:], holes[:])
  let probe = @msg.hello(
    {
      ..base,
      extensions: base.extensions + [{ kind: PreSharedKey, data: hole, }],
    },
    cookie=self.legacy_datagram,
  )
  let offset = match @ext.binder_offset(probe[:], d.size(), n=offers.length()) {
    Some(at) => at
    None => raise @alert.fatal(InternalError)
  }
  let hash = if self.hrr.length() > 0 {
    let joined = Buffer()
    joined.write_bytesview(self.first_hello)
    joined.write_bytesview(self.hrr)
    joined.write_bytesview(probe[0:offset])
    d.hash(joined.to_bytes()[:])
  } else {
    d.hash(probe[0:offset])
  }
  let binders : Array[Bytes] = offers.map(o => {
    let binder_key = @keys.binder_key(
      @keys.early(psk=o.key[:], digest=d),
      external=o.external,
      digest=d,
    )
    @keys.finished(binder_key[:], hash[:], digest=d)
  })
  self.psk = first.key
  self.psk_suite = first.suite
  self.offered = offers
  // §4.2.10: the ticket said how much 0-RTT data it allows, which is what the client is held to.
  self.early_left = if first.early < 0 { 0x7fffffff } else { first.early }
  self.offered_early = base.extensions.iter().any(e => e.kind is EarlyData)
  let body = @ext.pre_shared_key(identities[:], binders[:])
  @msg.hello(
    {
      ..base,
      extensions: base.extensions + [{ kind: PreSharedKey, data: body, }],
    },
    cookie=self.legacy_datagram,
  )
}

///|
/// Whether a server's ServerHello accepted the PSK this client offered (RFC 8446 §4.2.11): the
/// extension carries the index of the identity it took, and the key behind that identity is what
/// the handshake runs on.
fn Conn::accept_resumption(
  self : Conn,
  sh : @msg.Server,
) -> Unit raise @alert.Alert {
  match @ext.find(sh.extensions[:], PreSharedKey) {
    Some(e) => {
      if self.offered.length() == 0 {
        // Nothing was offered, so nothing could have been chosen.
        raise @alert.fatal(UnsupportedExtension)
      }
      if e.data.length() != 2 {
        raise @alert.fatal(DecodeError)
      }
      let picked = @wire.read_u16(e.data, 0)
      guard picked < self.offered.length() else {
        raise @alert.fatal(IllegalParameter)
      }
      let offer = self.offered[picked]
      self.psk = offer.key
      self.psk_suite = offer.suite
      self.resumed = true
    }
    None => self.resumed = false
  }
}

// ------------------------------------------------------------------ the client

///|
/// Remember a ticket a server sent (RFC 8446 §4.6.1).
///
/// The PSK is `Derive-Secret(Resumption Master Secret, "resumption", ticket_nonce)`, so the ticket
/// itself needs no key of its own on the client side — the nonce is what tells two tickets from one
/// connection apart. A ticket whose lifetime has run out, or one for a host this connection is not
/// to, is dropped rather than stored.
fn Conn::on_ticket(
  self : Conn,
  config : Client,
  host : String,
  body : Bytes,
) -> Unit raise @alert.Alert {
  guard @msg.read_new_session_ticket(body[:]) is Some(t) else {
    raise @alert.fatal(DecodeError)
  }
  guard self.suite is Some(suite) else { return }
  // §4.6.1: a lifetime past 604800 seconds is to be read as exactly that.
  let lifetime = if t.lifetime > 604800 {
    604800L
  } else {
    t.lifetime.to_int64()
  }
  if lifetime == 0L || self.resumption.length() == 0 {
    return
  }
  let early = match @ext.find(t.extensions[:], EarlyData) {
    Some(e) => {
      let size = @ext.read_max_early_data(e.data[:]).unwrap_or(0)
      // RFC 9001 §4.6.1: over QUIC anything but 0xffffffff is a protocol violation.
      if self.quic is Some(_) && size != -1 {
        raise @alert.fatal(IllegalParameter)
      }
      size
    }
    None => 0
  }
  let psk = @keys.resumption(
    self.resumption[:],
    t.nonce[:],
    digest=suite.digest(),
  )
  match config.sessions {
    Some(store) => {
      store.put({
        host,
        version: Tls13,
        kind: Psk,
        suite: suite.code(),
        ticket: t.ticket,
        secret: psk,
        lifetime,
        born: self.now,
        early,
        age_add: t.age_add,
      })
      // The id this connection carried, for a server that keys its replay state on it.
      store.remember(t.ticket, self.session[:])
    }
    None => ()
  }
}

///|
/// The resumption master secret, which every ticket this connection hands out stands for
/// (RFC 8446 §7.1): `Derive-Secret(Master Secret, "res master", ClientHello..client Finished)`.
fn Conn::close_transcript(self : Conn) -> Unit {
  if self.master13.length() == 0 {
    return
  }
  let d = self.digest()
  self.resumption = @keys.resumption_master(
    self.master13[:],
    self.th()[:],
    digest=d,
  )
}

///|
/// Queue 0-RTT data under the client's early traffic secret (RFC 8446 §4.2.10, §7.1).
///
/// Only a client that offered early_data in its ClientHello may, and only before the server has
/// answered: once the handshake has a key schedule of its own, 0-RTT is over. Whether the server
/// took it is `early_accepted`; data it declined is sent again, as ordinary data, when the
/// handshake opens — so a caller that writes early and then writes normally sees its bytes arrive
/// once, in order, either way.
pub fn Conn::write_early(
  self : Conn,
  data : BytesView,
) -> Unit raise @alert.Alert {
  guard self.phase is Expect(@hs.Client::WaitServerHello) else {
    raise @alert.fatal(InternalError)
  }
  guard self.early_writer is Some(w) else { raise @alert.fatal(InternalError) }
  if self.early_sent.length() + data.length() > self.early_left {
    raise @alert.fatal(InternalError)
  }
  let mut at = 0
  while at < data.length() {
    let end = @cmp.minimum(at + @record.max_fragment, data.length())
    self.outbox.write_bytesview(w.seal(ApplicationData, data[at:end]))
    at = end
  }
  let joined = Buffer()
  joined.write_bytesview(self.early_sent)
  joined.write_bytesview(data)
  self.early_sent = joined.to_bytes()
}

///|
/// Whether the server accepted the 0-RTT data this client sent.
pub fn Conn::early_accepted(self : Conn) -> Bool {
  self.early_ok
}

///|
/// Whether this handshake resumed a session instead of authenticating a certificate (RFC 8446
/// §4.6.1). A resumed handshake is authenticated by the ticket, so `peer` is empty on both ends
/// unless a client certificate was asked for again.
pub fn Conn::is_resumed(self : Conn) -> Bool {
  self.resumed
}
