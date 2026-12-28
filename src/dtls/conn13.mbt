// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// One fragment of the flight this end is sending, and the record that carried
/// it (RFC 9147 §7.2). A record an ACK names retires the fragment; one that is
/// never named is retransmitted.
priv struct Seg {
  piece : Piece
  epoch : UInt64
  mut number : Number?
  mut acked : Bool
}

///|
/// A DTLS 1.3 connection (RFC 9147), client or server, without I/O.
///
/// Datagrams from the peer go in through [`receive`]; datagrams for the peer
/// come out of [`take`], one per call because that is what a socket sends.
/// Application data is read with [`read`] and written with [`write`].
///
/// The handshake is [`@tls.Handshake`] — DTLS 1.3 runs the TLS 1.3 handshake
/// unchanged. What this adds is everything a datagram forces: an epoch per
/// direction, record number encryption, the anti-replay window, and the ACK
/// and retransmission bookkeeping.
///
/// **There is no clock in here.** A datagram transport has to retransmit, and
/// when to do so is a policy. `now` is the caller's monotonic clock in
/// milliseconds; `wall` is the wall clock in seconds a certificate is judged
/// at. `deadline` says when the next `tick` is due.
struct Conn13 {
  handshake : @tls.Handshake
  mut inbound : Flight
  mut sending : Int32
  writes : Map[UInt64, Cipher]
  mut write_epoch : UInt64
  readers : Map[UInt64, Cipher]
  plain : Buffer
  out : Array[Bytes]
  segs : Array[Seg]
  ack : Array[Number]
  mut plain_seq : UInt64
  shell : Shell
  mut armed : Bool
  mut deadline : Int64?
  mut rto : Int64
  /// How this end answers a ClientHello it has not decided to keep state for.
  policy : Cookie
  /// The octets the transport gave for the peer's address, which a cookie is an answer about.
  mut peer : Bytes
}

///|
fn Conn13::make(handshake : @tls.Handshake, policy~ : Cookie = Off) -> Conn13 {
  {
    handshake,
    inbound: Flight::new(),
    sending: 0,
    writes: {},
    write_epoch: 0UL,
    readers: {},
    plain: Buffer(),
    out: [],
    segs: [],
    ack: [],
    plain_seq: 0UL,
    shell,
    armed: false,
    deadline: None,
    rto: 1000L,
    policy,
    peer: b"",
  }
}

///|
/// A client connection to `host`. `wall` is the time, in seconds since the Unix
/// epoch, the server's certificate is judged at; `now` is the caller's
/// monotonic clock in milliseconds.
pub fn Conn13::client(
  config : @tls.Client,
  host : String,
  rand~ : (Int32) -> Bytes,
  now~ : Int64,
  wall~ : Int64,
) -> Conn13 raise @alert.Alert {
  let conn = Conn13::make(
    @tls.Handshake::client(aes_only(config), host, rand~, now=wall),
  )
  conn.handshake.opening(conn)
  conn.arm(now)
  conn
}

///|
/// A server connection awaiting a ClientHello. `now` is the caller's monotonic
/// clock in milliseconds; `wall` is the time a client certificate is judged at.
///
/// `cookie` is how the server answers a ClientHello it has not decided to keep state for
/// (RFC 9147 §4.2): the HelloRetryRequest carries a value sealed over the address the datagram
/// came from, and the handshake goes on only for a hello that echoes it. `receive` therefore
/// takes the peer's address. `Off` answers every hello at once, which is what a server behind a
/// trusted path may want.
pub fn Conn13::server(
  config : @tls.Server,
  rand~ : (Int32) -> Bytes,
  now~ : Int64,
  wall? : Int64,
  cookie~ : Cookie = Off,
) -> Conn13 {
  // An empty key is the caller asking for one without having one to give: a key drawn here is
  // still a key that leaves with the server and is never written down.
  let policy = match cookie {
    Key(key) => if key.length() == 0 { Key(rand(32)) } else { cookie }
    Off => Off
  }
  let conn = Conn13::make(
    @tls.Handshake::server(
      aes_only_server(config),
      rand~,
      now=wall.unwrap_or(0L),
    ),
    policy~,
  )
  conn.arm(now)
  conn
}

///|
/// DTLS runs the suites whose record number mask is the AES block (RFC 9147
/// §4.2.3) the pion vectors pin: the GCM ones every DTLS peer speaks, and the
/// CCM ones a caller names. ChaCha20's mask is implemented and left out.
fn aes_based(suite : @record.Suite) -> Bool {
  !(suite is @record.ChaCha20Poly1305)
}

///|
fn aes_only(config : @tls.Client) -> @tls.Client {
  { ..config, suites: config.suites.filter(aes_based), }
}

///|
fn aes_only_server(config : @tls.Server) -> @tls.Server {
  { ..config, suites: config.suites.filter(aes_based), }
}

// ------------------------------------------------------------------ receiving

///|
/// Take one datagram from the peer and process every record in it. `now` is the
/// caller's clock, in milliseconds. `peer` is whatever the transport calls the
/// remote address — octets it alone understands — and is what the cookie a
/// server asks for is sealed over (RFC 9147 §4.2).
///
/// A datagram that is not DTLS, or one whose records do not deprotect, is
/// dropped as RFC 9147 §4.1 and §4.5.2 require — the association survives, and
/// no state moves for a record that failed.
pub fn Conn13::receive(
  self : Conn13,
  datagram : BytesView,
  now~ : Int64,
  peer~ : BytesView = b""[:],
) -> Unit raise @alert.Alert {
  if peer.length() > 0 {
    self.peer = peer.to_owned()
  }
  let mut at = 0
  while at < datagram.length() {
    let view = datagram[at:]
    match shape(datagram[at]) {
      Plain(_) => {
        let read = decode(view) catch { _ => None }
        guard read is Some((content, number, fragment, used)) else { break }
        at = at + used
        if content is @record.Handshake {
          self.note(number)
        }
        self.on_plain(content, fragment)
      }
      Sealed => {
        let epoch = (datagram[at].to_int() & 0x3).to_uint64()
        guard self.readers.get(epoch) is Some(cipher) else { break }
        // §4.5.2: a record that does not deprotect — a duplicate caught by the
        // replay window, or a forgery — is dropped and the association goes on.
        let opened = Some(cipher.open(view, cid=self.shell.cid.length())) catch {
          _ => None
        }
        guard opened is Some((content, body, number, used)) else { break }
        at = at + used
        if content is @record.Handshake {
          self.note(number)
        }
        self.on_sealed(content, body)
      }
      Foreign => break
    }
  }
  self.flush_ack()
  self.arm(now)
}

///|
fn Conn13::on_plain(
  self : Conn13,
  kind : @record.Kind,
  fragment : Bytes,
) -> Unit raise @alert.Alert {
  match kind {
    @record.Handshake => self.feed(fragment)
    @record.Ack =>
      match read_ack(fragment[:]) {
        Some(numbers) => self.retire(numbers[:])
        None => ()
      }
    @record.Alert => self.on_alert(fragment)
    _ => ()
  }
}

///|
fn Conn13::on_sealed(
  self : Conn13,
  kind : @record.Kind,
  content : Bytes,
) -> Unit raise @alert.Alert {
  match kind {
    @record.Handshake => self.feed(content)
    @record.ApplicationData => self.plain.write_bytesview(content)
    @record.Alert => self.on_alert(content)
    _ => ()
  }
}

///|
fn Conn13::on_alert(self : Conn13, body : Bytes) -> Unit raise @alert.Alert {
  let _ = self
  let alert = @alert.decode(body[:]) catch {
    @alert.Refused => raise @alert.fatal(DecodeError)
  }
  let @alert.Alert(level~, kind~) = alert
  match (level, kind) {
    (_, @alert.CloseNotify) => ()
    (_, @alert.UserCanceled) => ()
    _ => raise alert
  }
}

///|
/// Take every whole handshake fragment in a record and feed each completed
/// message to the handshake.
fn Conn13::feed(self : Conn13, fragment : Bytes) -> Unit raise @alert.Alert {
  let mut at = 0
  while at < fragment.length() {
    guard read_piece(fragment[at:]) is Some((piece, used)) else { break }
    at = at + used
    // RFC 9147 §5.2: a side's first message is numbered zero and every message it generates after
    // that goes up by one. A server that kept nothing for the cookie exchange sees the second
    // ClientHello — message one — before it has seen message zero, so where the association is
    // has to be taken from the hello rather than assumed. This is the whole of statelessness: the
    // flight the peer reads starts at that number, and this end's own messages continue from it,
    // because the HelloRetryRequest that took the first number went out from another instance.
    if piece.at == 0 &&
      self.inbound.next() == 0 &&
      piece.seq > 0 &&
      piece.kind == @msg.Kind::ClientHello.code() {
      self.inbound = Flight::new(from=piece.seq)
      self.sending = piece.seq
    }
    for message in self.inbound.take(piece) {
      // RFC 9147 §5.1: a ClientHello is answered with a cookie before the handshake sees it, so a
      // hello that has not proved it can receive at its address moves nothing and derives nothing.
      if self.policy is Key(key) &&
        message[0].to_int() == @msg.Kind::ClientHello.code() &&
        self.handshake.version() is None {
        let address = self.peer
        self.handshake.demand_cookie(
          seal=fn(history, group) { seal13(key[:], address[:], history, group) },
          open=fn(cookie) { open13(key[:], address[:], cookie) },
        )
      }
      self.handshake.receive(self, message[:])
    }
  }
}

///|
fn Conn13::note(self : Conn13, number : Number) -> Unit {
  if !self.ack.contains(number) {
    self.ack.push(number)
  }
}

///|
/// Send an ACK for every handshake record just processed (RFC 9147 §7.1).
fn Conn13::flush_ack(self : Conn13) -> Unit raise @alert.Alert {
  if self.ack.length() == 0 {
    return
  }
  let numbers = self.ack.copy()
  self.ack.clear()
  let body = ack(numbers[:])
  let number = { epoch: 0UL, seq: self.plain_seq, }
  self.plain_seq = self.plain_seq + 1UL
  self.out.push(encode(Ack, number, body[:]))
}
