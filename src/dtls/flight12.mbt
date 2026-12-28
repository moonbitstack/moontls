// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// ------------------------------------------------------------------ receiving

///|
/// Take one datagram from the peer and process every record in it. `now` is the
/// caller's clock, in milliseconds.
pub fn Conn12::receive(
  self : Conn12,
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
    guard view.length() >= header12 else { break }
    let epoch = @wire.read_u16(view, 3).to_uint64()
    if epoch == 0UL {
      guard decode12_record(view) is Some((kind, fragment, used)) else { break }
      at = at + used
      self.on_clear(epoch, kind, fragment)
    } else {
      // The epoch in the header is what says which keys opened the record, not which ones are
      // current: a renegotiation leaves the old epoch readable until it finishes (RFC 6347 §4.1).
      guard keyed12(self.keys_r, epoch) is Some(cipher) else { break }
      let opened = Some(cipher.open(view)) catch { _ => None }
      guard opened is Some((kind, content, _, used)) else { break }
      at = at + used
      self.on_protected(epoch, kind, content)
    }
  }
  self.arm(now)
}

///|
/// A DTLS 1.2 record header at epoch 0 is plaintext: type, version, epoch,
/// 48-bit sequence, length, then the fragment.
fn decode12_record(view : BytesView) -> (@record.Kind, Bytes, Int32)? {
  if view.length() < header12 {
    return None
  }
  guard @record.Kind::of(view[0].to_int()) is Some(kind) else { return None }
  let len = @wire.read_u16(view, 11)
  let end = header12 + len
  if len > @record.max_fragment || view.length() < end {
    return None
  }
  Some((kind, view[header12:end].to_owned(), end))
}

///|
fn Conn12::on_clear(
  self : Conn12,
  epoch : UInt64,
  kind : @record.Kind,
  fragment : Bytes,
) -> Unit raise @alert.Alert {
  match kind {
    @record.Handshake => self.feed(fragment)
    @record.ChangeCipherSpec => {
      if fragment != b"\x01" {
        raise @alert.fatal(UnexpectedMessage)
      }
      // A retransmitted flight repeats its change_cipher_spec. It has no message sequence number
      // to deduplicate it, so the second one is recognised by the epoch it carries: a message that
      // ends epoch N is taken only while N is still the current one, and a copy that arrives after
      // the direction moved to N+1 is a duplicate.
      if epoch != self.epoch_r {
        return
      }
      // The handshake installs the new read keys as it takes this message; the epoch they belong to
      // is the one after the current, and the current cipher stays readable until the handshake
      // finishes (RFC 6347 §4.1).
      self.handshake.change_cipher_spec()
      self.epoch_r = self.epoch_r + 1UL
      self.read_on = true
    }
    @record.Alert => self.on_alert(fragment)
    _ => ()
  }
}

///|
fn Conn12::on_protected(
  self : Conn12,
  epoch : UInt64,
  kind : @record.Kind,
  content : Bytes,
) -> Unit raise @alert.Alert {
  match kind {
    @record.Handshake => self.feed(content)
    @record.ApplicationData => self.plain.write_bytesview(content)
    // A renegotiation's change_cipher_spec travels under the keys it retires, so it arrives here
    // rather than on the clear path. RFC 5246 §7.1 has it protected; RFC 6347 §4.2.5 numbers it
    // with the flight that ends the handshake.
    @record.ChangeCipherSpec => {
      if content != b"\x01" {
        raise @alert.fatal(UnexpectedMessage)
      }
      if epoch != self.epoch_r {
        return
      }
      self.handshake.change_cipher_spec()
      self.epoch_r = self.epoch_r + 1UL
      self.read_on = true
    }
    @record.Alert => self.on_alert(content)
    _ => ()
  }
}

///|
fn Conn12::on_alert(self : Conn12, body : Bytes) -> Unit raise @alert.Alert {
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
fn Conn12::feed(self : Conn12, fragment : Bytes) -> Unit raise @alert.Alert {
  let mut at = 0
  while at < fragment.length() {
    guard read_piece(fragment[at:]) is Some((piece, used)) else { break }
    at = at + used
    // RFC 6347 §4.2.2: a handshake that begins again starts numbering from zero, so the message
    // that begins it would otherwise be a sequence number already behind the one being waited for
    // and would be dropped as a duplicate. Which message that is depends on the side: a client
    // learns of it from a HelloRequest, a server from a ClientHello that arrives on a connection
    // that has already finished one — a client-initiated renegotiation, which is numbered from
    // zero on the server's side too, since it is the first message of this handshake either way.
    if whole_message(piece) && piece.seq == 0 {
      if self.client is Some(_) {
        if piece.kind == @msg.Kind::Other(0).code() &&
          self.handshake.is_connected() {
          // The client's own first message is its ClientHello, at zero. The HelloRequest is the
          // peer's zero and is taken at that number, but it never enters the transcript
          // (RFC 5246 §8), so the number the transcript counts from is already one.
          self.restart_numbering(incoming=0, outgoing=0)
          self.handshake.renumber12(incoming=1, outgoing=0)
        }
      } else if piece.kind == @msg.Kind::ClientHello.code() &&
        (self.handshake.is_connected() || self.renewing) {
        // The server's numbering continues from whatever it has already sent: a HelloRequest took
        // zero, and a server that was asked without having asked starts at zero itself.
        let outgoing = if self.renewing { self.sending } else { 0 }
        self.renewing = false
        self.restart_numbering(incoming=0, outgoing~)
      }
    }
    // The cookie exchange is answered here, before the handshake sees anything: a ClientHello
    // that has not proved it can receive at its address must not move the state machine or make
    // it derive a key, or a forged source has bought exactly what the cookie is there to refuse.
    if whole_message(piece) {
      if piece.kind == @msg.Kind::HelloVerifyRequest.code() {
        if self.client is None {
          raise @alert.fatal(UnexpectedMessage)
        }
        self.answer_hello_verify(piece.body)
        continue
      }
      if !self.verified && piece.kind == @msg.Kind::ClientHello.code() {
        if !self.check_cookie(piece.body, piece.seq) {
          continue
        }
      }
    }
    let whole = self.inbound.take(piece)
    if whole.length() > 0 {
      // RFC 6347 §4.2.4: a flight is acknowledged by the answer to it, and
      // there is no ACK message in this version.
      self.segs.clear()
      self.armed = false
      self.deadline = None
    }
    for message in whole {
      self.handshake.receive(self, message[:])
    }
  }
}

// ------------------------------------------------------------- the cookie

///|
/// Whether a fragment is its whole message, which the cookie exchange requires: a HelloVerifyRequest
/// is one message and a ClientHello that has not been verified is not reassembled.
fn whole_message(piece : Piece) -> Bool {
  piece.at == 0 && piece.body.length() == piece.total
}

///|
/// Answer a ClientHello with a HelloVerifyRequest, or say that the cookie it carried is the one
/// this server would have given (RFC 6347 §4.2.1).
///
/// Nothing is kept between the two: the cookie is a MAC of the address the datagram came from,
/// under a key that never leaves the server, so the second ClientHello can be judged on its own.
/// `false` means the message was not for the handshake — it was answered, or it was not ours.
fn Conn12::check_cookie(
  self : Conn12,
  body : Bytes,
  seq : Int32,
) -> Bool raise @alert.Alert {
  guard self.policy is Key(key) else { return true }
  guard @msg.read_hello(body[:], cookie=true) is Some(hello) else {
    raise @alert.fatal(DecodeError)
  }
  if hello.cookie.length() > 0 && accepts(key[:], self.peer[:], hello.cookie[:]) {
    // §4.2.2: the ClientHello that answers a HelloVerifyRequest is message 1, and the server's
    // first message is numbered from there. Both counters start where this message is.
    self.inbound = Flight::new(from=seq)
    self.sending = seq
    self.handshake.number12(from=seq)
    self.verified = true
    return true
  }
  // No cookie, or one this server never gave. Answer the address that asked and keep nothing:
  // the request carries the same message sequence as the hello it answers (RFC 6347 §4.2.2), and
  // is not a flight of its own, so no segment is kept for retransmission.
  let message = @msg.hello_verify_request(
    legacy_version,
    seal(key[:], self.peer[:])[:],
  )
  for one in pieces(message, seq~, room=self.room()) {
    self.out.push(self.frame(0UL, @record.Handshake, piece(one)))
  }
  false
}

///|
/// Take a HelloVerifyRequest: keep its cookie and send the ClientHello again with it
/// (RFC 6347 §4.2.1), on a handshake that has seen nothing else.
///
/// The handshake is rebuilt rather than patched because the cookie is part of the message the
/// transcript is taken over: the First ClientHello and the request are not in it, and the second
/// ClientHello is.
fn Conn12::answer_hello_verify(
  self : Conn12,
  body : Bytes,
) -> Unit raise @alert.Alert {
  guard self.client is Some(config) else { return }
  guard @msg.read_hello_verify_request(body[:]) is Some(cookie) else {
    raise @alert.fatal(DecodeError)
  }
  // A second request for the same handshake is a server this client cannot satisfy; the first
  // cookie is the only one it will ever have.
  if self.retried {
    return
  }
  self.retried = true
  self.segs.clear()
  // The same message again, with the cookie in the one field the request is about: the randomness
  // the first hello drew is replayed so that nothing else in it moves (RFC 6347 §4.2.1).
  self.draws.rewind()
  self.handshake = @tls.Handshake::client(
    config,
    self.host,
    rand=self.draw,
    now=self.wall,
    cookie=cookie[:],
  )
  self.inbound = Flight::new(from=1)
  self.handshake.number12(from=1)
  self.handshake.opening(self)
}
