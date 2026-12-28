// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// ------------------------------------------------------------------- sending

///|
fn Conn12::room(self : Conn12) -> Int32 {
  let _ = self
  1200 - header12 - @record.tag_size
}

///|
/// Frame one content unit at `epoch`, in the clear at epoch 0 and under the
/// epoch's cipher at epoch 1.
fn Conn12::frame(
  self : Conn12,
  epoch : UInt64,
  kind : @record.Kind,
  body : Bytes,
) -> Bytes raise @alert.Alert {
  if epoch == 0UL {
    let len = body.length()
    let out = Buffer()
    out.write_byte((kind.code() & 0xff).to_byte())
    @wire.u16(out, legacy_version)
    out.write_bytesview(seq_octets(0UL, self.plain_seq))
    @wire.u16(out, len)
    out.write_bytesview(body)
    self.plain_seq = self.plain_seq + 1UL
    out.to_bytes()
  } else {
    guard keyed12(self.keys_w, epoch) is Some(cipher) else {
      raise @alert.fatal(InternalError)
    }
    cipher.seal(kind, body[:])
  }
}

///|
/// Apply one `Layer` operation.
fn Conn12::emit(
  self : Conn12,
  kind : @record.Kind,
  content : BytesView,
) -> Unit raise @alert.Alert {
  match kind {
    @record.Handshake => {
      let cut = pieces(content, seq=self.sending, room=self.room())
      self.sending = self.sending + 1
      let epoch = self.epoch_w
      for one in cut {
        let record = self.frame(epoch, Handshake, piece(one))
        self.out.push(record)
        self.segs.push({ piece: one, epoch, })
      }
    }
    _ => {
      let epoch = self.epoch_w
      let record = self.frame(epoch, kind, content.to_owned())
      self.out.push(record)
    }
  }
}

///|
/// One datagram for the peer, emptied by the call.
pub fn Conn12::take(self : Conn12) -> Bytes {
  if self.out.length() == 0 {
    return b""
  }
  let first = self.out[0]
  let _ = self.out.remove(0)
  first
}

///|
/// Start the numbering again for a handshake that begins anew (RFC 6347 §4.2.2).
///
/// Both numbers this layer keeps are set here together with the two the handshake keeps for the
/// transcript, so a message carries one number and is hashed under the same one. `incoming` is the
/// number the next message from the peer will carry — zero, since "the first message each side
/// transmits in each handshake always has message_seq = 0" — and `outgoing` is the number this end
/// will put on its next message, which is one when a HelloRequest has already taken zero.
fn Conn12::restart_numbering(
  self : Conn12,
  incoming~ : Int32,
  outgoing~ : Int32,
) -> Unit {
  self.inbound = Flight::new(from=incoming)
  self.sending = outgoing
  self.handshake.renumber12(incoming~, outgoing~)
}

///|
/// Ask the peer for a second handshake (RFC 6347 §4.2). A server only: the HelloRequest is the
/// server's message, and the client answers it with a ClientHello under the epoch in force, which
/// this connection reads with the keys it already has. The new handshake's keys land at the next
/// epoch, and the old ones stay readable until it finishes (RFC 6347 §4.1).
pub fn Conn12::renegotiate(
  self : Conn12,
  now~ : Int64,
) -> Unit raise @alert.Alert {
  // A HelloRequest during a handshake is what RFC 5246 §7.4.1.1 says a client ignores, and a second
  // one of this end's would renumber a handshake already under way.
  if self.renewing || !self.handshake.is_connected() {
    raise @alert.fatal(InternalError)
  }
  self.renewing = true
  self.restart_numbering(incoming=0, outgoing=0)
  self.handshake.renegotiate(self)
  // The HelloRequest took number zero and never enters the transcript (RFC 5246 §8), so the two
  // counters have to be told about it rather than advanced by it.
  self.handshake.renumber12(incoming=0, outgoing=1)
  self.sending = 1
  self.arm(now)
}

///|
/// Queue application data, cut to fit the path's datagram size.
pub fn Conn12::write(
  self : Conn12,
  data : BytesView,
  now~ : Int64,
) -> Unit raise @alert.Alert {
  if !self.write_on {
    raise @alert.fatal(InternalError)
  }
  let room = self.room()
  let mut at = 0
  while at < data.length() {
    let take = if data.length() - at < room { data.length() - at } else { room }
    self.out.push(
      self.frame(self.epoch_w, ApplicationData, data[at:at + take].to_owned()),
    )
    at = at + take
  }
  self.arm(now)
}

///|
/// Application data received, emptied by the call.
pub fn Conn12::read(self : Conn12) -> Bytes {
  let out = self.plain.to_bytes()
  self.plain.reset()
  out
}

///|
/// Queue close_notify and stop accepting data.
pub fn Conn12::close(self : Conn12, now~ : Int64) -> Unit {
  self.handshake.close(self)
  self.arm(now)
}

// -------------------------------------------------------------------- timing

///|
fn Conn12::arm(self : Conn12, now : Int64) -> Unit {
  if !self.armed && self.segs.length() > 0 {
    self.armed = true
    self.deadline = Some(now + self.rto)
  }
}

///|
/// When [`tick`] is next due, in the same milliseconds `now` is given in, or
/// `None` when no flight is outstanding.
pub fn Conn12::deadline(self : Conn12) -> Int64? {
  self.deadline
}

///|
/// Report the clock and resend the whole unacknowledged flight when it is due
/// (RFC 6347 §4.2.4). DTLS 1.2 has no ACK message: a flight is acknowledged by
/// the answer to it, and nothing else.
pub fn Conn12::tick(self : Conn12, now~ : Int64) -> Unit raise @alert.Alert {
  if !self.armed {
    return
  }
  guard self.deadline is Some(due) && now >= due else { return }
  for seg in self.segs {
    let record = self.frame(seg.epoch, Handshake, piece(seg.piece))
    self.out.push(record)
  }
  self.rto = if self.rto * 2L > 60000L { 60000L } else { self.rto * 2L }
  self.deadline = Some(now + self.rto)
}

// ---------------------------------------------------------------------- layer

///|
impl @tls.Layer for Conn12 with fn send(self, kind, content) {
  self.emit(kind, content)
}

///|
impl @tls.Layer for Conn12 with fn install(self, direction, epoch, keys) {
  // The handshake names the epoch of a TLS 1.2 stream, which is always the first one. A datagram
  // connection that has already run a handshake is at a later epoch, and a new handshake's keys
  // belong to the one after the current, so the number comes from this side's counter and the
  // parameter is only a hint.
  ignore(epoch)
  match keys {
    @tls.Block(suite, key, iv, mac, etm) => {
      let next = match direction {
        @tls.Write => self.epoch_w + 1UL
        @tls.Read => self.epoch_r + 1UL
      }
      let cipher = Cipher12::new(
        suite,
        key[:],
        iv[:],
        mac_key=mac[:],
        etm~,
        rand=self.rand,
        epoch=next,
      )
      match direction {
        @tls.Write => {
          keys12_put(self.keys_w, cipher)
          // RFC 6347 §4.1: the old epoch is readable "until the handshake has completed", so one
          // behind the current is kept and anything older than that cannot be named by a datagram
          // this connection would still accept.
          keys12_prune(self.keys_w, next)
        }
        @tls.Read => {
          keys12_put(self.keys_r, cipher)
          keys12_prune(self.keys_r, next)
        }
      }
    }
    @tls.Traffic(_, _) => ()
  }
}

///|
impl @tls.Layer for Conn12 with fn change_cipher_spec(self) {
  // RFC 5246 §7.1 has the message "encrypted and compressed under the current (not the pending)
  // connection state", and RFC 6347 §4.1 numbers it with the epoch it ends. In the first handshake
  // the current state is the null cipher and the record is a bare octet at epoch zero; in a
  // renegotiation it is the keys of the epoch being retired, and the record carries that epoch.
  self.emit(ChangeCipherSpec, b"\x01") catch {
    _ => return
  }
  self.epoch_w = self.epoch_w + 1UL
  self.write_on = true
}

///|
impl @tls.Layer for Conn12 with fn open(self) {
  ignore(self)
}

///|
impl @tls.Layer for Conn12 with fn datagram(self) -> Bool {
  ignore(self)
  true
}

///|
impl @tls.Layer for Conn12 with fn keyed(self, direction) -> Bool {
  match direction {
    @tls.Write => self.write_on
    @tls.Read => self.read_on
  }
}
