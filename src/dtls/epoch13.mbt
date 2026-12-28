// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// ------------------------------------------------------------------- sending

///|
fn Conn13::room(self : Conn13) -> Int32 {
  let _ = self
  1200 - plaintext_header - @record.tag_size
}

///|
/// Seal one content unit under `epoch`'s write keys, or in the clear at epoch 0.
fn Conn13::seal_at(
  self : Conn13,
  epoch : UInt64,
  kind : @record.Kind,
  body : Bytes,
) -> (Bytes, Number) raise @alert.Alert {
  match self.writes.get(epoch) {
    Some(cipher) => {
      let number = cipher.next()
      (cipher.seal(kind, body[:], shape=self.shell), number)
    }
    None => {
      let number = { epoch: 0UL, seq: self.plain_seq, }
      self.plain_seq = self.plain_seq + 1UL
      (encode(kind, number, body[:]), number)
    }
  }
}

///|
/// Apply one `Layer` operation. The handshake calls this, never a caller.
fn Conn13::emit(
  self : Conn13,
  kind : @record.Kind,
  content : BytesView,
) -> Unit raise @alert.Alert {
  match kind {
    @record.Handshake => {
      let cut = pieces(content, seq=self.sending, room=self.room())
      self.sending = self.sending + 1
      let epoch = self.write_epoch
      for one in cut {
        let (record, number) = self.seal_at(epoch, Handshake, piece(one))
        self.out.push(record)
        self.segs.push({
          piece: one,
          epoch,
          number: Some(number),
          acked: false,
        })
      }
    }
    _ => {
      let (record, _) = self.seal_at(self.write_epoch, kind, content.to_owned())
      self.out.push(record)
    }
  }
}

///|
/// One datagram for the peer, emptied by the call.
pub fn Conn13::take(self : Conn13) -> Bytes {
  if self.out.length() == 0 {
    return b""
  }
  let first = self.out[0]
  let _ = self.out.remove(0)
  first
}

///|
/// Queue application data, cut to fit the path's datagram size.
pub fn Conn13::write(
  self : Conn13,
  data : BytesView,
  now~ : Int64,
) -> Unit raise @alert.Alert {
  if self.write_epoch == 0UL {
    raise @alert.fatal(InternalError)
  }
  let room = self.room()
  let mut at = 0
  while at < data.length() {
    let take = if data.length() - at < room { data.length() - at } else { room }
    let (record, _) = self.seal_at(
      self.write_epoch,
      ApplicationData,
      data[at:at + take].to_owned(),
    )
    self.out.push(record)
    at = at + take
  }
  self.arm(now)
}

///|
/// Application data received, emptied by the call.
pub fn Conn13::read(self : Conn13) -> Bytes {
  let out = self.plain.to_bytes()
  self.plain.reset()
  out
}

///|
/// Queue close_notify and stop accepting data.
pub fn Conn13::close(self : Conn13, now~ : Int64) -> Unit {
  self.handshake.close(self)
  self.arm(now)
}

// -------------------------------------------------------------------- timing

///|
fn Conn13::arm(self : Conn13, now : Int64) -> Unit {
  if !self.armed && self.segs.iter().any(fn(s) { !s.acked }) {
    self.armed = true
    self.deadline = Some(now + self.rto)
  }
}

///|
/// When [`tick`] is next due, in the same milliseconds `now` is given in, or
/// `None` when nothing is outstanding.
pub fn Conn13::deadline(self : Conn13) -> Int64? {
  self.deadline
}

///|
/// Report the clock and retransmit what is overdue (RFC 9147 §5.8).
pub fn Conn13::tick(self : Conn13, now~ : Int64) -> Unit raise @alert.Alert {
  if !self.armed {
    return
  }
  guard self.deadline is Some(due) && now >= due else { return }
  for seg in self.segs {
    if !seg.acked {
      let (record, number) = self.seal_at(
        seg.epoch,
        Handshake,
        piece(seg.piece),
      )
      self.out.push(record)
      seg.number = Some(number)
    }
  }
  self.rto = if self.rto * 2L > 60000L { 60000L } else { self.rto * 2L }
  self.deadline = Some(now + self.rto)
}

///|
fn Conn13::retire(self : Conn13, numbers : ArrayView[Number]) -> Unit {
  for seg in self.segs {
    match seg.number {
      Some(number) if numbers.contains(number) => seg.acked = true
      _ => ()
    }
  }
  if !self.segs.iter().any(fn(s) { !s.acked }) {
    self.segs.clear()
    self.armed = false
    self.deadline = None
  }
}

// ---------------------------------------------------------------------- layer

///|
impl @tls.Layer for Conn13 with fn send(self, kind, content) {
  self.emit(kind, content)
}

///|
impl @tls.Layer for Conn13 with fn install(self, direction, epoch, keys) {
  match keys {
    @tls.Traffic(suite, secret) => {
      let cipher = Cipher::new(
        secret,
        epoch~,
        digest=suite.digest(),
        aead=aead_of(suite),
        mask=mask_of(suite),
        len=suite.key_size(),
        tag=suite.tag_size(),
      )
      match direction {
        @tls.Write => {
          self.writes[epoch] = cipher
          self.write_epoch = epoch
        }
        @tls.Read => self.readers[epoch] = cipher
      }
    }
    @tls.Block(_, _, _, _, _) => ()
  }
}

///|
impl @tls.Layer for Conn13 with fn change_cipher_spec(self) {
  ignore(self)
}

///|
impl @tls.Layer for Conn13 with fn open(self) {
  ignore(self)
}

///|
impl @tls.Layer for Conn13 with fn datagram(self) -> Bool {
  ignore(self)
  true
}

///|
impl @tls.Layer for Conn13 with fn keyed(self, direction) -> Bool {
  match direction {
    @tls.Write => self.write_epoch != 0UL
    @tls.Read => self.readers.length() > 0
  }
}

// ---------------------------------------------------------------- accessors

///|
/// Whether the handshake has completed and the connection is open.
pub fn Conn13::is_connected(self : Conn13) -> Bool {
  self.handshake.is_connected()
}

///|
/// Whether the connection has ended.
pub fn Conn13::is_closed(self : Conn13) -> Bool {
  self.handshake.is_closed()
}

///|
/// The application protocol ALPN settled on (RFC 7301).
pub fn Conn13::alpn(self : Conn13) -> String? {
  self.handshake.alpn()
}

///|
/// The peer's certificate chain, DER, leaf first.
pub fn Conn13::peer(self : Conn13) -> Array[Bytes] {
  self.handshake.peer()
}

///|
/// The host name a client asked for by SNI (RFC 6066 §3), on a server.
pub fn Conn13::server_name(self : Conn13) -> String? {
  self.handshake.server_name()
}

///|
/// The key-exchange group the handshake ran.
pub fn Conn13::group(self : Conn13) -> Int32? {
  self.handshake.group()
}

///|
/// The version negotiated, which for this connection is TLS 1.3.
pub fn Conn13::version(self : Conn13) -> @tls.Version? {
  self.handshake.version()
}

///|
/// The TLS 1.3 suite negotiated.
pub fn Conn13::suite(self : Conn13) -> @record.Suite? {
  self.handshake.suite()
}

///|
/// Why a client refused the server's chain, when it did.
pub fn Conn13::refused(self : Conn13) -> @x509.Refused? {
  self.handshake.refused()
}

///|
/// The keying material a DTLS-SRTP handshake exported (RFC 5764 §4.2), or
/// `None` when `use_srtp` was not negotiated.
pub fn Conn13::srtp(self : Conn13) -> @srtp.Keys? {
  self.handshake.srtp()
}
