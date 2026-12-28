// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn Conn::fail(self : Conn, kind : @alert.Kind) -> Unit {
  if self.phase is Closed {
    return
  }
  self.send_alert(@alert.fatal(kind))
  self.phase = Closed
}

///|
fn Conn::send_alert(self : Conn, alert : @alert.Alert) -> Unit {
  let body = @alert.encode(alert)
  match self.pipe {
    Some(p) => {
      p.push(Alert(body))
      return
    }
    None => ()
  }
  match self.writer {
    Some(w) =>
      self.outbox.write_bytesview(w.seal(Alert, body[:]) catch { _ => return })
    None =>
      self.outbox.write_bytesview(
        @record.encode(Alert, body[:], version=self.wire) catch {
          _ => return
        },
      )
  }
}

///|
/// A change_cipher_spec: RFC 8446 §D.4's dummy one, sent once and always in the clear, or TLS 1.2's,
/// which changes the keys.
///
/// RFC 5246 §7.1 makes the TLS 1.2 one "encrypted and compressed under the current (not the
/// pending) connection state". On a first handshake the current state is the null cipher, so the
/// octet travels bare; on a renegotiation the state is the one the connection has been using, and
/// the message is a sealed record — an AEAD suite makes it seventeen octets, a fact no two ends of
/// this library could ever have noticed in each other.
fn Conn::send_change_cipher_spec(self : Conn) -> Unit {
  if self.ccs_sent || self.quic is Some(_) {
    return
  }
  self.ccs_sent = true
  match self.pipe {
    Some(p) => {
      p.push(ChangeCipherSpec)
      return
    }
    None => ()
  }
  let legacy = match self.version {
    Some(v) => v.is_legacy()
    None => false
  }
  match (legacy, self.writer) {
    (true, Some(w)) =>
      self.outbox.write_bytesview(
        w.seal(ChangeCipherSpec, b"\x01"[:]) catch {
          _ => return
        },
      )
    _ =>
      self.outbox.write_bytesview(
        @record.encode(ChangeCipherSpec, b"\x01"[:], version=self.wire) catch {
          _ => return
        },
      )
  }
}

///|
/// Queue handshake messages: in the clear before keys, sealed after.
fn Conn::send_handshake(self : Conn, data : Bytes) -> Unit raise @alert.Alert {
  if self.quic is Some(q) {
    q.steps.push(Send(q.writing, data))
    return
  }
  if self.pipe is Some(p) {
    for message in split_messages(data[:]) {
      p.push(Message(message))
    }
    return
  }
  let mut at = 0
  while at < data.length() {
    let end = @cmp.minimum(at + @record.max_fragment, data.length())
    let part = data[at:end]
    match self.writer {
      Some(w) => self.outbox.write_bytesview(w.seal(Handshake, part))
      None =>
        self.outbox.write_bytesview(
          @record.encode(Handshake, part, version=self.wire),
        )
    }
    at = end
  }
}

///|
fn Conn::digest(self : Conn) -> @keys.Digest {
  // RFC 2246 §5: 1.0 and 1.1 hash the handshake with MD5 and SHA-1 and run both in the PRF,
  // whatever the suite's own hash is.
  if self.version is Some(Tls10 | Tls11) {
    return Md5Sha1
  }
  match (self.suite12, self.suite) {
    (Some(s), _) => s.digest
    (_, Some(s)) => s.digest()
    _ => Sha256
  }
}

///|
fn Conn::record(self : Conn, message : BytesView) -> Unit {
  self.add_transcript(message, incoming=true)
}

///|
/// Fold a message this end sent into the transcript. A DTLS 1.2 transcript holds the message as it
/// went out, so where and how it was sent is as much a part of it as what it said.
fn Conn::record_sent(self : Conn, message : BytesView) -> Unit {
  self.add_transcript(message, incoming=false)
}

///|
fn Conn::add_transcript(
  self : Conn,
  message : BytesView,
  incoming~ : Bool,
) -> Unit {
  guard self.transcript is Some(t) else { return }
  if !self.wire12 {
    t.add(message)
    return
  }
  guard message.length() >= 4 else { return }
  let mut seq = self.seq_out
  if incoming {
    seq = self.seq_in
    self.seq_in = self.seq_in + 1
  } else {
    self.seq_out = self.seq_out + 1
  }
  // RFC 6347 §4.2.2's header: the type and length of TLS's, then the message number and the
  // fragment range, which is the whole message.
  let framed = Buffer()
  framed.write_byte(message[0])
  @wire.u24(framed, message.length() - 4)
  @wire.u16(framed, seq)
  @wire.u24(framed, 0)
  @wire.u24(framed, message.length() - 4)
  framed.write_bytesview(message[4:])
  t.add(framed.to_bytes())
}

///|
fn Conn::th(self : Conn) -> Bytes {
  match self.transcript {
    Some(t) => t.hash()
    None => b""
  }
}

///|
/// Start the transcript once the suite fixes its hash. After a HelloRetryRequest the first
/// ClientHello enters as its hash in a synthetic message_hash message (RFC 8446 §4.4.1).
fn Conn::begin_transcript(self : Conn, retry : Bytes?) -> Unit {
  let t = @keys.Transcript::new(digest=self.digest())
  match retry {
    Some(hrr) => {
      let hash = if self.retry_history.length() > 0 {
        self.retry_history
      } else {
        self.digest().hash(self.first_hello[:])
      }
      t.add(@msg.frame(Other(254), hash[:])[:])
      t.add(hrr[:])
    }
    None => ()
  }
  self.transcript = Some(t)
}

///|
/// Ask the next ClientHello to echo a cookie (RFC 8446 §4.2.2). The rules cannot be changed once
/// set: they are what the peer will be held to, and a retransmitted hello arrives on the same
/// connection.
fn Conn::demand_cookie(
  self : Conn,
  seal~ : (BytesView, Int32?) -> Bytes,
  open~ : (BytesView) -> (Bytes, Int32?)?,
) -> Unit raise @alert.Alert {
  guard self.side is Server(_) else { raise @alert.fatal(InternalError) }
  if self.cookie is None {
    self.cookie = Some({ seal, open, })
  }
}

///|
/// Read every whole record in the inbox, and every whole handshake message they complete.
fn Conn::pump(self : Conn) -> Unit raise @alert.Alert {
  while self.phase.reading() {
    let view = Bytes::from_array(self.inbox)
    let legacy = match self.version {
      Some(v) => v.is_legacy()
      None => false
    }
    let read = if legacy {
      @record.decode12(view[:])
    } else {
      @record.decode_encrypted(view[:])
    }
    guard read is Some((rec, used)) else { break }
    // RFC 8446 §5.1: only a TLSCiphertext may run past 2^14, which in 1.3 is application_data and
    // in 1.2 is anything under a key.
    let keyed = if legacy {
      self.reader is Some(_)
    } else {
      rec.kind is ApplicationData
    }
    if !keyed && rec.fragment.length() > @record.max_fragment {
      raise @alert.fatal(RecordOverflow)
    }
    let raw = view[0:used].to_owned()
    self.inbox.drain(0, used) |> ignore
    match rec.kind {
      ChangeCipherSpec => self.on_change_cipher_spec12(rec, raw)
      // §4.2.10: 0-RTT records arrive under the early key, which only exists once the ClientHello
      // that offered them has been read, and §4.5 closes them with an EndOfEarlyData under the
      // same key. Nothing comes under the handshake key before that message, so a record the
      // early key cannot open is a bad record.
      ApplicationData if self.early_reader is Some(_) => {
        let (kind, content) = self.early_reader.unwrap().open(raw[:])
        match kind {
          ApplicationData => {
            if content.length() > self.early_left {
              raise @alert.fatal(UnexpectedMessage)
            }
            self.early_left = self.early_left - content.length()
            self.plain.write_bytesview(content)
          }
          Handshake if content ==
            @msg.frame(EndOfEarlyData, @msg.end_of_early_data()) =>
            self.dispatch(Handshake, content, keyed=true)
          Alert => self.dispatch(Alert, content, keyed=true)
          _ => raise @alert.fatal(UnexpectedMessage)
        }
      }
      ApplicationData if self.reader is None && self.skip_early(used) => ()
      _ => self.open_record(raw, used, rec)
    }
  }
}

///|
/// Read one record under whichever key is in force: none before the handshake has one, the TLS 1.2
/// cipher when the connection is that old, the handshake or application cipher otherwise.
