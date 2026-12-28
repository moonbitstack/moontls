// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn Conn::open_record(
  self : Conn,
  raw : Bytes,
  used : Int32,
  rec : @record.Record,
) -> Unit raise @alert.Alert {
  match self.reader {
    None => self.dispatch(rec.kind, rec.fragment, keyed=false)
    Some(r) if r.is_tls12() => {
      let (kind, content) = r.open(raw[:])
      self.dispatch(kind, content, keyed=true)
    }
    // A peer that gives up mid-handshake may not have the keys to seal its alert yet.
    Some(_) if rec.kind is Alert && !(self.phase is Open) =>
      self.dispatch(Alert, rec.fragment, keyed=false)
    Some(r) => {
      if rec.kind != ApplicationData {
        raise @alert.fatal(UnexpectedMessage)
      }
      let (kind, content) = r.open(raw[:]) catch {
        @alert.Alert(kind=BadRecordMac, ..) if self.skip_early(used) => return
        e => raise e
      }
      self.early = 0
      self.dispatch(kind, content, keyed=true)
    }
  }
}

///|
/// A change_cipher_spec, which RFC 5246 §7.1 protects under the current state and RFC 8446 §D.4
/// sends bare. A TLS 1.2 one that arrives as more than the single octet — a renegotiation's, under
/// the keys the connection has been using — is opened first; one octet in the clear is what a first
/// handshake's null cipher leaves, and what a middlebox-compatibility mode sends.
fn Conn::on_change_cipher_spec12(
  self : Conn,
  rec : @record.Record,
  raw : Bytes,
) -> Unit raise @alert.Alert {
  match self.reader {
    Some(r) if r.is_tls12() && rec.fragment.length() != 1 => {
      let (_, content) = r.open(raw[:])
      self.on_change_cipher_spec(content)
    }
    _ => self.on_change_cipher_spec(rec.fragment)
  }
}

///|
/// RFC 8446 §5: a middlebox-compatibility change_cipher_spec, the single octet 1, may arrive
/// between the first ClientHello and the peer's Finished, and is dropped. One before the
/// ClientHello, after the Finished, with other content, inside a handshake message, or a second
/// one (§D.4 has a peer send one, and OpenSSL and BoringSSL take no more) is an
/// unexpected_message.
fn Conn::on_change_cipher_spec(
  self : Conn,
  fragment : Bytes,
) -> Unit raise @alert.Alert {
  if self.version is Some(Tls10 | Tls11 | Tls12) {
    return self.on_cipher12(fragment)
  }
  let started = match self.side {
    Client(_, _) => true
    Server(_) => self.transcript is Some(_)
  }
  if fragment != b"\x01" ||
    !started ||
    self.ccs_read ||
    self.phase is Open ||
    self.messages.length() > 0 {
    raise @alert.fatal(UnexpectedMessage)
  }
  self.ccs_read = true
}

///|
/// RFC 8446 §4.2.10: a server that declines a client's 0-RTT data reads past it, up to its
/// `early_limit` — as records it has no key for after a HelloRetryRequest, as records that do
/// not open under the handshake key otherwise. Only application data counts against the limit
/// (§4.6.1), so a record of `size` octets counts less its header, the inner content type and
/// the AEAD tag. Whether it may still be dropped.
fn Conn::skip_early(self : Conn, size : Int32) -> Bool {
  let data = @cmp.maximum(0, size - @record.header - 1 - @record.tag_size)
  if self.early == 0 || data > self.early {
    return false
  }
  self.early = self.early - data
  true
}

///|
/// RFC 8446 §5.1: a message the keys change after must end its record, so nothing read under the
/// old keys is taken as if it came under the new ones.
fn Conn::aligned(self : Conn) -> Unit raise @alert.Alert {
  if self.messages.length() > 0 {
    raise @alert.fatal(UnexpectedMessage)
  }
}

///|
/// Whether a record this end just opened breaks RFC 8449 §4's promise. The limit is negotiated, not
/// dictated: it binds the peer only when the peer named one of its own, and a peer that names none
/// keeps sending the 16 KiB records it always did. TLS 1.3 counts the inner content type against
/// the limit and TLS 1.2 does not, because in 1.2 the type is in the header.
fn Conn::past_limit(self : Conn, keyed : Bool, size : Int32) -> Bool {
  if !keyed || self.our_limit <= 0 || self.peer_limit <= 0 {
    return false
  }
  let typed = if self.version is Some(Tls10 | Tls11 | Tls12) { 0 } else { 1 }
  size + typed > self.our_limit
}

///|
fn Conn::dispatch(
  self : Conn,
  kind : @record.Kind,
  content : Bytes,
  keyed~ : Bool,
) -> Unit raise @alert.Alert {
  // RFC 8446 §5.1: a handshake or alert fragment is never empty, sealed and padded or not.
  if content.length() == 0 && kind is (Handshake | Alert) {
    raise @alert.fatal(UnexpectedMessage)
  }
  // RFC 8449 §4: what this end said it would read is a promise the peer is held to, for the
  // records it protects; a ServerHello carrying a post-quantum share runs past most limits.
  if self.past_limit(keyed, content.length()) {
    raise @alert.fatal(RecordOverflow)
  }
  match kind {
    Handshake => {
      for b in content {
        self.messages.push(b)
      }
      self.handshake()
    }
    Alert => {
      let alert = @alert.decode(content[:]) catch {
        @alert.Refused => raise @alert.fatal(DecodeError)
      }
      let @alert.Alert(level~, kind~) = alert
      match (level, kind) {
        // RFC 8446 §6.1: a party that receives close_notify and has not sent one of its own must
        // send one back before it closes. A peer that waits for the answer and gets a bare FIN
        // instead has no way to tell a clean shutdown from a truncation.
        (_, CloseNotify) => self.close()
        // RFC 5746 §3.7: a warning that declines a renegotiation is not a failure, and the
        // connection it arrived on goes on.
        (Warning, NoRenegotiation) => ()
        (Warning, UserCanceled) => ()
        _ => {
          self.phase = Closed
          raise alert
        }
      }
    }
    ApplicationData => {
      // RFC 5246 §7.1: while a renegotiation runs, "the communicating parties may continue to send
      // data using the old CipherSpec", and the receiver buffers it until the handshake completes.
      // TLS 1.3 has no renegotiation, and never reaches this with a handshake in flight.
      guard (self.phase is Open || self.renegotiating()) &&
        self.messages.length() == 0 else {
        raise @alert.fatal(UnexpectedMessage)
      }
      self.plain.write_bytesview(content)
    }
    _ => raise @alert.fatal(UnexpectedMessage)
  }
}

///|
/// Every whole handshake message buffered, in order.
fn Conn::handshake(self : Conn) -> Unit raise @alert.Alert {
  while self.messages.length() >= 4 {
    let len = (self.messages[1].to_int() << 16) |
      (self.messages[2].to_int() << 8) |
      self.messages[3].to_int()
    if self.messages.length() < 4 + len {
      break
    }
    let raw = Bytes::from_array(self.messages[0:4 + len])
    self.messages.drain(0, 4 + len) |> ignore
    let kind = @msg.Kind::of(raw[0].to_int())
    let body = raw[4:].to_owned()
    match self.side {
      Client(config, host) => self.on_client(config, host, kind, body, raw)
      Server(config) => self.on_server(config, kind, body, raw)
    }
  }
}

///|
/// A KeyUpdate from the peer (RFC 8446 §4.6.3): new read keys, and new write keys too when asked.
fn Conn::on_update(self : Conn, body : Bytes) -> Unit raise @alert.Alert {
  // RFC 9001 §6: QUIC updates keys in its packets, and a KeyUpdate message is an error there.
  // TLS 1.2 has no such message.
  if self.quic is Some(_) || self.version is Some(Tls10 | Tls11 | Tls12) {
    raise @alert.fatal(UnexpectedMessage)
  }
  self.aligned()
  let requested = match body.to_array() {
    [b'\x00'] => false
    [b'\x01'] => true
    [_] => raise @alert.fatal(IllegalParameter)
    _ => raise @alert.fatal(DecodeError)
  }
  let client = self.side is Client(_, _)
  if client {
    self.server_app = next_secret(self.server_app, self.digest())
    self.reader.unwrap().rekey(self.server_app[:])
  } else {
    self.client_app = next_secret(self.client_app, self.digest())
    self.reader.unwrap().rekey(self.client_app[:])
  }
  if requested {
    self.send_update(false)
  }
}

///|
fn Conn::send_update(self : Conn, request : Bool) -> Unit raise @alert.Alert {
  let body = if request { b"\x01" } else { b"\x00" }
  self.send_handshake(@msg.frame(KeyUpdate, body[:]))
  if self.side is Client(_, _) {
    self.client_app = next_secret(self.client_app, self.digest())
    self.writer.unwrap().rekey(self.client_app[:])
  } else {
    self.server_app = next_secret(self.server_app, self.digest())
    self.writer.unwrap().rekey(self.server_app[:])
  }
}

///|
/// The peer's Finished (RFC 8446 §4.4.4): verify_data is exactly as long as the hash, so another
/// length is a decode_error rather than a MAC that fails.
fn Conn::check_finished(
  self : Conn,
  secret : Bytes,
  body : Bytes,
) -> Unit raise @alert.Alert {
  let d = self.digest()
  if body.length() != d.size() {
    raise @alert.fatal(DecodeError)
  }
  if !@keys.finished_ok(
      secret[:],
      self.th()[:],
      body[:],
      digest=d,
      prefix=self.prefix(),
    ) {
    raise @alert.fatal(DecryptError)
  }
}

///|
fn next_secret(secret : Bytes, digest : @keys.Digest) -> Bytes {
  @keys.expand_label(secret[:], b"traffic upd", b"", len=digest.size(), digest~)
}
