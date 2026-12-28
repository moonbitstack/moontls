// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn Conn::pipe_client(
  config : Client,
  host : String,
  rand~ : (Int32) -> Bytes,
  now~ : Int64,
  cookie~ : BytesView = b""[:],
) -> Conn raise @alert.Alert {
  if (config.cert.length() > 0) != (config.cert_key is Some(_)) {
    raise @alert.fatal(InternalError)
  }
  let conn = Conn::make(
    Client(config, host),
    rand,
    now,
    Expect(@hs.Client::new()),
    pipe=Pipe::new(),
    legacy_datagram=true,
  )
  conn.verify_cookie = cookie.to_owned()
  // RFC 9147 §5.3: over a datagram the session id is empty unless it names a DTLS 1.2 session
  // being resumed, and no server echoes it — there is no middlebox compatibility mode in DTLS.
  conn.session = b""
  conn.hello_first(config)
  conn
}

///|
/// A server handshake whose wire frames messages itself.
fn Conn::pipe_server(
  config : Server,
  rand~ : (Int32) -> Bytes,
  now? : Int64,
) -> Conn {
  Conn::make(
    Server(config),
    rand,
    now.unwrap_or(0L),
    Waiting,
    pipe=Pipe::new(),
    legacy_datagram=true,
  )
}

///|
/// Feed one whole TLS handshake message — type, 24-bit length, body — with no
/// record or DTLSHandshake framing. A fatal alert is queued for the transport
/// before it is raised, so the peer is told why.
fn Conn::feed_message(
  self : Conn,
  message : BytesView,
) -> Unit raise @alert.Alert {
  if self.phase is Closed {
    return
  }
  for b in message {
    self.messages.push(b)
  }
  self.handshake() catch {
    @alert.Alert(level~, kind~) => {
      self.fail(kind)
      raise @alert.Alert(level~, kind~)
    }
  }
}

///|
/// What the handshake has asked of a message-framing transport since the last
/// call, in order, emptied by it.
fn Conn::take_pipe(self : Conn) -> Array[Out] {
  match self.pipe {
    Some(p) => {
      let out = p.out.copy()
      p.out.clear()
      out
    }
    None => []
  }
}

///|
/// Whether this end sent the ClientHello.
fn Conn::is_client(self : Conn) -> Bool {
  self.side is Client(_, _)
}

///|
/// The label prefix the key schedule runs under: `dtls13` over datagrams
/// (RFC 9147 §5.9), `tls13 ` over a stream.
fn Conn::prefix(self : Conn) -> BytesView {
  if self.datagram {
    @keys.datagram[:]
  } else {
    @keys.prefix[:]
  }
}

///|
fn Conn::hello_first(self : Conn, config : Client) -> Unit raise @alert.Alert {
  self.client_random = (self.rand)(32)
  self.send_hello(self.opening_shares(config), None)
}

///|
/// A key share for each of the first `shares` groups, the secrets kept for the answer.
fn Conn::opening_shares(
  self : Conn,
  config : Client,
) -> Array[(Int32, Bytes)] raise @alert.Alert {
  let groups = if config.groups.is_empty() {
    [@ext.x25519]
  } else {
    config.groups
  }
  let count = if config.shares < 1 {
    1
  } else if config.shares > groups.length() {
    groups.length()
  } else {
    config.shares
  }
  self.shares = []
  let sent = []
  // A group this build does not run can still be named in supported_groups; it gets no share.
  for group in groups {
    if sent.length() == count {
      break
    }
    if (Some(kx_of(group)) catch { _ => None }) is None {
      continue
    }
    let (secret, public) = share(group, self.rand)
    self.shares.push((group, secret))
    sent.push((group, public))
  }
  sent
}

///|
/// Feed ciphertext from the peer. A fatal alert raised here has also been queued for `take`, so
/// the peer is told why before the connection is dropped.
pub fn Conn::receive(self : Conn, data : BytesView) -> Unit raise @alert.Alert {
  if self.phase is Closed {
    return
  }
  for b in data {
    self.inbox.push(b)
  }
  self.pump() catch {
    @alert.Alert(level~, kind~) => {
      self.fail(kind)
      raise @alert.Alert(level~, kind~)
    }
  }
}

///|
/// Ciphertext for the peer, emptied by the call.
pub fn Conn::take(self : Conn) -> Bytes {
  let out = self.outbox.to_bytes()
  self.outbox.reset()
  out
}

///|
/// Application data received, emptied by the call.
pub fn Conn::read(self : Conn) -> Bytes {
  let out = self.plain.to_bytes()
  self.plain.reset()
  out
}

///|
/// Whether a second handshake is running on a connection that has already had one. RFC 5246 §7.1
/// lets application data keep flowing under the old CipherSpec while it does, so both the reading
/// and the writing side ask this rather than `phase is Open`.
fn Conn::renegotiating(self : Conn) -> Bool {
  self.version is Some(Tls10 | Tls11 | Tls12) &&
  self.client_finished.length() > 0 &&
  self.server_finished.length() > 0
}

///|
/// Queue application data for the peer, in records of at most 2^14 octets.
pub fn Conn::write(self : Conn, data : BytesView) -> Unit raise @alert.Alert {
  guard (
      self.phase is Open || (self.phase is Legacy(_) && self.renegotiating())
    ) &&
    self.writer is Some(_) else {
    raise @alert.fatal(InternalError)
  }
  let w = self.writer.unwrap()
  // RFC 8449 §4: what the peer said it would read caps every record written to it, its content
  // type counting against the limit.
  let room = if self.peer_limit > 1 {
    @cmp.minimum(self.peer_limit - 1, @record.max_fragment)
  } else {
    @record.max_fragment
  }
  let mut at = 0
  while at < data.length() {
    let end = @cmp.minimum(at + room, data.length())
    self.outbox.write_bytesview(w.seal(ApplicationData, data[at:end]))
    at = end
  }
}

///|
/// Queue close_notify (RFC 8446 §6.1) and stop accepting data.
pub fn Conn::close(self : Conn) -> Unit {
  if self.phase is Closed {
    return
  }
  self.send_alert(@alert.warning(CloseNotify))
  self.phase = Closed
}

///|
/// Ask for new traffic keys in both directions (RFC 8446 §4.6.3). TLS 1.2 has no such message.
pub fn Conn::update(
  self : Conn,
  request~ : Bool = true,
) -> Unit raise @alert.Alert {
  guard self.phase is Open && !(self.version is Some(Tls10 | Tls11 | Tls12)) else {
    raise @alert.fatal(InternalError)
  }
  self.send_update(request)
}

///|
/// Whether the handshake has completed and the connection is open.
pub fn Conn::is_connected(self : Conn) -> Bool {
  self.phase is Open
}

///|
/// Whether the connection has ended, by close_notify either way or by an alert.
pub fn Conn::is_closed(self : Conn) -> Bool {
  self.phase is Closed
}

///|
/// The application protocol ALPN settled on (RFC 7301).
pub fn Conn::alpn(self : Conn) -> String? {
  self.alpn
}

///|
/// The peer's certificate chain, DER, leaf first.
pub fn Conn::peer(self : Conn) -> Array[Bytes] {
  self.peer
}

///|
/// The host name a client asked for by SNI (RFC 6066 §3), on a server.
pub fn Conn::server_name(self : Conn) -> String? {
  self.sni
}

///|
/// The version negotiated, `None` before the hellos have settled it.
pub fn Conn::version(self : Conn) -> Version? {
  self.version
}

///|
/// The key-exchange group the handshake ran, one of the `@ext` code points; `None` before it is
/// settled, and for a TLS 1.2 exchange by RSA, which has none.
pub fn Conn::group(self : Conn) -> Int32? {
  self.group
}

///|
/// The TLS 1.3 suite negotiated.
pub fn Conn::suite(self : Conn) -> @record.Suite? {
  self.suite
}

///|
/// The TLS 1.2 suite negotiated.
pub fn Conn::suite12(self : Conn) -> @record.Suite12? {
  self.suite12
}

///|
/// Why a client refused the server's chain, when it did.
pub fn Conn::refused(self : Conn) -> @x509.Refused? {
  self.refused
}

///|
/// Export keying material derived from the active TLS session (RFC 8446 §7.5 for TLS 1.3;
/// RFC 5705 §4 for TLS 1.2 and earlier).
///
/// Raises `InternalError` before the handshake establishes export secrets and `IllegalParameter`
/// if `len` is negative or `context` exceeds 65535 bytes on TLS 1.2.
pub fn Conn::exporter(
  self : Conn,
  label : BytesView,
  context? : BytesView,
  len~ : Int32,
) -> Bytes raise @alert.Alert {
  guard len >= 0 else { raise @alert.fatal(IllegalParameter) }
  match self.version {
    Some(Tls13) => {
      guard self.exporter.length() > 0 else {
        raise @alert.fatal(InternalError)
      }
      @keys.exporter(
        self.exporter[:],
        label,
        context.unwrap_or(b""[:]),
        len~,
        digest=self.digest(),
        prefix=self.prefix(),
      )
    }
    Some(Tls12 | Tls11 | Tls10) => {
      guard self.master.length() > 0 else { raise @alert.fatal(InternalError) }
      let seed = Buffer()
      seed.write_bytesview(self.client_random[:])
      seed.write_bytesview(self.server_random[:])
      match context {
        Some(ctx) => {
          guard ctx.length() <= 65535 else {
            raise @alert.fatal(IllegalParameter)
          }
          @wire.u16(seed, ctx.length())
          seed.write_bytesview(ctx)
        }
        None => ()
      }
      @keys.prf(
        self.master[:],
        label,
        seed.to_bytes()[:],
        len~,
        digest=self.digest(),
      )
    }
    None => raise @alert.fatal(InternalError)
  }
}

///|
