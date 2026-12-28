// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// One fragment of the flight this end is sending, and the epoch that carried
/// it, so a retransmission goes out under the same keys (RFC 6347 §4.2.4).
priv struct Seg12 {
  piece : Piece
  epoch : UInt64
}

///|
/// One direction's cipher, kept under the epoch whose records it protects.
priv struct Keyed12 {
  epoch : UInt64
  cipher : Cipher12
}

///|
/// Record `cipher` under its epoch, replacing any entry that epoch already had.
///
/// A second handshake installs a second set; a retransmitted flight that causes an install to run
/// twice must not leave two entries for the same epoch, since only one of them could open the
/// records the peer was given.
fn keys12_put(table : Array[Keyed12], cipher : Cipher12) -> Unit {
  let epoch = cipher.epoch()
  for i = 0; i < table.length(); i = i + 1 {
    if table[i].epoch == epoch {
      table[i] = { epoch, cipher, }
      return
    }
  }
  table.push({ epoch, cipher, })
}

///|
/// The cipher that protects `epoch`'s records, if this end holds it.
fn keyed12(table : Array[Keyed12], epoch : UInt64) -> Cipher12? {
  for one in table {
    if one.epoch == epoch {
      return Some(one.cipher)
    }
  }
  None
}

///|
/// Drop every epoch older than the one behind `current`.
///
/// RFC 6347 §4.1 lets a peer go on sending from the epoch a renegotiation is retiring until the
/// handshake finishes, so one behind the current has to stay readable. Anything older than that
/// cannot be named by a datagram this connection would still accept, and keeping it would be a key
/// held for nothing.
fn keys12_prune(table : Array[Keyed12], current : UInt64) -> Unit {
  if current < 2UL {
    return
  }
  let oldest = current - 1UL
  let mut at = 0
  while at < table.length() {
    if table[at].epoch < oldest {
      let _ = table.remove(at)
    } else {
      at = at + 1
    }
  }
}

///|
/// The entropy the first ClientHello drew, kept so the second one can be the same message.
///
/// RFC 6347 §4.2.1 says a client answers a HelloVerifyRequest by sending the ClientHello *again*
/// with a cookie in it, and a server is entitled to check that nothing else moved — pion compares
/// the octets either side of the cookie field and refuses the retry with `illegal_parameter` when
/// they differ. Since this library builds the second hello from the same configuration, giving it
/// the same randomness is what makes the two byte-identical. Every draw is served from the record
/// until it runs out, after which the caller's entropy answers as usual, so the draws a later
/// flight makes are its own.
priv struct Draws {
  mut at : Int32
  list : Array[Bytes]
  raw : (Int32) -> Bytes
}

///|
fn Draws::new(raw : (Int32) -> Bytes) -> Draws {
  { at: 0, list: [], raw, }
}

///|
fn Draws::take(self : Draws, n : Int32) -> Bytes {
  if self.at < self.list.length() && self.list[self.at].length() == n {
    let kept = self.list[self.at]
    self.at = self.at + 1
    return kept
  }
  let fresh = (self.raw)(n)
  self.list.push(fresh)
  self.at = self.at + 1
  fresh
}

///|
fn Draws::rewind(self : Draws) -> Unit {
  self.at = 0
}

///|
/// A DTLS 1.2 connection (RFC 6347), client or server, without I/O.
///
/// The shape of the API is [`Conn13`]'s — datagrams in through [`receive`],
/// datagrams out of [`take`], a caller-supplied clock — because a caller should
/// not have to care which DTLS it got. What differs is underneath, and it is
/// all of the record layer: DTLS 1.2 has its own header (an explicit epoch and
/// a 48-bit sequence number, no unified header), the sequence-number nonce
/// rather than 1.3's inner-content-type construction, and whole-flight
/// retransmission without ACKs.
///
/// The handshake messages, the TLS 1.2 suite table and the PRF are shared with
/// `@tls`; only the way they travel is here. `change_cipher_spec` is real in
/// this version: it is what moves a direction from epoch 0 to epoch 1.
struct Conn12 {
  mut handshake : @tls.Handshake
  mut inbound : Flight
  mut sending : Int32
  /// The ciphers by epoch, one entry per direction: RFC 6347 §4.1 lets a record carry the epoch
  /// that protects it, and "until the handshake has completed, implementations MUST accept packets
  /// from the old epoch", so more than one has to be reachable at a time. A renegotiation is the
  /// only way to have two, and a change_cipher_spec is sealed under the one it retires — which is
  /// why the entry for the old epoch is still needed after its successor is installed.
  keys_w : Array[Keyed12]
  keys_r : Array[Keyed12]
  mut write_on : Bool
  mut read_on : Bool
  /// The epoch records are being written and read under. Zero until the first change_cipher_spec,
  /// one after it, two after a renegotiation — the field the header carries, kept here because the
  /// handshake asks for its keys by direction and not by epoch, and always names the first one.
  mut epoch_w : UInt64
  mut epoch_r : UInt64
  out : Array[Bytes]
  segs : Array[Seg12]
  plain : Buffer
  mut plain_seq : UInt64
  mut armed : Bool
  mut deadline : Int64?
  mut rto : Int64
  /// How this end answers a ClientHello it has not decided to keep state for.
  policy : Cookie
  /// The client's side of a HelloVerifyRequest: what to rebuild the handshake from, and where the
  /// peer's address is, which is what the cookie is an answer about.
  client : @tls.Client?
  host : String
  rand : (Int32) -> Bytes
  /// What the handshake draws from: the first ClientHello's entropy, replayed for the retry.
  draws : Draws
  draw : (Int32) -> Bytes
  wall : Int64
  mut peer : Bytes
  mut verified : Bool
  mut retried : Bool
  /// Whether this end has sent a HelloRequest that no ClientHello has answered yet, which decides
  /// where the server's own numbering starts again (RFC 6347 §4.2.2: the HelloRequest is 0 and the
  /// ServerHello is 1, but a server that never sent one starts at 0).
  mut renewing : Bool
}

///|
fn Conn12::make(
  handshake : @tls.Handshake,
  policy~ : Cookie = Off,
  client? : @tls.Client,
  host~ : String = "",
  rand~ : (Int32) -> Bytes = fn(_) { b"" },
  draws~ : Draws = Draws::new(fn(_) { b"" }),
  wall~ : Int64 = 0L,
) -> Conn12 {
  {
    handshake,
    inbound: Flight::new(),
    sending: 0,
    keys_w: [],
    keys_r: [],
    write_on: false,
    read_on: false,
    epoch_w: 0UL,
    epoch_r: 0UL,
    out: [],
    segs: [],
    plain: Buffer(),
    plain_seq: 0UL,
    armed: false,
    deadline: None,
    rto: 1000L,
    policy,
    client,
    host,
    rand,
    draws,
    draw: fn(n) { draws.take(n) },
    wall,
    peer: b"",
    verified: false,
    retried: false,
    renewing: false,
  }
}

///|
/// A client connection to `host`. `wall` is the time, in seconds since the Unix
/// epoch, the server's certificate is judged at; `now` is the caller's
/// monotonic clock in milliseconds.
pub fn Conn12::client(
  config : @tls.Client,
  host : String,
  rand~ : (Int32) -> Bytes,
  now~ : Int64,
  wall~ : Int64,
) -> Conn12 raise @alert.Alert {
  let draws = Draws::new(rand)
  let conn = Conn12::make(
    @tls.Handshake::client(
      only12(config),
      host,
      rand=fn(n) { draws.take(n) },
      now=wall,
    ),
    client=only12(config),
    host~,
    rand~,
    draws~,
    wall~,
  )
  conn.handshake.number12()
  conn.handshake.opening(conn)
  conn.arm(now)
  conn
}

///|
/// A server connection awaiting a ClientHello. `now` is the caller's monotonic
/// clock in milliseconds; `wall` is the time a client certificate is judged at.
pub fn Conn12::server(
  config : @tls.Server,
  rand~ : (Int32) -> Bytes,
  now~ : Int64,
  wall? : Int64,
  cookie~ : Cookie = Off,
) -> Conn12 {
  // An empty key is the caller asking for one without having one to give: a key drawn here is
  // still a key that leaves with the server and is never written down.
  let policy = match cookie {
    Key(key) => if key.length() == 0 { Key(rand(32)) } else { cookie }
    Off => Off
  }
  let conn = Conn12::make(
    @tls.Handshake::server(only12_server(config), rand~, now=wall.unwrap_or(0L)),
    policy~,
    rand~,
    wall=wall.unwrap_or(0L),
  )
  conn.handshake.number12()
  conn.arm(now)
  conn
}

///|
/// DTLS 1.2 runs the AEAD suites `suites12` offers by default; CBC and CCM need
/// their own record framing and are refused rather than protected wrongly.
fn only12(config : @tls.Client) -> @tls.Client {
  { ..config, versions: [@tls.Tls12], }
}

///|
fn only12_server(config : @tls.Server) -> @tls.Server {
  { ..config, versions: [@tls.Tls12], }
}

// ---------------------------------------------------------------- accessors

///|
/// Whether the handshake has completed and the connection is open.
pub fn Conn12::is_connected(self : Conn12) -> Bool {
  self.handshake.is_connected()
}

///|
/// Whether this handshake was abbreviated — a session the two ends already shared, resumed by a
/// ticket or by a session id (RFC 5246 §7.3).
pub fn Conn12::resumed(self : Conn12) -> Bool {
  self.handshake.resumed()
}

///|
/// Whether the connection has ended.
pub fn Conn12::is_closed(self : Conn12) -> Bool {
  self.handshake.is_closed()
}

///|
/// The application protocol ALPN settled on (RFC 7301).
pub fn Conn12::alpn(self : Conn12) -> String? {
  self.handshake.alpn()
}

///|
/// The peer's certificate chain, DER, leaf first.
pub fn Conn12::peer(self : Conn12) -> Array[Bytes] {
  self.handshake.peer()
}

///|
/// The host name a client asked for by SNI (RFC 6066 §3), on a server.
pub fn Conn12::server_name(self : Conn12) -> String? {
  self.handshake.server_name()
}

///|
/// The key-exchange group the handshake ran; `None` for RSA key exchange.
pub fn Conn12::group(self : Conn12) -> Int32? {
  self.handshake.group()
}

///|
/// The version negotiated, which for this connection is TLS 1.2.
pub fn Conn12::version(self : Conn12) -> @tls.Version? {
  self.handshake.version()
}

///|
/// The TLS 1.2 suite negotiated.
pub fn Conn12::suite(self : Conn12) -> @record.Suite12? {
  self.handshake.suite12()
}

///|
/// Why a client refused the server's chain, when it did.
pub fn Conn12::refused(self : Conn12) -> @x509.Refused? {
  self.handshake.refused()
}

///|
/// The keying material a DTLS-SRTP handshake exported (RFC 5764 §4.2), or
/// `None` when `use_srtp` was not negotiated.
pub fn Conn12::srtp(self : Conn12) -> @srtp.Keys? {
  self.handshake.srtp()
}
