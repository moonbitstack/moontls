// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
priv enum Side {
  Client(Client, String)
  Server(Server)
}

///|
/// Which half of a client's proof is still awaited: its chain, or the
/// CertificateVerify that shows it holds the key.
priv enum Hold {
  Chain
  Proof
}

///|
priv enum Phase {
  /// Client: the message it waits for next, from the ServerHello to the server's Finished
  /// (RFC 8446 A.1). Anything else is an unexpected_message.
  Expect(@hs.Client)
  /// Server: ClientHello awaited (again, after a HelloRetryRequest).
  Waiting
  /// Server: flight sent, the client's Finished awaited.
  Finishing
  /// Server: the client's certificate or its CertificateVerify awaited, after a
  /// CertificateRequest in the handshake (RFC 8446 A.2).
  Certifying(Hold)
  /// Server: the same two, after a CertificateRequest sent once the handshake was open
  /// (RFC 8446 §4.6.2).
  Renewing(Hold)
  /// A TLS 1.2 handshake, on either end.
  Legacy(Step12)
  Open
  Closed
}

///|
/// Whether the connection is still reading records: everything but a finished or a
/// broken one.
fn Phase::reading(self : Phase) -> Bool {
  match self {
    Expect(_)
    | Waiting
    | Finishing
    | Certifying(_)
    | Renewing(_)
    | Legacy(_)
    | Open => true
    Closed => false
  }
}

///|
/// A CertificateRequest this end sent or received, kept for the answer.
priv struct Asked {
  context : Bytes
  /// The signature schemes the asking side will verify, in its order.
  schemes : Array[Int32]
  /// TLS 1.2's `certificate_types`, which TLS 1.3 does not have.
  types : Array[Int32]
  /// Whether an empty answer ends the handshake.
  required : Bool
}

///|
/// How a server makes a cookie and reads one back (RFC 8446 §4.2.2). The transport supplies both,
/// because the binding that makes a cookie worth anything — the peer's address — is the
/// transport's, and how it is written down is the transport's too.
priv struct CookieRules {
  /// Makes the cookie a retry carries: the hash of the first ClientHello, and the group the retry
  /// asks for when it asks for one.
  seal : (BytesView, Int32?) -> Bytes
  /// Reads a ClientHello's cookie back: the same hash and group, or `None` for a cookie this
  /// server never gave.
  open : (BytesView) -> (Bytes, Int32?)?
}

///|
/// A TLS 1.3 connection (RFC 8446), client or server, without I/O: ciphertext from the peer goes
/// in through `receive`, ciphertext for the peer comes out of `take`, application data is read
/// with `read` and written with `write`. Randomness and the time come from the caller.
struct Conn {
  mut side : Side
  rand : (Int32) -> Bytes
  now : Int64
  mut phase : Phase
  inbox : Array[Byte]
  messages : Array[Byte]
  outbox : Buffer
  plain : Buffer
  mut suite : @record.Suite?
  mut transcript : @keys.Transcript?
  mut first_hello : Bytes
  mut client_random : Bytes
  mut retried : Bool
  mut retry_group : Int32?
  mut shares : Array[(Int32, Bytes)]
  /// The key shares that went into the ClientHello, so a HelloRetryRequest that asks for none of
  /// them can be answered with the same ones (RFC 8446 §4.1.2).
  mut sent_shares : Array[(Int32, Bytes)]
  mut group : Int32?
  mut session : Bytes
  mut handshake_secret : Bytes
  mut client_secret : Bytes
  mut server_secret : Bytes
  mut client_app : Bytes
  mut server_app : Bytes
  mut reader : @record.Cipher?
  mut writer : @record.Cipher?
  mut alpn : String?
  mut sni : String?
  mut by_name : Bool
  mut srp_server : @srp.Server?
  mut srp_offer : (@srp.Group, Bytes, Bytes)?
  mut peer : Array[Bytes]
  mut refused : @x509.Refused?
  mut ccs_sent : Bool
  mut ccs_read : Bool
  mut early : Int32
  quic : Quic?
  mut version : Version?
  mut server_random : Bytes
  mut master : Bytes
  mut extended : Bool
  mut indicated : Bool
  mut waiting : @record.Cipher?
  mut outgoing : @record.Cipher?
  mut suite12 : @record.Suite12?
  mut etm : Bool
  mut dh : (Bytes, Bytes, Bytes)?
  mut client_version : Int32
  mut asked : Asked?
  mut proved : Bool
  mut proof12 : Int32?
  mut psk : Bytes
  mut psk_suite : Int32
  /// The identities this client put in its `pre_shared_key`, in the order it sent them, so that
  /// the index a server answers with names the right key (RFC 8446 §4.2.11).
  mut offered : Array[Offer]
  mut ticket12 : Bytes
  /// Whether a NewSessionTicket arrived in this handshake. A TLS 1.2 server that hands out both a
  /// ticket and a session id is offering two names for one session, and the ticket is the better
  /// of them: it is the one that leaves nothing behind on the server.
  mut ticketed : Bool
  mut psk12 : Bytes
  mut resume12 : Kind?
  mut resumed : Bool
  mut resumption : Bytes
  mut master13 : Bytes
  mut early_secret : Bytes
  mut early_reader : @record.Cipher?
  mut early_writer : @record.Cipher?
  mut early_sent : Bytes
  mut early_ok : Bool
  mut early_left : Int32
  mut offered_early : Bool
  mut hrr : Bytes
  mut client_finished : Bytes
  mut server_finished : Bytes
  mut wire : Int32
  mut ocsp : Bytes?
  mut peer_limit : Int32
  mut our_limit : Int32
  /// When the wire frames messages itself (QUIC's CRYPTO frames, DTLS's
  /// records), the handshake's output is queued here instead of framed into
  /// records. `None` is a TLS record stream.
  pipe : Pipe?
  /// Whether the key schedule uses RFC 9147 §5.9's `dtls13` label prefix.
  datagram : Bool
  /// The exporter master secret (RFC 8446 §7.1), empty until the server's
  /// Finished; what DTLS-SRTP exports from.
  mut exporter : Bytes
  /// The SRTP protection profile both ends agreed, if any (RFC 5764 §4.1).
  mut srtp_profile : @srtp.Profile?
  /// Whether the client's first ClientHello advertised `psk_dhe_ke` (RFC 8446 §4.2.9), which is
  /// what a ticket this end issues would be resumed with.
  mut modes_dhe : Bool
  /// Whether the client's first ClientHello advertised `psk_ke` (RFC 8446 §4.2.9), the mode where
  /// the PSK keys the handshake on its own and no key exchange runs.
  mut modes_ke : Bool
  /// Whether the client said it would answer a CertificateRequest that arrives once the
  /// connection is open (RFC 8446 §4.2.6). A server that asks without one is breaking the rule.
  mut post_auth : Bool
  /// The algorithms the client said it would take a compressed Certificate under (RFC 8879 §3),
  /// read when the ClientHello arrives: a payload that is not that list is a decode_error, and it
  /// has to be answered before the ServerHello rather than after it. Empty means the client named
  /// none, which is also what a client that did not ask for compression sends.
  mut client_compressions : Array[Int32]
  /// Whether the hellos carry the cookie field DTLS gives them (RFC 6347 §4.2.1), which TLS has no
  /// room for. DTLS 1.3 keeps the field and requires it empty (RFC 9147 §5.3).
  legacy_datagram : Bool
  /// Whether the transcript is taken over each message as it went on the wire, handshake header
  /// included (RFC 6347 §4.2.2). TLS hashes the message body under a four-octet header and DTLS
  /// 1.3 does the same (RFC 9147 §5.2); DTLS 1.2's header is twelve octets and numbers the
  /// messages, so its transcript is a different byte string for the same handshake. Nothing
  /// outside the messages names it: a peer written against either reading completes the handshake
  /// only with a peer that reads the same way.
  mut wire12 : Bool
  /// The message number this end's next message will carry, and the one it expects to read.
  /// RFC 6347 §4.2.2 numbers each direction from scratch, so these move independently.
  mut seq_out : Int32
  mut seq_in : Int32
  /// The cookie a DTLS 1.2 server's HelloVerifyRequest asked this client to echo.
  mut verify_cookie : Bytes
  /// How this server asks a client to echo a cookie before it keeps any state (RFC 8446 §4.2.2,
  /// RFC 9147 §5.1). `None` means it asks for none.
  mut cookie : CookieRules?
  /// The hash of the first ClientHello a HelloRetryRequest stands on, when the cookie carried it
  /// in place of a transcript this instance never had.
  mut retry_history : Bytes
  mut peer_alps : Bytes?
  mut offered_alps : Array[String]
  mut raw_pk_active : Bool
  mut peer_dc_spki : Bytes?
  mut ech_ok : Bool
  mut ech_retry : Bytes?
  mut ech_inner_rand : Bytes
}

///|
fn Conn::make(
  side : Side,
  rand : (Int32) -> Bytes,
  now : Int64,
  phase : Phase,
  quic? : Quic,
  pipe? : Pipe,
  legacy_datagram~ : Bool = false,
) -> Conn {
  {
    side,
    rand,
    now,
    phase,
    inbox: [],
    messages: [],
    outbox: Buffer(),
    plain: Buffer(),
    suite: None,
    transcript: None,
    first_hello: b"",
    client_random: b"",
    retried: false,
    retry_group: None,
    shares: [],
    sent_shares: [],
    group: None,
    session: b"",
    handshake_secret: b"",
    client_secret: b"",
    server_secret: b"",
    client_app: b"",
    server_app: b"",
    reader: None,
    writer: None,
    alpn: None,
    sni: None,
    by_name: false,
    srp_server: None,
    srp_offer: None,
    peer: [],
    refused: None,
    ccs_sent: false,
    ccs_read: false,
    early: 0,
    quic,
    version: None,
    server_random: b"",
    master: b"",
    extended: false,
    indicated: false,
    waiting: None,
    outgoing: None,
    suite12: None,
    etm: false,
    dh: None,
    client_version: 0,
    asked: None,
    proved: false,
    proof12: None,
    psk: b"",
    psk_suite: 0,
    offered: [],
    ticket12: b"",
    ticketed: false,
    psk12: b"",
    resume12: None,
    resumed: false,
    resumption: b"",
    master13: b"",
    early_secret: b"",
    early_reader: None,
    early_writer: None,
    early_sent: b"",
    early_ok: false,
    early_left: 0,
    offered_early: false,
    hrr: b"",
    client_finished: b"",
    server_finished: b"",
    wire: @wire.legacy_version,
    ocsp: None,
    peer_limit: 0,
    our_limit: 0,
    pipe,
    datagram: pipe is Some(_),
    exporter: b"",
    srtp_profile: None,
    modes_dhe: false,
    modes_ke: false,
    post_auth: false,
    client_compressions: [],
    legacy_datagram,
    wire12: false,
    seq_out: 0,
    seq_in: 0,
    verify_cookie: b"",
    cookie: None,
    retry_history: b"",
    peer_alps: None,
    offered_alps: [],
    raw_pk_active: false,
    peer_dc_spki: None,
    ech_ok: false,
    ech_retry: None,
    ech_inner_rand: b"",
  }
}

///|
/// A server connection awaiting a ClientHello.
///
/// `now` is the time, in seconds since the Unix epoch, a client certificate is judged at. A
/// server that asks for one and gives no clock cannot judge it, and the request is a local
/// misconfiguration rather than anything the peer did, so the handshake stops with an
/// `InternalError` where the CertificateRequest would have gone.
pub fn Conn::server(
  config : Server,
  rand~ : (Int32) -> Bytes,
  now? : Int64,
) -> Conn {
  Conn::make(Server(config), rand, now.unwrap_or(0L), Waiting)
}

///|
/// A client connection to `host`, its ClientHello already queued for `take`. `now` is the time,
/// in seconds since the Unix epoch, the server's certificate is judged at.
pub fn Conn::client(
  config : Client,
  host : String,
  rand~ : (Int32) -> Bytes,
  now~ : Int64,
) -> Conn raise @alert.Alert {
  // A certificate with no key, or a key with no certificate, is a configuration that would only
  // surface as the server's alert in the middle of a handshake.
  if (config.cert.length() > 0) != (config.cert_key is Some(_)) {
    raise @alert.fatal(InternalError)
  }
  let conn = Conn::make(
    Client(config, host),
    rand,
    now,
    Expect(@hs.Client::new()),
  )
  conn.session = rand(32)
  conn.hello_first(config)
  conn
}

///|
/// A client handshake whose wire frames messages itself: its ClientHello is
/// queued in the pipe, unframed, for a `Handshake` to drain into a `Layer`.
