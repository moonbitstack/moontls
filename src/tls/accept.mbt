// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn Conn::on_server_hello(
  self : Conn,
  config : Client,
  body : Bytes,
  raw : Bytes,
) -> Unit raise @alert.Alert {
  let sh = @alert.decoded(@msg.read_server_hello(body[:]))
  if !@hs.is_retry(sh) &&
    self.spoken(config.versions).iter().any(v => v.is_legacy()) &&
    !selects13(sh, datagram=self.datagram) {
    return self.hello12(config, sh, raw)
  }
  server_hello_extensions(sh)
  guard @ext.find(sh.extensions[:], SupportedVersions) is Some(v) &&
    @ext.read_selected_version(v.data[:]) == Some(self.code13()) else {
    raise @alert.fatal(ProtocolVersion)
  }
  guard @record.Suite::of(sh.suite) is Some(suite) &&
    config.suites.contains(suite) else {
    raise @alert.fatal(IllegalParameter)
  }
  // RFC 9147 §4.3: a DTLS 1.3 ServerHello carries DTLS 1.2's number in the frozen field, the same
  // way its ClientHello does, and names 1.3 in supported_versions alone.
  if sh.version !=
    (if self.datagram { datagram_version } else { @wire.legacy_version }) ||
    sh.compression != 0 ||
    sh.session_id != self.session ||
    (self.retried && self.suite != Some(suite)) {
    raise @alert.fatal(IllegalParameter)
  }
  self.suite = Some(suite)
  self.version = Some(Tls13)
  self.server_random = sh.random
  self.accept_resumption(sh)
  // §4.2.11: a PSK is tied to one hash, so a suite with another one cannot be the resumption this
  // client offered.
  if self.resumed && suite.code() != self.psk_suite {
    raise @alert.fatal(IllegalParameter)
  }
  if @hs.is_retry(sh) {
    if self.retried {
      raise @alert.fatal(UnexpectedMessage)
    }
    let cookie = match @ext.find(sh.extensions[:], Cookie) {
      Some(e) => @ext.read_cookie(e.data[:])
      None => None
    }
    self.retried = true
    self.hrr = raw
    self.phase = Expect(@hs.Client::new())
    self.begin_transcript(Some(raw))
    // §4.1.2: the second ClientHello is the first one again but for what the retry asked to
    // change. A retry carrying a cookie and no key_share asks for no change to the shares, so the
    // ones already sent go out untouched; asking for a group replaces them with that group's.
    match @hs.retry_group(sh) {
      Some(group) => {
        guard config.groups.contains(group) &&
          !self.shares.iter().any(s => s.0 == group) else {
          raise @alert.fatal(IllegalParameter)
        }
        let (secret, public) = share(group, self.rand)
        self.shares = [(group, secret)]
        self.send_hello([(group, public)], cookie)
      }
      None => {
        // §4.1.4: a retry that changes nothing would be the ClientHello over again, so a
        // group-less one whose only content is a cookie is the one case left.
        guard cookie is Some(_) else { raise @alert.fatal(IllegalParameter) }
        self.send_hello(self.sent_shares.copy(), cookie)
      }
    }
    return
  }
  // §4.2.9: a handshake a PSK keys on its own has no key_share to answer. A server may only leave
  // it out when the client asked for that mode, which is what a hello carrying no share says.
  let kx = match @ext.find(sh.extensions[:], KeyShare) {
    Some(ks) =>
      match @ext.read_selected_share(ks.data[:]) {
        Some((group, public)) => Some((group, public))
        None => raise @alert.fatal(DecodeError)
      }
    None =>
      // §4.2.9: the server may take the PSK alone even when a share was sent — that share was for
      // the full handshake it would have run otherwise.
      if self.resumed && config.psk_modes.contains(@ext.psk_ke) {
        None
      } else {
        raise @alert.fatal(MissingExtension)
      }
  }
  let shared = match kx {
    Some((group, public)) =>
      match self.shares.iter().find_first(s => s.0 == group) {
        Some((_, secret)) => {
          self.group = Some(group)
          agree(group, secret, public)
        }
        None => raise @alert.fatal(IllegalParameter)
      }
    // §7.1: without a key exchange the shared secret is a string of zeros as long as the hash.
    None => Bytes::make(self.digest().size(), b'\x00')
  }
  if self.transcript is None {
    self.begin_transcript(None)
    self.record(self.first_hello[:])
  }
  self.aligned()
  self.record(raw[:])
  self.open_handshake(shared)
  self.writer = Some(@record.Cipher::new(self.client_secret[:], suite~))
  self.reader = Some(@record.Cipher::new(self.server_secret[:], suite~))
  self.keyed(Handshake)
}

///|
/// Whether a ServerHello picked TLS 1.3, which is only ever said in supported_versions.
fn selects13(sh : @msg.Server, datagram~ : Bool = false) -> Bool {
  let want = supported(Tls13, datagram~)
  match @ext.find(sh.extensions[:], SupportedVersions) {
    Some(v) => @ext.read_selected_version(v.data[:]) == Some(want)
    None => false
  }
}

///|
/// The code TLS 1.3 is named by on this connection's carrier.
fn Conn::code13(self : Conn) -> Int32 {
  supported(Tls13, datagram=self.datagram)
}

///|
/// A ServerHello carries supported_versions and key_share, and a HelloRetryRequest a cookie as
/// well (RFC 8446 §4.2). One this client offered for another message is an illegal_parameter,
/// one it never offered an unsupported_extension, and any twice a decode_error.
fn server_hello_extensions(sh : @msg.Server) -> Unit raise @alert.Alert {
  let retry = @hs.is_retry(sh)
  for i, e in sh.extensions {
    if sh.extensions[:i].iter().any(x => x.kind == e.kind) {
      raise @alert.fatal(DecodeError)
    }
    match e.kind {
      SupportedVersions | KeyShare => ()
      // §4.2.11: the answer to a PSK offer, checked where the offer's outcome is decided.
      PreSharedKey => ()
      Cookie if retry => ()
      ServerName
      | SupportedGroups
      | SignatureAlgorithms
      | Alpn
      | Cookie
      | PskKeyExchangeModes
      | EarlyData
      | PostHandshakeAuth => raise @alert.fatal(IllegalParameter)
      _ => raise @alert.fatal(UnsupportedExtension)
    }
  }
}

///|
/// The handshake secrets from the shared secret, over the transcript through ServerHello.
fn Conn::open_handshake(self : Conn, shared : Bytes) -> Unit {
  let d = self.digest()
  let early = if self.resumed {
    @keys.early(psk=self.psk[:], digest=d)
  } else {
    @keys.early(digest=d)
  }
  self.handshake_secret = @keys.handshake(
    early[:],
    shared[:],
    digest=d,
    prefix=self.prefix(),
  )
  let th = self.th()
  self.client_secret = @keys.client_handshake(
    self.handshake_secret[:],
    th[:],
    digest=d,
    prefix=self.prefix(),
  )
  self.server_secret = @keys.server_handshake(
    self.handshake_secret[:],
    th[:],
    digest=d,
    prefix=self.prefix(),
  )
  self.log_secret(label_client_handshake, self.client_secret[:])
  self.log_secret(label_server_handshake, self.server_secret[:])
  if self.side is Client(_, _) && self.ech_inner_rand.length() == 32 {
    let conf = @ech.accept_confirmation(
      self.ech_inner_rand[:],
      d.hash(self.first_hello[:])[:],
      digest=d,
    )
    if @ech.verify_accept_confirmation(self.server_random[:], conf[:]) {
      self.ech_ok = true
    }
  }
}

///|
/// The application secrets, over the transcript through the server Finished; the side that reads
/// the server's traffic switches its reader here.
fn Conn::open_application(self : Conn) -> Unit {
  let d = self.digest()
  let master = @keys.master(
    self.handshake_secret[:],
    digest=d,
    prefix=self.prefix(),
  )
  self.master13 = master
  let th = self.th()
  self.client_app = @keys.client_application(
    master[:],
    th[:],
    digest=d,
    prefix=self.prefix(),
  )
  self.server_app = @keys.server_application(
    master[:],
    th[:],
    digest=d,
    prefix=self.prefix(),
  )
  self.exporter = @keys.exporter_master(
    master[:],
    th[:],
    digest=d,
    prefix=self.prefix(),
  )
  self.log_secret(label_client_traffic, self.client_app[:])
  self.log_secret(label_server_traffic, self.server_app[:])
  self.log_secret(label_exporter_secret, self.exporter[:])
  if self.side is Client(_, _) {
    self.reader = Some(
      @record.Cipher::new(self.server_app[:], suite=self.suite.unwrap()),
    )
  }
}

///|
fn alert_of(e : @x509.Refused) -> @alert.Kind {
  match e {
    Expired(..) | Premature(..) => CertificateExpired
    Issuer => UnknownCa
    Algorithm(..) | Weak(..) => UnsupportedCertificate
    _ => BadCertificate
  }
}
