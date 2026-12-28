// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Queue a ClientHello carrying `shares`, and the server's cookie when it sent one.
fn Conn::send_hello(
  self : Conn,
  shares : Array[(Int32, Bytes)],
  cookie : Bytes?,
) -> Unit raise @alert.Alert {
  guard self.side is Client(config, host) else { return }
  let exts : Array[@ext.Ext] = []
  if !is_address(host) {
    exts.push({ kind: ServerName, data: @ext.server_name(host), })
  }
  let versions = self.spoken(config.versions)
  // A TLS 1.2 session this client still has: its id goes in the session_id field, a ticket in an
  // extension, and either way the master secret is what the handshake would start from.
  if versions.contains(Tls12) {
    self.offer_session12(config, host)
  }
  exts.push({
    kind: SupportedVersions,
    data: @ext.versions(
      versions.map(v => supported(v, datagram=self.datagram))[:],
    ),
  })
  exts.push({ kind: SupportedGroups, data: @ext.groups(config.groups[:]), })
  // A client offering TLS 1.3 offers what 1.3 verifies, and what TLS 1.2 may use besides; one
  // offering earlier versions alone offers only what it would accept from them.
  let legacy = versions.iter().any(v => v.is_legacy())
  let schemes = if !versions.contains(Tls13) {
    config.schemes12
  } else if legacy {
    [..offered, ..config.schemes12.filter(s => !offered.contains(s))]
  } else {
    offered
  }
  exts.push({ kind: SignatureAlgorithms, data: @ext.schemes(schemes[:]), })
  // §4.2.9: a PSK that is offered with `psk_ke` alone carries no key share at all, which is what
  // that mode means. Every other handshake has one, or a HelloRetryRequest asks for it.
  let session = if versions.contains(Tls13) {
    self.pick_session(config, host, Tls13)
  } else {
    None
  }
  // RFC 8446 §4.1.2 lets this field be any unpredictable 32 octets, and a server that keeps the
  // state behind a ticket under the id the client sent when it was issued — OpenSSL's single-use
  // tickets are one — finds nothing under a fresh one. So a resumption carries the id the ticket
  // came with; a first handshake draws a new one.
  match session {
    Some(s) =>
      match config.sessions {
        Some(store) => {
          let sid = store.issued_under(s.ticket[:])
          if sid.length() > 0 {
            self.session = sid
          }
        }
        None => ()
      }
    None => ()
  }
  let sole = versions.contains(Tls13) &&
    !config.psk_modes.contains(@ext.psk_dhe_ke) &&
    (config.psk.length() > 0 || session is Some(_))
  if versions.contains(Tls13) && !sole {
    exts.push({ kind: KeyShare, data: @ext.shares(shares[:]), })
    self.sent_shares = shares.copy()
  }
  if legacy {
    exts.push({ kind: EcPointFormats, data: @ext.point_formats(), })
    // RFC 5054 §2.8.1: the user name goes in the hello whenever an SRP suite is offered.
    if config.srp is Some(login) &&
      config.suites12.iter().any(s => s.exchange is Srp) {
      exts.push({ kind: Srp, data: @ext.srp(login.identity[:]), })
    }
    exts.push({ kind: ExtendedMasterSecret, data: b"", })
    exts.push({ kind: RenegotiationInfo, data: self.renegotiation_hello(), })
    if config.suites12.iter().any(s => s.is_cbc()) {
      exts.push({ kind: EncryptThenMac, data: b"", })
    }
    if self.ticket12.length() > 0 {
      exts.push({
        kind: SessionTicket,
        data: @ext.session_ticket(self.ticket12[:]),
      })
    }
  }
  if config.alpn.length() > 0 {
    exts.push({ kind: Alpn, data: @ext.protocols(config.alpn[:]), })
  }
  if config.alps.length() > 0 && versions.contains(Tls13) {
    let alps_protos = config.alps.map(p => p.0)
    self.offered_alps = alps_protos
    exts.push({
      kind: ApplicationSettings,
      data: encode_alps_offer(alps_protos[:]),
    })
  }
  if config.raw_pk && versions.contains(Tls13) {
    exts.push({
      kind: ServerCertificateType,
      data: encode_cert_types([cert_type_rpk, cert_type_x509][:]),
    })
  }
  if config.accept_dc && versions.contains(Tls13) {
    exts.push({ kind: DelegatedCredential, data: @ext.schemes(offered[:]), })
  }
  if versions.contains(Tls13) {
    match config.ech_configs {
      Some(raw_cfgs) =>
        match @ech.decode_config_list(raw_cfgs[:]) {
          Some([cfg, ..]) => {
            let eph_sk = (self.rand)(32)
            let inner_exts : Array[@ext.Ext] = []
            if !is_address(host) {
              inner_exts.push({
                kind: ServerName,
                data: @ext.server_name(host),
              })
            }
            if config.alpn.length() > 0 {
              inner_exts.push({
                kind: Alpn,
                data: @ext.protocols(config.alpn[:]),
              })
            }
            inner_exts.push({
              kind: EncryptedClientHello,
              data: @ech.encode_inner_marker(),
            })
            let inner_hello = @msg.hello(
              {
                version: @wire.legacy_version,
                random: self.client_random,
                session_id: self.session,
                cookie: b"",
                suites: suite_codes(config, versions),
                compression: b"\x00",
                extensions: inner_exts,
              },
              cookie=false,
            )
            let outer_ech = @ech.encrypt_inner(
              cfg,
              eph_sk[:],
              b""[:],
              inner_hello[:],
            )
            self.ech_inner_rand = self.client_random
            exts.push({
              kind: EncryptedClientHello,
              data: outer_ech.encode_outer(),
            })
          }
          _ =>
            if config.ech_grease {
              exts.push({
                kind: EncryptedClientHello,
                data: @ech.grease_ech(self.rand).encode_outer(),
              })
            }
        }
      None =>
        if config.ech_grease {
          exts.push({
            kind: EncryptedClientHello,
            data: @ech.grease_ech(self.rand).encode_outer(),
          })
        }
    }
  }
  if config.srtp.length() > 0 {
    exts.push({
      kind: UseSrtp,
      data: @ext.use_srtp(config.srtp.map(p => p.code())[:], b""),
    })
  }
  if config.ocsp {
    exts.push({ kind: StatusRequest, data: @ext.status_request(), })
  }
  if config.compress && versions.contains(Tls13) {
    exts.push({
      kind: CompressCertificate,
      data: @ext.compression_algorithms(config.compressions[:]),
    })
  }
  if config.record_limit > 0 {
    exts.push({
      kind: RecordSizeLimit,
      data: @ext.record_size_limit(config.record_limit),
    })
    self.our_limit = config.record_limit
  }
  if config.cert.length() > 0 && versions.contains(Tls13) {
    // RFC 8446 §4.2.6: a request that arrives after the handshake is only allowed when the
    // ClientHello said the client would answer one.
    exts.push({ kind: PostHandshakeAuth, data: b"", })
  }
  if cookie is Some(c) {
    exts.push({ kind: Cookie, data: @ext.cookie(c[:]), })
  }
  if self.quic is Some(q) {
    exts.push({ kind: QuicTransportParameters, data: q.params, })
  }
  // RFC 8446 §4.2.9: a PSK states how it may be used — with a key exchange, or on its own. It
  // goes out before there is a ticket to use too, because a server sends no ticket to a client
  // that did not say this.
  if versions.contains(Tls13) &&
    (config.sessions is Some(_) || config.psk.length() > 0) {
    exts.push({
      kind: PskKeyExchangeModes,
      data: @ext.psk_modes(config.psk_modes[:]),
    })
  }
  // §4.2.10: early data belongs to a ticket, and a connection that offers a configured key as
  // well cannot tell which identity a server will take, so it sends none.
  let mut early = false
  match session {
    Some(s) =>
      // Not `> 0`: a QUIC ticket says 0xffffffff, which reads as -1 here.
      if s.early != 0 &&
        config.early &&
        config.psk.length() == 0 &&
        self.hrr.length() == 0 {
        exts.push({ kind: EarlyData, data: @ext.early_data(), })
        early = true
      }
    None => ()
  }
  let base : @msg.Hello = {
    version: if self.datagram {
      datagram_version
    } else {
      client_version(versions)
    },
    random: self.client_random,
    session_id: self.session,
    cookie: self.verify_cookie,
    suites: suite_codes(config, versions),
    compression: b"\x00",
    extensions: exts,
  }
  // RFC 5246 §7.4.7.1: the RSA premaster secret repeats this version, not the one agreed, and a
  // server reads a higher number there as a rollback attempt and answers `bad_record_mac`.
  self.client_version = base.version
  let offers = if versions.contains(Tls13) {
    self.psk_offers(config, session)
  } else {
    []
  }
  let raw = if offers.length() > 0 {
    self.hello_with_offers(base, offers)
  } else {
    @msg.hello(base, cookie=self.legacy_datagram)
  }
  if early {
    match @record.Suite::of(self.psk_suite) {
      Some(suite) => {
        let d = suite.digest()
        self.early_secret = @keys.early(psk=self.psk[:], digest=d)
        // §7.1: the early traffic secret's context is the ClientHello itself, which is why this can
        // only be computed once the message with its binder exists.
        if self.first_hello.length() == 0 {
          let secret = @keys.client_early(
            self.early_secret[:],
            d.hash(raw),
            digest=d,
            prefix=self.prefix(),
          )
          self.log_secret(label_client_early, secret[:])
          self.early_writer = Some(@record.Cipher::new(secret[:], suite~))
          if self.quic is Some(q) {
            q.steps.push(Early(secret~, suite~))
          }
        }
      }
      None => ()
    }
  }
  let first = self.first_hello.length() == 0
  if first {
    self.first_hello = raw
  } else {
    self.record(raw[:])
    self.send_change_cipher_spec()
  }
  self.send_handshake(raw)
  // §D.4: a client offering 0-RTT sends its dummy change_cipher_spec straight after the first
  // ClientHello, ahead of the early records, not in front of its second flight.
  if first && early {
    self.send_change_cipher_spec()
  }
}

///|
/// The `legacy_version` a ClientHello carries: the highest version offered, except that 1.2 and 1.3
/// both write 0x0303 there (RFC 8446 §4.1.2 freezes it, and 1.2's own number is the same).
fn client_version(versions : Array[Version]) -> Int32 {
  if versions.contains(Tls12) || versions.contains(Tls13) {
    @wire.legacy_version
  } else if versions.contains(Tls11) {
    Tls11.code()
  } else if versions.contains(Tls10) {
    Tls10.code()
  } else {
    @wire.legacy_version
  }
}

///|
/// The versions this connection may use: QUIC is TLS 1.3 alone (RFC 9001 §4.2).
fn Conn::spoken(self : Conn, versions : Array[Version]) -> Array[Version] {
  if self.quic is Some(_) {
    versions.filter(v => v == Tls13)
  } else {
    versions
  }
}

///|
/// A ClientHello's cipher_suites: TLS 1.3's, then TLS 1.2's.
fn suite_codes(config : Client, versions : Array[Version]) -> Array[Int32] {
  let out : Array[Int32] = []
  if versions.contains(Tls13) {
    out.push_iter(config.suites.iter().map(s => s.code()))
  }
  if versions.iter().any(v => v.is_legacy()) {
    // A PSK suite goes out only with a key to name in it, and an SRP suite with a login.
    out.push_iter(
      config.suites12
      .iter()
      .filter(s => {
        (!s.exchange.takes_psk() || config.psk.length() > 0) &&
        (!(s.exchange is Srp) || config.srp is Some(_))
      })
      .map(s => s.code),
    )
  }
  out
}

///|
/// Whether `host` is an IP literal, which RFC 6066 §3 keeps out of server_name.
fn is_address(host : String) -> Bool {
  if host.is_empty() {
    return true
  }
  let stripped = if host.has_prefix("[") {
    if !host.has_suffix("]") || host.length() < 2 {
      return false
    }
    host[1:host.length() - 1]
  } else {
    host[:]
  }
  try {
    let _ = @moonip.Addr::parse(stripped)
    true
  } catch {
    _ => false
  }
}

///|
/// A handshake message on a client. `@hs.Client::recv` holds the order (RFC 8446 A.1): the
/// server's Certificate cannot be skipped, nor its CertificateVerify, and none comes twice.
