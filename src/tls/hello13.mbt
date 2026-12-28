// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn Conn::answer_hello(
  self : Conn,
  config : Server,
  hello : @msg.Hello,
  raw : Bytes,
  kx : (Int32, Bytes, Bytes)?,
  scheme : Int32,
) -> Unit raise @alert.Alert {
  if self.transcript is None {
    self.begin_transcript(None)
  }
  self.record(raw[:])
  self.note_server_name(hello)
  let encrypted : Array[@ext.Ext] = []
  // RFC 6066 §3: answered, empty, when the name chose the certificate.
  if self.by_name && @ext.find(hello.extensions[:], ServerName) is Some(_) {
    encrypted.push({ kind: ServerName, data: b"", })
  }
  if self.pick_alpn(config, hello) is Some(p) {
    encrypted.push({ kind: Alpn, data: @ext.protocols([p][:]), })
    if config.alps.length() > 0 {
      match
        (
          @ext.find(hello.extensions[:], ApplicationSettings),
          lookup_alps(config.alps[:], p),
        ) {
        (Some(ae), Some(settings)) =>
          match decode_alps_offer(ae.data[:]) {
            Some(offered_alps) if offered_alps.contains(p) =>
              encrypted.push({
                kind: ApplicationSettings,
                data: encode_alps_settings(settings[:]),
              })
            _ => ()
          }
        _ => ()
      }
    }
  }
  if config.raw_pk {
    match @ext.find(hello.extensions[:], ServerCertificateType) {
      Some(ce) =>
        match decode_cert_types(ce.data[:]) {
          Some(types) if types.contains(cert_type_rpk) => {
            self.raw_pk_active = true
            encrypted.push({
              kind: ServerCertificateType,
              data: encode_selected_cert_type(cert_type_rpk),
            })
          }
          _ => ()
        }
      None => ()
    }
  }
  if config.ech_keys.length() > 0 &&
    !self.ech_ok &&
    @ext.find(hello.extensions[:], EncryptedClientHello) is Some(_) {
    encrypted.push(
      @ech.retry_configs_ext(config.ech_keys.map(k => k.config)[:]),
    )
  }
  if self.quic is Some(q) {
    encrypted.push({ kind: QuicTransportParameters, data: q.params, })
  }
  if self.early_ok {
    encrypted.push({ kind: EarlyData, data: @ext.early_data(), })
  }
  match self.srtp_profile {
    Some(profile) =>
      encrypted.push({
        kind: UseSrtp,
        data: @ext.use_srtp([profile.code()][:], b""),
      })
    None => ()
  }
  self.answered12(config, encrypted)
  let suite = self.suite.unwrap()
  let mut random = (self.rand)(32)
  if self.ech_ok && self.ech_inner_rand.length() == 32 {
    let conf = @ech.accept_confirmation(
      self.ech_inner_rand[:],
      suite.digest().hash(self.first_hello[:])[:],
      digest=suite.digest(),
    )
    random = @ech.apply_accept_confirmation(random[:], conf[:])
  }
  let extensions : Array[@ext.Ext] = []
  match kx {
    Some((group, public, _)) =>
      extensions.push({
        kind: KeyShare,
        data: @ext.selected_share(group, public[:]),
      })
    None => ()
  }
  if self.resumed {
    // §4.2.11: the ServerHello answers with the index of the identity it took.
    let chosen = Bytes::from_array([b'\x00', b'\x00'])
    extensions.push({ kind: PreSharedKey, data: chosen, })
  }
  let sh = @msg.server_hello(
    @hs.server_hello(
      random[:],
      echoed_id(self, hello),
      suite.code(),
      extensions=extensions[:],
      datagram=self.datagram,
    ),
  )
  self.send_handshake(sh)
  if !self.datagram && hello.session_id.length() > 0 {
    self.send_change_cipher_spec()
  }
  self.record(sh[:])
  let shared = match kx {
    Some((_, _, shared)) => shared
    None => Bytes::make(self.digest().size(), b'\x00')
  }
  self.open_handshake(shared)
  self.open_early(self.first_hello)
  self.writer = Some(@record.Cipher::new(self.server_secret[:], suite~))
  self.reader = Some(@record.Cipher::new(self.client_secret[:], suite~))
  self.keyed(Handshake)
  let flight = Buffer()
  let ee = @msg.frame(
    EncryptedExtensions,
    @msg.encrypted_extensions(encrypted[:])[:],
  )
  self.record(ee[:])
  flight.write_bytesview(ee)
  // RFC 8446 §4.4.2: the request comes after EncryptedExtensions and before the server's own
  // Certificate, so a client answers it in the same flight.
  let asked = config.client_auth.mode is (Requested | Required)
  if asked {
    if self.now == 0L {
      raise @alert.fatal(InternalError)
    }
    let request = self.ask_certificate(
      config,
      config.client_auth.mode is Required,
    )
    self.record(request[:])
    flight.write_bytesview(request)
  }
  // §4.4.2: a resumed handshake proves nothing with a certificate — the ticket is the
  // authentication — so these two messages are simply absent.
  if !self.resumed {
    // A client that offered a ticket and named no scheme is authenticated by the ticket
    // alone; with the ticket refused there is nothing left to judge its certificate by, and
    // §9.2's requirement is what to answer.
    if @ext.find(hello.extensions[:], SignatureAlgorithms) is None {
      raise @alert.fatal(MissingExtension)
    }
    // RFC 8446 §4.4.2.1: the status travels in the leaf's entry of the Certificate message.
    let stapled = if @ext.find(hello.extensions[:], StatusRequest) is Some(_) {
      self.staple(config)
    } else {
      None
    }
    let use_dc = if @ext.find(hello.extensions[:], DelegatedCredential)
      is Some(_) {
      match (config.delegated_cred, config.dc_key) {
        (Some(dc), Some(dk)) => Some((dc, dk))
        _ => None
      }
    } else {
      None
    }
    let body = if self.raw_pk_active {
      let leaf = @x509.parse(config.chain[0][:]) catch {
        _ => raise @alert.fatal(InternalError)
      }
      let spki_der = @x509.Spki::encode(
        leaf.spki.key() catch {
          _ => raise @alert.fatal(InternalError)
        },
      )
      @msg.certificate([spki_der][:])
    } else {
      match use_dc {
        Some((dc, _)) => dc_certificate_body(config.chain[:], stapled, dc)
        None =>
          match stapled {
            Some(response) =>
              @msg.certificate_status(config.chain[:], response[:])
            None => @msg.certificate(config.chain[:])
          }
      }
    }
    // RFC 8879 §4: a Certificate may travel compressed when the client named an algorithm this
    // server speaks and the result is actually shorter; the uncompressed length rides in front of
    // it, and what the client named was read when the hello arrived.
    let message = if config.compress {
      match
        pack_for(body[:], self.client_compressions[:], config.compressions[:]) {
        Some(packed) => packed
        None => @msg.frame(Certificate, body[:])
      }
    } else {
      @msg.frame(Certificate, body[:])
    }
    self.record(message[:])
    flight.write_bytesview(message)
    let (sign_key, sign_scheme) = match use_dc {
      Some((dc, dk)) => (dk, dc.expected_cert_verify_algorithm)
      None => (config.key, scheme)
    }
    let signature = sign(
      sign_key,
      sign_scheme,
      @msg.signed(@msg.server_context, self.th()[:]),
    )
    let cv = @msg.frame(
      CertificateVerify,
      @msg.certificate_verify(signature[:], sign_scheme)[:],
    )
    self.record(cv[:])
    flight.write_bytesview(cv)
  }
  let fin = @msg.frame(
    Finished,
    @keys.finished(
      self.server_secret[:],
      self.th()[:],
      digest=self.digest(),
      prefix=self.prefix(),
    )[:],
  )
  self.record(fin[:])
  flight.write_bytesview(fin)
  self.send_handshake(flight.to_bytes())
  self.open_application()
  self.writer = Some(@record.Cipher::new(self.server_app[:], suite~))
  self.keyed(Application)
  self.phase = if asked { Certifying(Chain) } else { Finishing }
}

///|
/// Answer `use_srtp` (RFC 5764 §4.1.1): a profile from this server's own list
/// that the client also offered, or a handshake failure when they share none.
fn Conn::answer_srtp(
  self : Conn,
  config : Server,
  hello : @msg.Hello,
) -> Unit raise @alert.Alert {
  guard config.srtp.length() > 0 else { return }
  guard @ext.find(hello.extensions[:], UseSrtp) is Some(e) else { return }
  guard @ext.read_use_srtp(e.data[:]) is Some((offered, _)) else {
    raise @alert.fatal(DecodeError)
  }
  guard @srtp.select(offered[:], supported=config.srtp[:]) is Some(profile) else {
    raise @alert.fatal(HandshakeFailure)
  }
  self.srtp_profile = Some(profile)
}

///|
/// Keep the name a client asked for by SNI, and say whether it asked.
fn Conn::note_server_name(
  self : Conn,
  hello : @msg.Hello,
) -> Unit raise @alert.Alert {
  guard @ext.find(hello.extensions[:], ServerName) is Some(e) else { return }
  // RFC 6066 §3: an entry of another type is passed over, and two host names are forbidden.
  match @alert.decoded(@ext.read_server_names(e.data[:])) {
    [] => ()
    [name] => {
      // RFC 6066 §3: a host name is ASCII, and a name with control characters in it is an attempt
      // on whatever logs or routes by it.
      if !name.iter().all(c => c > ' ' && c <= '~') {
        raise @alert.fatal(IllegalParameter)
      }
      self.sni = Some(name)
    }
    _ => raise @alert.fatal(IllegalParameter)
  }
}

///|
/// The application protocol to settle on, this server's preference winning (RFC 7301 §3.2). A
/// client that offers ALPN with nothing in common gets no_application_protocol.
fn Conn::pick_alpn(
  self : Conn,
  config : Server,
  hello : @msg.Hello,
) -> String? raise @alert.Alert {
  guard @ext.find(hello.extensions[:], Alpn) is Some(e) &&
    config.alpn.length() > 0 else {
    return None
  }
  let wanted = @alert.decoded(@ext.read_protocols(e.data[:]))
  guard config.alpn.iter().find_first(p => wanted.contains(p)) is Some(p) else {
    raise @alert.fatal(NoApplicationProtocol)
  }
  self.alpn = Some(p)
  Some(p)
}

///|
/// The cookie a ClientHello carries in its `cookie` extension (RFC 8446 §4.2.2), or `None` when it
/// has no extension — which RFC 9147 §5.1 says is the first hello and only the first. One that is
/// there but unreadable is refused where it is read, as a decode_error.
fn echoes_cookie(hello : @msg.Hello) -> Bytes? raise @alert.Alert {
  match @ext.find(hello.extensions[:], Cookie) {
    Some(e) => Some(@alert.decoded(@ext.read_cookie(e.data[:])))
    None => None
  }
}

///|
/// The `legacy_session_id` a ServerHello echoes: the client's on a stream, and nothing at all over
/// a datagram — DTLS has no compatibility mode, and RFC 9147 §5 forbids a server to echo it.
fn echoed_id(conn : Conn, hello : @msg.Hello) -> BytesView {
  if conn.datagram {
    b""[:]
  } else {
    hello.session_id[:]
  }
}

///|
/// RFC 8446 §4.1.2: the ClientHello after a HelloRetryRequest is the first one again, in the same
/// order, but for a new key_share, no early_data, a cookie, an updated pre_shared_key and
/// different padding.
///
/// The first one is in its wire form, so it is read back with the same framing it was written
/// with — which over a datagram includes the cookie field DTLS puts there.
fn Conn::same_hello(
  self : Conn,
  first_raw : Bytes,
  second : @msg.Hello,
) -> Bool {
  guard @msg.read_hello(first_raw[4:], cookie=self.legacy_datagram)
    is Some(first) else {
    return false
  }
  let kept = (h : @msg.Hello) => {
    h.extensions.filter(e => {
      !(e.kind is (KeyShare | EarlyData | Cookie | PreSharedKey | Padding))
    })
  }
  first.version == second.version &&
  first.random == second.random &&
  first.session_id == second.session_id &&
  first.suites == second.suites &&
  first.compression == second.compression &&
  kept(first) == kept(second)
}
