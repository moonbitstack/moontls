// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn Conn::on_client(
  self : Conn,
  config : Client,
  host : String,
  kind : @msg.Kind,
  body : Bytes,
  raw : Bytes,
) -> Unit raise @alert.Alert {
  if self.phase is Legacy(step) {
    return self.on_client12(config, host, step, kind, body, raw)
  }
  guard self.phase is Expect(state) else {
    match (self.phase, kind) {
      // A HelloRequest (RFC 5246 §7.4.1.1).
      (Open, Other(0)) if self.version is Some(Tls10 | Tls11 | Tls12) =>
        return if config.renegotiation {
          self.start_renegotiation(config)
        } else {
          self.decline_renegotiation()
        }
      (Open, NewSessionTicket) =>
        return if self.version is Some(Tls10 | Tls11 | Tls12) {
          self.on_ticket12(config, host, body)
        } else {
          self.on_ticket(config, host, body)
        }
      (Open, KeyUpdate) => return self.on_update(body)
      // RFC 8446 §4.6.2: a server asking for a certificate once the connection is open.
      (Open, CertificateRequest) => return self.on_post_auth(config, body, raw)
      _ => raise @alert.fatal(UnexpectedMessage)
    }
  }
  self.phase = Expect(state.recv(kind, resumed=self.resumed))
  match kind {
    ServerHello => self.on_server_hello(config, body, raw)
    EncryptedExtensions => {
      guard @msg.read_encrypted_extensions(body[:]) is Some(exts) else {
        raise @alert.fatal(DecodeError)
      }
      self.on_encrypted_extensions(config, host, exts)
      self.record(raw[:])
    }
    CertificateRequest => {
      self.note_request(body)
      self.record(raw[:])
    }
    Certificate => self.on_certificate(config, host, body, raw)
    CompressedCertificate => {
      // RFC 8879 §4: the promise of the uncompressed length is what a decompression bomb has to
      // keep to, so it is checked rather than trusted.
      guard @msg.read_compressed_certificate(body[:])
        is Some((algorithm, uncompressed, compressed)) else {
        raise @alert.fatal(DecodeError)
      }
      if !config.compress || !config.compressions.contains(algorithm) {
        raise @alert.fatal(IllegalParameter)
      }
      let cert = unpack(
        algorithm,
        compressed[:],
        uncompressed,
        max_size=resolve_cert_limit(config.max_cert_size),
      )
      // §4: a length that does not match what unpacked is bad_certificate, not decode_error.
      if cert.length() != uncompressed {
        raise @alert.fatal(BadCertificate)
      }
      self.on_certificate(config, host, cert, raw)
    }
    CertificateVerify => {
      guard @msg.read_certificate_verify(body[:]) is Some((scheme, sig)) else {
        raise @alert.fatal(DecodeError)
      }
      if !offered.contains(scheme) {
        raise @alert.fatal(IllegalParameter)
      }
      let content = @msg.signed(@msg.server_context, self.th()[:])
      if self.raw_pk_active {
        let spki = @x509.Spki::read(self.peer[0][:]) catch {
          _ => raise @alert.fatal(BadCertificate)
        }
        let key = spki.key() catch { _ => raise @alert.fatal(BadCertificate) }
        if !fits(key, scheme, rsa=RsaKind::of(spki)) {
          raise @alert.fatal(IllegalParameter)
        }
        if !verified_spki(spki, scheme, content, sig) {
          raise @alert.fatal(DecryptError)
        }
      } else if self.peer_dc_spki is Some(dc_spki_der) {
        let spki = @x509.Spki::read(dc_spki_der[:]) catch {
          _ => raise @alert.fatal(BadCertificate)
        }
        let key = spki.key() catch { _ => raise @alert.fatal(BadCertificate) }
        if !fits(key, scheme, rsa=RsaKind::of(spki)) {
          raise @alert.fatal(IllegalParameter)
        }
        if !verified_spki(spki, scheme, content, sig) {
          raise @alert.fatal(DecryptError)
        }
      } else {
        let leaf = @x509.parse(self.peer[0][:]) catch {
          _ => raise @alert.fatal(BadCertificate)
        }
        // §4.4.3: a scheme the certificate's key cannot use is illegal_parameter, not a bad
        // signature.
        let key = leaf.spki.key() catch {
          _ => raise @alert.fatal(BadCertificate)
        }
        if !fits(key, scheme, rsa=RsaKind::of(leaf.spki)) {
          raise @alert.fatal(IllegalParameter)
        }
        if !verified(leaf, scheme, content, sig) {
          raise @alert.fatal(DecryptError)
        }
      }
      self.record(raw[:])
    }
    Finished => {
      if self.quic is Some({ peer_params: None, .. }) {
        raise @alert.fatal(MissingExtension)
      }
      self.check_finished(self.server_secret, body)
      self.aligned()
      let d = self.digest()
      self.record(raw[:])
      self.open_application()
      self.send_change_cipher_spec()
      // §4.5: the client's flight starts with EndOfEarlyData when its 0-RTT data was taken, and
      // only then. It is the last record under the early key; the handshake key starts after it.
      // RFC 9001 §8.3: over QUIC the transport ends 0-RTT, and this message is never sent.
      if self.early_ok && self.quic is None {
        let end = @msg.frame(EndOfEarlyData, @msg.end_of_early_data())
        self.record(end[:])
        match (self.pipe, self.early_writer) {
          (Some(_), _) => self.send_handshake(end)
          (None, Some(w)) =>
            self.outbox.write_bytesview(w.seal(Handshake, end[:]))
          (None, None) => raise @alert.fatal(InternalError)
        }
      }
      if self.asked is Some(_) {
        self.send_proof13(config)
      }
      let fin = @msg.frame(
        Finished,
        @keys.finished(
          self.client_secret[:],
          self.th()[:],
          digest=d,
          prefix=self.prefix(),
        )[:],
      )
      self.record(fin[:])
      self.send_handshake(fin)
      self.writer = Some(
        @record.Cipher::new(self.client_app[:], suite=self.suite.unwrap()),
      )
      self.keyed(Application)
      self.phase = Open
      self.close_transcript()
      self.early_writer = None
      // §4.2.10: data the server declined goes out again as ordinary data, so a caller that wrote
      // it early sees it arrive once either way.
      if !self.early_ok && self.early_sent.length() > 0 {
        let w = self.writer.unwrap()
        let mut at = 0
        while at < self.early_sent.length() {
          let end = @cmp.minimum(
            at + @record.max_fragment,
            self.early_sent.length(),
          )
          self.outbox.write_bytesview(
            w.seal(ApplicationData, self.early_sent[at:end]),
          )
          at = end
        }
      }
    }
    _ => raise @alert.fatal(UnexpectedMessage)
  }
}

///|
/// The server's Certificate, compressed or not: its chain judged, and any status stapled to the
/// leaf kept. `raw` is the message as it arrived, which for a compressed one is the
/// CompressedCertificate — the transcript covers what was sent, not what it decompressed to.
fn Conn::on_certificate(
  self : Conn,
  config : Client,
  host : String,
  body : Bytes,
  raw : Bytes,
) -> Unit raise @alert.Alert {
  guard @msg.read_certificate_entries(body[:])
    is Some((context, certs, entries)) else {
    raise @alert.fatal(DecodeError)
  }
  if context.length() > 0 {
    raise @alert.fatal(IllegalParameter)
  }
  if certs.length() == 0 {
    raise @alert.fatal(DecodeError)
  }
  // RFC 8446 §4.4.2.1: the leaf's entry is where a stapled status or DC lives.
  match entries.get(0) {
    Some(exts) => {
      match @ext.find(exts[:], StatusRequest) {
        Some(e) => {
          guard @ext.read_certificate_status(e.data[:]) is Some(response) else {
            raise @alert.fatal(DecodeError)
          }
          self.ocsp = Some(response)
        }
        None => ()
      }
      if config.accept_dc {
        match @ext.find(exts[:], DelegatedCredential) {
          Some(e) => {
            guard decode_dc(e.data[:]) is Some(dc) else {
              raise @alert.fatal(DecodeError)
            }
            let leaf = @x509.parse(certs[0][:]) catch {
              _ => raise @alert.fatal(BadCertificate)
            }
            if !verify_dc(
                dc,
                leaf,
                certs[0][:],
                true,
                leaf.validity.not_before,
                self.now,
                offered[:],
              ) {
              raise @alert.fatal(BadCertificate)
            }
            self.peer_dc_spki = Some(dc.asn1_subject_public_key_info)
          }
          None => ()
        }
      }
    }
    None => ()
  }
  if self.raw_pk_active {
    self.peer = certs
    if config.raw_pk_pins.length() > 0 &&
      !verify_rawpk_pin(certs[0][:], config.raw_pk_pins[:]) {
      raise @alert.fatal(BadCertificate)
    }
  } else {
    self.check_chain(config, host, certs)
  }
  self.record(raw[:])
}

///|
/// Judge the server's chain, by whichever way the configuration says, and keep it.
fn Conn::check_chain(
  self : Conn,
  config : Client,
  host : String,
  certs : Array[Bytes],
) -> Unit raise @alert.Alert {
  self.peer = certs
  match config.verify {
    Chain => {
      let _ = @x509.verify(
        certs[:],
        config.roots,
        now=self.now,
        host~,
        policy=config.policy,
      ) catch {
        e => {
          self.refused = Some(e)
          raise @alert.fatal(alert_of(e))
        }
      }
    }
    Custom(judge) =>
      judge(certs, host) catch {
        _ => raise @alert.fatal(BadCertificate)
      }
  }
}

///|
/// The SRTP profile a server answered `use_srtp` with, which must be one this
/// client offered (RFC 5764 §4.1.1).
fn Conn::on_srtp_answer(
  self : Conn,
  config : Client,
  data : Bytes,
) -> Unit raise @alert.Alert {
  guard @ext.read_use_srtp(data[:]) is Some((profiles, _)) else {
    raise @alert.fatal(DecodeError)
  }
  guard profiles.length() == 1 else { raise @alert.fatal(DecodeError) }
  guard @srtp.Profile::of(profiles[0]) is Some(profile) &&
    config.srtp.contains(profile) else {
    raise @alert.fatal(IllegalParameter)
  }
  self.srtp_profile = Some(profile)
}

///|
/// What a server may put in EncryptedExtensions in answer to this client's ClientHello
/// (RFC 8446 §4.2): ALPN when it was offered, an empty server_name when SNI was sent, and
/// supported_groups as a hint. An extension the client offered that belongs in another message is
/// an illegal_parameter; one it never offered is an unsupported_extension; any twice is a
/// decode_error, since nothing says which to believe.
fn Conn::on_encrypted_extensions(
  self : Conn,
  config : Client,
  host : String,
  exts : Array[@ext.Ext],
) -> Unit raise @alert.Alert {
  for i, e in exts {
    if exts[:i].iter().any(x => x.kind == e.kind) {
      raise @alert.fatal(DecodeError)
    }
    match e.kind {
      Alpn if config.alpn.length() > 0 =>
        match @alert.decoded(@ext.read_protocols(e.data[:])) {
          [p] if config.alpn.contains(p) => self.alpn = Some(p)
          _ => raise @alert.fatal(IllegalParameter)
        }
      ApplicationSettings if self.offered_alps.length() > 0 =>
        self.peer_alps = Some(decode_alps_settings(e.data[:]))
      ServerCertificateType if config.raw_pk =>
        match decode_selected_cert_type(e.data[:]) {
          Some(t) if t == cert_type_rpk => self.raw_pk_active = true
          Some(t) if t == cert_type_x509 => ()
          _ => raise @alert.fatal(IllegalParameter)
        }
      EncryptedClientHello if config.ech_configs is Some(_) || config.ech_grease =>
        self.ech_retry = Some(e.data)
      ServerName if !is_address(host) =>
        if e.data.length() > 0 {
          raise @alert.fatal(DecodeError)
        }
      SupportedGroups => ()
      // RFC 8449 §4: how much this server will read, which is what caps what is written to it.
      RecordSizeLimit => {
        guard @ext.read_record_size_limit(e.data[:]) is Some(limit) else {
          raise @alert.fatal(DecodeError)
        }
        if limit < 64 || limit > @record.max_fragment + 1 {
          raise @alert.fatal(IllegalParameter)
        }
        self.peer_limit = limit
      }
      // §4.2.10: the server says here whether it took the 0-RTT data it was offered.
      EarlyData => {
        if !self.offered_early || e.data.length() > 0 {
          raise @alert.fatal(UnsupportedExtension)
        }
        self.early_ok = true
      }
      UseSrtp if config.srtp.length() > 0 => self.on_srtp_answer(config, e.data)
      QuicTransportParameters if self.quic is Some(q) =>
        q.peer_params = Some(e.data)
      SupportedVersions | KeyShare | SignatureAlgorithms | Cookie =>
        raise @alert.fatal(IllegalParameter)
      _ => raise @alert.fatal(UnsupportedExtension)
    }
  }
}

///|
