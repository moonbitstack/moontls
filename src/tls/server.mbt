// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn Conn::on_server(
  self : Conn,
  config : Server,
  kind : @msg.Kind,
  body : Bytes,
  raw : Bytes,
) -> Unit raise @alert.Alert {
  match (self.phase, kind) {
    (Legacy(step), _) => self.on_server12(config, step, kind, body, raw)
    (Open, ClientHello) if self.version is Some(Tls10 | Tls11 | Tls12) =>
      if config.renegotiation {
        // A DTLS 1.2 ClientHello has the cookie field and a stream's does not (RFC 6347 §4.2.1),
        // which the first hello is read with too: reading this one without it shifts every field
        // after the session id by a byte and turns a well-formed hello into `decode_error`.
        self.accept_renegotiation(
          config,
          @alert.decoded(@msg.read_hello(body[:], cookie=self.legacy_datagram)),
          raw,
        )
      } else {
        self.decline_renegotiation()
      }
    (Waiting, ClientHello) => self.on_client_hello(config, body, raw)
    (Certifying(Chain), Certificate) =>
      self.on_client_chain(config, body, raw, renewed=false)
    // RFC 8879 §4: a compressed Certificate stands where the Certificate would, and only a
    // server that named the algorithm in its request may be shown one.
    (Certifying(Chain), CompressedCertificate) =>
      self.on_client_chain(
        config,
        client_certificate(config, body),
        raw,
        renewed=false,
      )
    (Certifying(Proof), CertificateVerify) =>
      self.on_client_proof(body, raw, renewed=false)
    (Renewing(Chain), Certificate) =>
      self.on_client_chain(config, body, raw, renewed=true)
    (Renewing(Chain), CompressedCertificate) =>
      self.on_client_chain(
        config,
        client_certificate(config, body),
        raw,
        renewed=true,
      )
    (Renewing(Proof), CertificateVerify) =>
      self.on_client_proof(body, raw, renewed=true)
    (Renewing(Proof), Finished) => self.on_renewed(body, raw)
    // RFC 8446 §4.6.3: a KeyUpdate may come at any point once the handshake is over, which a
    // post-handshake authentication does not end — a client is free to ask for new keys while its
    // answer to the request is on the way.
    (Renewing(_), KeyUpdate) => self.on_update(body)
    (Finishing | Certifying(_), EndOfEarlyData) => {
      // §4.5: the message is the client saying its 0-RTT data is over, and it comes before
      // anything under the handshake key.
      // RFC 9001 §8.3: over QUIC it is a protocol violation.
      if !self.early_ok || self.quic is Some(_) || body.length() > 0 {
        raise @alert.fatal(UnexpectedMessage)
      }
      self.early_reader = None
      self.record(raw[:])
    }
    (Finishing, Finished) => {
      self.check_finished(self.client_secret, body)
      self.aligned()
      self.record(raw[:])
      self.reader = Some(
        @record.Cipher::new(self.client_app[:], suite=self.suite.unwrap()),
      )
      self.phase = Open
      if self.quic is Some(q) {
        q.reading = Application
      }
      // §4.6.1: the resumption secret is over the transcript through the client's Finished, and
      // every ticket handed out stands for it.
      self.close_transcript()
      self.issue_tickets(config)
    }
    (Open, KeyUpdate) => self.on_update(body)
    _ => raise @alert.fatal(UnexpectedMessage)
  }
}

///|
fn Conn::on_client_hello(
  self : Conn,
  config : Server,
  body : Bytes,
  raw : Bytes,
) -> Unit raise @alert.Alert {
  let hello = @alert.decoded(
    @msg.read_hello(body[:], cookie=self.legacy_datagram),
  )
  self.modes_dhe = declares_psk_dhe(hello)
  self.modes_ke = declares_psk_ke(hello)
  self.post_auth = @ext.find(hello.extensions[:], PostHandshakeAuth) is Some(_)
  // RFC 8879 §3: the payload is the list of algorithms the client will take. One that is not that
  // list names no algorithm, which leaves the certificate uncompressed and the handshake running;
  // with `strict` it is a field out of its own range instead, which RFC 8446 §4 owes `decode_error`.
  // `certificate-compression` asks for the alert and `large-number-of-extensions` sends an empty and
  // a random payload under the same number and asks for the handshake to go on, so the two readings
  // are a configuration and not a judgement this file can make for both.
  self.client_compressions = match
    @ext.find(hello.extensions[:], CompressCertificate) {
    Some(e) =>
      match @ext.read_compression_algorithms(e.data[:]) {
        Some(list) => list
        None => if config.strict { raise @alert.fatal(DecodeError) } else { [] }
      }
    None => []
  }
  self.aligned()
  if self.quic is Some(q) {
    q.on_hello(hello)
  } else if !self.retried &&
    config.versions.iter().any(v => v.is_legacy()) &&
    !offers13(config, hello, datagram=self.datagram) {
    return self.client_hello12(config, hello, raw)
  }
  // RFC 9147 §5.3: DTLS 1.3 keeps the ClientHello's cookie field and requires it empty — the
  // cookie itself travels in an extension. Anything in the field is a DTLS 1.2 client, or a peer
  // that has confused the two, and either way this server cannot go on.
  if self.legacy_datagram && hello.cookie.length() > 0 {
    raise @alert.fatal(IllegalParameter)
  }
  if self.retried && !self.same_hello(self.first_hello, hello) {
    raise @alert.fatal(IllegalParameter)
  }
  // §4.2.11: the PSK decides the suite before anything is negotiated, and the binder covers this
  // very message, which is why the raw octets are read here rather than after a decision.
  if !self.retried {
    self.first_hello = raw
    self.client_random = hello.random
    if config.ech_keys.length() > 0 {
      match @ext.find(hello.extensions[:], EncryptedClientHello) {
        Some(ech_ext) =>
          match @ech.decode_outer_payload(ech_ext.data[:]) {
            Some(outer) =>
              for sk in config.ech_keys {
                match
                  @ech.decrypt_inner(sk.config, sk.secret_key[:], outer, b""[:]) {
                  Some(inner_raw) => {
                    self.ech_ok = true
                    match @msg.unframe(inner_raw[:]) {
                      Some((ClientHello, inner_body)) =>
                        match @msg.read_hello(inner_body[:]) {
                          Some(inner_ch) => {
                            self.ech_inner_rand = inner_ch.random
                            self.note_server_name(inner_ch)
                          }
                          None => ()
                        }
                      _ => ()
                    }
                    break
                  }
                  None => ()
                }
              }
            None => ()
          }
        None => ()
      }
    }
    self.accept_psk(config, hello, raw)
  }
  let config = if self.resumed {
    config
  } else {
    let asked = match @ext.find(hello.extensions[:], SignatureAlgorithms) {
      Some(e) => @alert.decoded(@ext.read_schemes(e.data[:]))
      None => []
    }
    self.choose(config, hello, c => {
      schemes(c.key, rsa=RsaKind::of_chain(c.chain))
      .iter()
      .any(s => asked.contains(s))
    })
  }
  let schemes = schemes(config.key, rsa=RsaKind::of_chain(config.chain))
  self.note_requests(hello)
  self.answer_srtp(config, hello)
  let choice = @hs.negotiate(
    hello,
    groups=config.groups[:],
    schemes=schemes[:],
    datagram=self.datagram,
    psk_ke=self.resumed && self.psk_mode(config, hello) == Some(@ext.psk_ke),
  )
  let suite = if self.resumed {
    self.suite.unwrap()
  } else {
    guard config.suites.iter().find_first(s => hello.suites.contains(s.code()))
      is Some(suite) else {
      raise @alert.fatal(HandshakeFailure)
    }
    suite
  }
  // A retry after a PSK was taken would need a second binder this library does not build: drop
  // the resumption and run the handshake in full, which is always allowed.
  if self.resumed && choice is Retry(_) {
    self.resumed = false
    self.psk = b""
    self.early_ok = false
  }
  let early = @ext.find(hello.extensions[:], EarlyData) is Some(_)
  // §4.1.2: the ClientHello after a HelloRetryRequest offers no early data.
  if self.retried && (self.suite != Some(suite) || early) {
    raise @alert.fatal(IllegalParameter)
  }
  self.suite = Some(suite)
  self.version = Some(Tls13)
  self.early = if early { config.early_limit } else { 0 }
  // RFC 9147 §5.1: a datagram server that has not decided to keep anything for this client asks
  // it to echo a cookie, and goes on only for a ClientHello that does. A hello carrying one this
  // server never gave is not owed another retry — it is a handshake that ends there.
  if self.cookie is Some(rules) {
    match echoes_cookie(hello) {
      Some(echoed) =>
        match (rules.open)(echoed[:]) {
          Some((history, asked)) => {
            // From here the handshake is the one a retry stands on, whichever instance answered
            // the first hello.
            self.retried = true
            // The transcript is the retry's: the hash of the first ClientHello, then the retry
            // itself, which is written again here from what the cookie carried and the hello
            // repeated — it is the same message octet for octet, because every field of it is
            // either in the cookie or in the hello that echoed it.
            self.retry_history = history
            self.retry_group = asked
            let hrr = @msg.server_hello(
              @hs.retry_cookie(
                hello.session_id[:],
                suite.code(),
                asked,
                echoed[:],
                datagram=self.datagram,
              ),
            )
            self.begin_transcript(Some(hrr))
          }
          None => raise @alert.fatal(IllegalParameter)
        }
      None =>
        if self.retried {
          raise @alert.fatal(IllegalParameter)
        } else {
          // The retry may ask for a key share in the same breath when the first hello left one
          // out, because a second retry is forbidden.
          let asked = match choice {
            Retry(group) => Some(group)
            _ => None
          }
          let history = self.digest().hash(raw)
          let cookie = (rules.seal)(history[:], asked)
          self.retried = true
          self.retry_group = asked
          self.retry_history = history
          let hrr = @msg.server_hello(
            @hs.retry_cookie(
              hello.session_id[:],
              suite.code(),
              asked,
              cookie[:],
              datagram=self.datagram,
            ),
          )
          self.begin_transcript(Some(hrr))
          self.send_handshake(hrr)
          // RFC 9147 §5: no change_cipher_spec over a datagram, whatever the session id says.
          if !self.datagram && hello.session_id.length() > 0 {
            self.send_change_cipher_spec()
          }
          return
        }
    }
  }
  match choice {
    Retry(group) => {
      if self.retried {
        raise @alert.fatal(IllegalParameter)
      }
      self.retried = true
      self.retry_group = Some(group)
      self.first_hello = raw
      let hrr = @msg.server_hello(
        @hs.retry(
          echoed_id(self, hello),
          suite.code(),
          group,
          datagram=self.datagram,
        ),
      )
      self.begin_transcript(Some(hrr))
      self.send_handshake(hrr)
      if !self.datagram && hello.session_id.length() > 0 {
        self.send_change_cipher_spec()
      }
    }
    // §4.2.9: the mode where the PSK keys the handshake on its own. Nothing is contributed to
    // the secret by a key exchange, so the flight carries no key_share and no group ran.
    Sole => self.answer_hello(config, hello, raw, None, 0)
    Chosen(group~, key~, scheme~) => {
      if self.retried && self.retry_group is Some(wanted) && group != wanted {
        raise @alert.fatal(IllegalParameter)
      }
      let (public, shared) = respond(group, key, self.rand)
      self.group = Some(group)
      self.answer_hello(
        config,
        hello,
        raw,
        Some((group, public, shared)),
        scheme,
      )
    }
  }
}

///|
/// The server's flight once the ClientHello is settled: the ServerHello, then everything under the
/// handshake key, then the Finished.
///
/// `kx` is the group that ran, the public key this end contributed and the secret the two shares
/// agree on — or `None` when a PSK keys the handshake alone, in which case there is no `key_share`
/// to answer and §7.1's shared secret is a string of zeros as long as the hash.
