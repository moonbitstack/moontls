// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A ServerHello that picked TLS 1.2. Everything a 1.3 hello carries differently is checked here:
/// the suite's code names the certificate type too, the version is in the frozen field, the
/// extensions are a different set, and a server that speaks 1.3 and answered 1.2 anyway says so in
/// its random, which is how a client that also speaks 1.3 notices a downgrade (RFC 8446 §4.1.3).
fn Conn::hello12(
  self : Conn,
  config : Client,
  sh : @msg.Server,
  raw : Bytes,
) -> Unit raise @alert.Alert {
  let version = match Version::of(sh.version) {
    Some(v) if v.is_legacy() && config.versions.contains(v) => v
    _ => raise @alert.fatal(ProtocolVersion)
  }
  if self.retried || sh.compression != 0 {
    raise @alert.fatal(IllegalParameter)
  }
  guard @record.Suite12::of(sh.suite) is Some(suite) &&
    config.suites12.contains(suite) else {
    raise @alert.fatal(IllegalParameter)
  }
  if config.versions.contains(Tls13) && sh.random[24:32] == downgrade[:] {
    raise @alert.fatal(IllegalParameter)
  }
  // RFC 5246 §7.3: a ServerHello that names the session this client offered resumes it, and
  // everything the full handshake would have taken from the certificate is already here.
  if self.resumes12(sh) {
    // A resumed session is a TLS 1.2 one: its master secret and its PRF are 1.2's.
    if suite.code != self.psk_suite || !(version is Tls12) {
      raise @alert.fatal(IllegalParameter)
    }
    self.resume_client12(suite, sh, raw)
    return
  }
  // RFC 5246 §7.3: the server names the session with its own id, which is what a client brings
  // back next time.
  if sh.session_id.length() > 0 {
    self.session = sh.session_id
  }
  self.hello_extensions12(config, suite, sh.extensions)
  // RFC 5746 §4.1: a server that does not say it knows about renegotiation may be replaying this
  // handshake into someone else's session.
  if !self.indicated {
    raise @alert.fatal(HandshakeFailure)
  }
  self.version = Some(version)
  self.suite12 = Some(suite)
  self.wire = sh.version
  self.server_random = sh.random
  self.begin_transcript(None)
  self.record_sent(self.first_hello[:])
  self.record(raw[:])
  self.phase = Legacy(first_step12(suite))
}

///|
/// What a TLS 1.2 ServerHello may carry, all of it answers to what this client offered.
fn Conn::hello_extensions12(
  self : Conn,
  config : Client,
  suite : @record.Suite12,
  exts : Array[@ext.Ext],
) -> Unit raise @alert.Alert {
  for i, e in exts {
    if exts[:i].iter().any(x => x.kind == e.kind) {
      raise @alert.fatal(DecodeError)
    }
    match e.kind {
      ExtendedMasterSecret => {
        if e.data.length() > 0 {
          raise @alert.fatal(DecodeError)
        }
        self.extended = true
      }
      // RFC 5746 §3.4: empty on an initial handshake, the previous handshake's two verify_data on
      // a renegotiation.
      RenegotiationInfo => {
        if !self.renews_reply(e.data) {
          raise @alert.fatal(HandshakeFailure)
        }
        self.indicated = true
      }
      EcPointFormats => {
        guard @ext.read_point_formats(e.data[:]) is Some(formats) else {
          raise @alert.fatal(DecodeError)
        }
        if !formats.iter().any(b => b == b'\x00') {
          raise @alert.fatal(IllegalParameter)
        }
      }
      // RFC 7366 §3: a server that picked an AEAD does not answer it.
      EncryptThenMac if config.suites12.iter().any(s => s.is_cbc()) => {
        if e.data.length() > 0 {
          raise @alert.fatal(DecodeError)
        }
        if !suite.is_cbc() {
          raise @alert.fatal(IllegalParameter)
        }
        self.etm = true
      }
      Alpn if config.alpn.length() > 0 =>
        match @alert.decoded(@ext.read_protocols(e.data[:])) {
          [p] if config.alpn.contains(p) => self.alpn = Some(p)
          _ => raise @alert.fatal(IllegalParameter)
        }
      UseSrtp if config.srtp.length() > 0 => self.on_srtp_answer(config, e.data)
      ServerName => if e.data.length() > 0 { raise @alert.fatal(DecodeError) }
      _ => raise @alert.fatal(UnsupportedExtension)
    }
  }
}

///|
/// A handshake message on a TLS 1.2 client, in the only order RFC 5246 §7.3 allows.
fn Conn::on_client12(
  self : Conn,
  config : Client,
  host : String,
  step : Step12,
  kind : @msg.Kind,
  body : Bytes,
  raw : Bytes,
) -> Unit raise @alert.Alert {
  match (step, kind) {
    // RFC 5246 §7.4.1.1: a HelloRequest during a handshake is ignored.
    (_, Other(0)) => ()
    // A ServerHello in this state is the answer to a renegotiation's ClientHello: an initial
    // handshake awaits it in `Expect`, not here.
    (Chain, ServerHello) => {
      let sh = @alert.decoded(@msg.read_server_hello(body[:]))
      self.hello12(config, sh, raw)
    }
    (Chain, Certificate) => {
      guard @msg.read_certificate12(body[:]) is Some(certs) else {
        raise @alert.fatal(DecodeError)
      }
      if certs.length() == 0 {
        raise @alert.fatal(DecodeError)
      }
      self.check_chain(config, host, certs)
      let suite = self.suite12.unwrap()
      check_leaf12(self.leaf12(), suite)
      // A static DH group is the server's own, judged as a DHE one would be: `dh_bits` for its size.
      if suite.exchange is Dh {
        let key = self.leaf12().spki.key() catch {
          _ => raise @alert.fatal(BadCertificate)
        }
        if key is Dh(prime~, ..) &&
          BigInt::from_octets(prime[:]) < 1N << (config.dh_bits - 1) {
          raise @alert.fatal(InsufficientSecurity)
        }
      }
      self.record(raw[:])
      self.phase = Legacy(
        if suite.exchange is (Rsa | RsaPsk | Dh) {
          Done
        } else {
          Exchange
        },
      )
    }
    // RFC 6066 §8: the status follows the certificate, before the server's own exchange.
    (Exchange | Done, Other(22)) => {
      guard @msg.read_certificate_status12(body[:]) is Some(response) else {
        raise @alert.fatal(DecodeError)
      }
      self.ocsp = Some(response)
      self.record(raw[:])
    }
    (Exchange, ServerKeyExchange) if self.suite12.unwrap().exchange is Srp => {
      self.read_srp_exchange12(config, body)
      self.record(raw[:])
      self.phase = Legacy(Done)
    }
    (Exchange, ServerKeyExchange) if self.suite12.unwrap().exchange.takes_psk() => {
      self.read_psk_exchange12(config, body)
      self.record(raw[:])
      self.phase = Legacy(Done)
    }
    // A plain PSK or RSA_PSK server may send a ServerKeyExchange for its hint alone.
    (Done, ServerKeyExchange) if self.suite12.unwrap().exchange
      is (Psk | RsaPsk) => {
      self.read_psk_exchange12(config, body)
      self.record(raw[:])
    }
    (Exchange, ServerKeyExchange) => {
      let (params, scheme, signature) = if self.suite12.unwrap().exchange is Dhe {
        self.dh_exchange12(config, body)
      } else {
        self.curve_exchange12(config, body)
      }
      // 1.0 and 1.1 carry no scheme: the hash came with the version the client agreed to.
      if !(self.version is Some(Tls10 | Tls11)) &&
        !config.schemes12.contains(scheme) {
        raise @alert.fatal(IllegalParameter)
      }
      let signed = Buffer()
      signed.write_bytesview(self.client_random)
      signed.write_bytesview(self.server_random)
      signed.write_bytesview(params)
      if !verified12(self.leaf12(), scheme, signed.to_bytes(), signature) {
        raise @alert.fatal(DecryptError)
      }
      self.record(raw[:])
      self.phase = Legacy(Done)
    }
    (Done, CertificateRequest) => {
      self.note_request12(body)
      self.record(raw[:])
    }
    (Done, ServerHelloDone) => {
      if body.length() > 0 {
        raise @alert.fatal(DecodeError)
      }
      self.record(raw[:])
      self.finish_flight12(config)
    }
    // RFC 5077 §3.5: the ticket arrives between the client's Finished and the server's
    // change_cipher_spec, so it is read while the client waits for those — and hashed, because the
    // server's Finished covers it.
    (Cipher, NewSessionTicket) => {
      self.record(raw[:])
      self.on_ticket12(config, host, body)
    }
    (Closing, Finished) => {
      self.check_finished12(body, client=false)
      self.record(raw[:])
      if self.resumed {
        // Abbreviated: the client's half of the handshake goes out now, over a transcript that
        // has the server's Finished in it.
        self.send_change_cipher_spec()
        self.writer = self.outgoing
        self.outgoing = None
        self.send_finished12(client=true)
      }
      self.phase = Open
      if !self.resumed {
        self.remember_client12(config, host)
      }
    }
    _ => raise @alert.fatal(UnexpectedMessage)
  }
}

///|
/// The server's certificate as this connection judged it.
fn Conn::leaf12(self : Conn) -> @x509.Cert raise @alert.Alert {
  @x509.parse(self.peer[0][:]) catch {
    _ => raise @alert.fatal(BadCertificate)
  }
}

///|
/// RFC 5246 §7.4.2: the certificate has to be the kind the suite names, and an RSA exchange encrypts
/// to it, which a key restricted to signing does not allow (RFC 5280 §4.2.1.3).
fn check_leaf12(
  leaf : @x509.Cert,
  suite : @record.Suite12,
) -> Unit raise @alert.Alert {
  let key = leaf.spki.key() catch { _ => raise @alert.fatal(BadCertificate) }
  let fits = match (suite.exchange, suite.auth, key) {
    (Dh, _, Dh(..)) => true
    (Dh, _, _) => false
    (_, Rsa, Rsa(_)) | (_, Ecdsa, Ec(_) | Ed25519(_)) | (_, Dss, Dsa(_)) => true
    _ => false
  }
  // RFC 4055 §1.2: an RSASSA-PSS key signs and is not encrypted to.
  let encrypted = suite.exchange is (Rsa | RsaPsk)
  if !fits || (encrypted && RsaKind::of(leaf.spki) is Pss(_)) {
    raise @alert.fatal(UnsupportedCertificate)
  }
  if encrypted && leaf.exts.key_usage is Some(usage) && !usage.get(2) {
    raise @alert.fatal(BadCertificate)
  }
}

///|
/// An ECDHE ServerKeyExchange, held for the client's flight. What comes back is what the signature
/// covers, the scheme and the signature.
fn Conn::curve_exchange12(
  self : Conn,
  config : Client,
  body : Bytes,
) -> (Bytes, Int32, Bytes) raise @alert.Alert {
  guard @msg.read_server_key_exchange(body[:])
    is Some((group, public, scheme, signature)) else {
    raise @alert.fatal(DecodeError)
  }
  (self.accept_curve12(config, group, public), scheme, signature)
}

///|
/// A server's curve and public value, kept for the ClientKeyExchange, and the parameters as a
/// signature covers them.
fn Conn::accept_curve12(
  self : Conn,
  config : Client,
  group : Int32,
  public : Bytes,
) -> Bytes raise @alert.Alert {
  if !config.groups.contains(group) || !curve12(group) {
    raise @alert.fatal(IllegalParameter)
  }
  self.shares = [(group, public)]
  @msg.key_params(group, public[:])
}

///|
/// A DHE ServerKeyExchange. The server wrote the group itself, so it is judged here: a small prime
/// is Logjam, and an even one or a generator of 0 or 1 gives a secret anyone can compute.
fn Conn::dh_exchange12(
  self : Conn,
  config : Client,
  body : Bytes,
) -> (Bytes, Int32, Bytes) raise @alert.Alert {
  guard @msg.read_dh_key_exchange(body[:])
    is Some((prime, generator, public, scheme, signature)) else {
    raise @alert.fatal(DecodeError)
  }
  (self.accept_dh12(config, prime, generator, public), scheme, signature)
}

///|
/// A server's own finite-field group and public value. The server wrote the group itself, so it is
/// judged here: a small prime is Logjam, and an even one or a generator of 0 or 1 gives a secret
/// anyone can compute.
fn Conn::accept_dh12(
  self : Conn,
  config : Client,
  prime : Bytes,
  generator : Bytes,
  public : Bytes,
) -> Bytes raise @alert.Alert {
  let p = BigInt::from_octets(prime[:])
  let g = BigInt::from_octets(generator[:])
  if p < 1N << (config.dh_bits - 1) {
    raise @alert.fatal(InsufficientSecurity)
  }
  if p % 2N == 0N || g < 2N || g > p - 2N {
    raise @alert.fatal(IllegalParameter)
  }
  self.dh = Some((prime, generator, public))
  @msg.dh_params(prime[:], generator[:], public[:])
}

///|
/// This end's half of the key exchange: the premaster secret, and the ClientKeyExchange body that
/// gets it to the server.
fn Conn::client_exchange12(
  self : Conn,
  config : Client,
) -> (Bytes, Bytes) raise @alert.Alert {
  let exchange = self.suite12.unwrap().exchange
  if exchange is Srp {
    return self.srp_client12(config)
  }
  guard exchange.takes_psk() else { return self.exchange12(exchange) }
  // RFC 4279 §2: the key goes in beside the other secret, and its identity ahead of the rest of
  // the message. A client offers a PSK suite only with a key to name.
  guard config.psk is [psk, ..] else { raise @alert.fatal(InternalError) }
  let (other, rest) = if exchange is Psk {
    (Bytes::make(psk.key.length(), b'\x00'), b"")
  } else {
    self.exchange12(exchange)
  }
  (
    psk_premaster(other[:], psk.key[:]),
    @msg.psk_identity(psk.identity[:], rest[:]),
  )
}

///|
/// The other secret of an exchange and the ClientKeyExchange body that carries this end's half: the
/// whole premaster and message when no pre-shared key goes in with them.
fn Conn::exchange12(
  self : Conn,
  exchange : @record.Exchange,
) -> (Bytes, Bytes) raise @alert.Alert {
  match exchange {
    // Plain PSK has no other exchange, and SRP has its own; `client_exchange12` handles both.
    Psk | Srp => raise @alert.fatal(InternalError)
    // RFC 5246 §7.4.7.2: an ephemeral value in the certificate key's group, sent explicitly.
    Dh => {
      let key = self.leaf12().spki.key() catch {
        _ => raise @alert.fatal(BadCertificate)
      }
      guard key is Dh(prime~, generator~, public~) else {
        raise @alert.fatal(UnsupportedCertificate)
      }
      let secret = (self.rand)(prime.length())
      try {
        let mine = @dh.public_with(prime[:], generator[:], secret[:])
        let shared = @dh.shared_with(prime[:], secret[:], public[:])
        (strip_zeros(shared), @msg.client_key_exchange(mine[:], wide=true))
      } catch {
        _ => raise @alert.fatal(IllegalParameter)
      }
    }
    Ecdhe | EcdhePsk => {
      let (group, theirs) = self.shares[0]
      self.group = Some(group)
      let (secret, public) = share(group, self.rand)
      (agree(group, secret, theirs), @msg.client_key_exchange(public[:]))
    }
    Dhe | DhePsk => {
      guard self.dh is Some((prime, generator, theirs)) else {
        raise @alert.fatal(InternalError)
      }
      let secret = (self.rand)(prime.length())
      try {
        let public = @dh.public_with(prime[:], generator[:], secret[:])
        let shared = @dh.shared_with(prime[:], secret[:], theirs[:])
        (strip_zeros(shared), @msg.client_key_exchange(public[:], wide=true))
      } catch {
        _ => raise @alert.fatal(IllegalParameter)
      }
    }
    // RFC 5246 §7.4.7.1: the version in here is the one the hello offered, not the one agreed.
    Rsa | RsaPsk => {
      let key = self.leaf12().spki.key() catch {
        _ => raise @alert.fatal(BadCertificate)
      }
      guard key is Rsa(key) else { raise @alert.fatal(UnsupportedCertificate) }
      let premaster = Buffer()
      @wire.u16(premaster, self.client_version)
      premaster.write_bytesview((self.rand)(46))
      let secret = premaster.to_bytes()
      let wrapped = @keys.wrap_premaster(key, secret[:], rand=self.rand) catch {
        _ => raise @alert.fatal(UnsupportedCertificate)
      }
      (secret, @msg.client_key_exchange(wrapped[:], wide=true))
    }
  }
}

///|
/// The client's flight: an empty Certificate if one was asked for, ClientKeyExchange, then
/// change_cipher_spec and a Finished under the new keys (RFC 5246 §7.3).
fn Conn::finish_flight12(
  self : Conn,
  config : Client,
) -> Unit raise @alert.Alert {
  // RFC 5246 §7.3: a Certificate when one was asked for, then the exchange, then the proof of the
  // key behind it, all before the change_cipher_spec.
  self.send_certificate12(config)
  let (premaster, body) = self.client_exchange12(config)
  let exchange = @msg.frame(ClientKeyExchange, body[:])
  self.record_sent(exchange[:])
  self.send_handshake(exchange)
  self.master_from(premaster)
  self.send_proof12(config)
  let (mine, theirs) = self.ciphers12()
  self.send_change_cipher_spec()
  self.writer = Some(mine)
  self.send_finished12(client=true)
  self.waiting = Some(theirs)
  self.phase = Legacy(Cipher)
}
