// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn Conn::server_exchange12(
  self : Conn,
  config : Server,
  group : Int32,
  scheme : Int32,
) -> Bytes raise @alert.Alert {
  let params = self.offer12(group)
  let signed = Buffer()
  signed.write_bytesview(self.client_random)
  signed.write_bytesview(self.server_random)
  signed.write_bytesview(params)
  let signature = sign12(config.key, scheme, signed.to_bytes())
  @msg.frame(
    ServerKeyExchange,
    @msg.server_key_exchange(params[:], scheme, signature[:])[:],
  )
}

///|
/// This server's half of an ephemeral exchange in `group`, kept for the ClientKeyExchange, and the
/// parameters a ServerKeyExchange carries it in.
fn Conn::offer12(self : Conn, group : Int32) -> Bytes raise @alert.Alert {
  let (secret, public) = share(group, self.rand)
  self.shares = [(group, secret)]
  self.group = Some(group)
  match kx_of(group) {
    Finite(g) => {
      let prime = g.prime().to_octets(length=g.size())
      @msg.dh_params(prime[:], b"\x02"[:], public[:])
    }
    _ => @msg.key_params(group, public[:])
  }
}

///|
/// The ServerHello's extensions: an answer to each the client sent that this server honours.
fn Conn::server_extensions12(
  self : Conn,
  config : Server,
  hello : @msg.Hello,
) -> Array[@ext.Ext] raise @alert.Alert {
  // RFC 5746 §3.6: an empty renegotiated_connection on a first handshake, the previous
  // handshake's two verify_data on a renegotiation.
  if @ext.find(hello.extensions[:], RenegotiationInfo) is Some(e) &&
    !self.renews_hello(e.data) {
    raise @alert.fatal(HandshakeFailure)
  }
  // RFC 5746 §3.6: answered when the client asked, by the extension or by the SCSV, and only then.
  let out : Array[@ext.Ext] = []
  if @ext.find(hello.extensions[:], RenegotiationInfo) is Some(_) ||
    hello.suites.contains(renegotiation_scsv) {
    out.push({ kind: RenegotiationInfo, data: self.renegotiation_reply(), })
  }
  if @ext.find(hello.extensions[:], ExtendedMasterSecret) is Some(e) {
    if e.data.length() > 0 {
      raise @alert.fatal(DecodeError)
    }
    self.extended = true
    out.push({ kind: ExtendedMasterSecret, data: b"", })
  }
  if @ext.find(hello.extensions[:], EcPointFormats) is Some(e) {
    guard @ext.read_point_formats(e.data[:]) is Some(formats) else {
      raise @alert.fatal(DecodeError)
    }
    if !formats.iter().any(b => b == b'\x00') {
      raise @alert.fatal(IllegalParameter)
    }
    out.push({ kind: EcPointFormats, data: @ext.point_formats(), })
  }
  if @ext.find(hello.extensions[:], EncryptThenMac) is Some(e) &&
    e.data.length() > 0 {
    raise @alert.fatal(DecodeError)
  }
  // RFC 5077 §3.2: a server that will hand out a ticket answers with the extension empty — its
  // `extension_data` is of length zero, not a vector of length zero — which is how a client learns
  // a NewSessionTicket is coming.
  //
  // The extension is not empty in a ClientHello that brings a ticket back: that is a resumption
  // attempt, and the ticket is the extension's `opaque ticket<0..2^16-1>`. Reading a non-empty one
  // as malformed refused every resumption OpenSSL ever attempted, before the ticket was even
  // looked at, which is why the second connection answered decode_error and then fell back to a
  // full handshake.
  if config.tickets.is_on() &&
    @ext.find(hello.extensions[:], SessionTicket) is Some(_) {
    out.push({ kind: SessionTicket, data: b"", })
  }
  self.note_server_name(hello)
  // RFC 6066 §3: answered, empty, when the name chose the certificate. A renegotiation keeps the
  // certificate, and answers only a hello that asked by name again.
  if self.by_name && @ext.find(hello.extensions[:], ServerName) is Some(_) {
    out.push({ kind: ServerName, data: b"", })
  }
  if self.pick_alpn(config, hello) is Some(p) {
    out.push({ kind: Alpn, data: @ext.protocols([p][:]), })
  }
  self.answer_srtp(config, hello)
  match self.srtp_profile {
    Some(profile) =>
      out.push({ kind: UseSrtp, data: @ext.use_srtp([profile.code()][:], b""), })
    None => ()
  }
  out
}

///|
/// The client's half of the key exchange, as a premaster secret.
fn Conn::client_key12(
  self : Conn,
  config : Server,
  body : Bytes,
) -> Bytes raise @alert.Alert {
  let exchange = self.suite12.unwrap().exchange
  if exchange is Srp {
    return self.srp_premaster12(body)
  }
  // RFC 4279 §2: a PSK exchange's ClientKeyExchange names the key first, and plain PSK carries
  // nothing after it.
  let (psk, rest) = if exchange.takes_psk() {
    guard @msg.read_psk_identity(body[:]) is Some((identity, rest)) else {
      raise @alert.fatal(DecodeError)
    }
    (Some(known_psk(config, identity)), rest)
  } else {
    (None, body[:])
  }
  if psk is Some(psk) && exchange is Psk {
    if rest.length() > 0 {
      raise @alert.fatal(DecodeError)
    }
    return psk_premaster(Bytes::make(psk.key.length(), b'\x00')[:], psk.key[:])
  }
  guard @msg.read_client_key_exchange(
      rest,
      wide=!(exchange is (Ecdhe | EcdhePsk)),
    )
    is Some(value) else {
    raise @alert.fatal(DecodeError)
  }
  let other = match (exchange, config.key) {
    // RFC 5246 §7.4.7.2: the client's public value, explicit, against the certificate's key.
    (Dh, Dh(prime~, secret~, ..)) =>
      strip_zeros(
        @dh.shared_with(prime[:], secret[:], value[:]) catch {
          _ => raise @alert.fatal(IllegalParameter)
        },
      )
    (Rsa | RsaPsk, Rsa(key)) =>
      @keys.unwrap_premaster(
        key,
        value[:],
        version=self.client_version,
        rand=self.rand,
      )
    (Dhe | DhePsk, _) => {
      let (group, secret) = self.shares[0]
      strip_zeros(agree(group, secret, value))
    }
    _ => {
      let (group, secret) = self.shares[0]
      agree(group, secret, value)
    }
  }
  match psk {
    Some(psk) => psk_premaster(other[:], psk.key[:])
    None => other
  }
}

///|
/// A handshake message on a TLS 1.2 server.
fn Conn::on_server12(
  self : Conn,
  config : Server,
  step : Step12,
  kind : @msg.Kind,
  body : Bytes,
  raw : Bytes,
) -> Unit raise @alert.Alert {
  match (step, kind) {
    (ClientKey, Certificate) => self.on_client_chain12(config, body, raw)
    (ClientKey, ClientKeyExchange) => {
      let premaster = self.client_key12(config, body)
      self.record(raw[:])
      self.master_from(premaster)
      let (theirs, mine) = self.ciphers12()
      self.waiting = Some(theirs)
      // The writer stays as it is: RFC 5246 §6.1 keeps the current state in force until a
      // change_cipher_spec makes the pending one current, so on a renegotiation the rest of this
      // flight — and that change_cipher_spec itself — travels under the keys the connection has
      // been using. A first handshake has no writer and the question does not arise.
      self.outgoing = Some(mine)
      // §7.4.8: a client that showed a certificate proves the key before its change_cipher_spec.
      self.phase = if self.peer.length() > 0 {
        Legacy(Proof)
      } else {
        Legacy(Cipher)
      }
    }
    (Proof, CertificateVerify) => {
      self.on_client_proof12(body, raw)
      self.phase = Legacy(Cipher)
    }
    (Closing, Finished) => {
      self.check_finished12(body, client=true)
      self.record(raw[:])
      if self.resumed {
        // An abbreviated handshake: the server's Finished went out with its first flight.
        self.phase = Open
      } else {
        // RFC 5077 §3.4: the ticket goes out between the client's Finished and the server's
        // change_cipher_spec, so it travels in the clear like the rest of the handshake.
        self.remember12(config, self.sni.unwrap_or(""))
        self.send_change_cipher_spec()
        self.writer = self.outgoing
        self.outgoing = None
        self.send_finished12(client=false)
        self.phase = Open
      }
    }
    _ => raise @alert.fatal(UnexpectedMessage)
  }
}
