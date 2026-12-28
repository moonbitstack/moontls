// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// ------------------------------------------------------------ the server side

///|
/// The client's Certificate, in answer to a request either in the handshake or after it. An empty
/// one is an answer: `Requested` takes it, `Required` gives certificate_required.
fn Conn::on_client_chain(
  self : Conn,
  config : Server,
  body : Bytes,
  raw : Bytes,
  renewed~ : Bool,
) -> Unit raise @alert.Alert {
  guard @msg.read_certificate(body[:]) is Some((context, certs)) else {
    raise @alert.fatal(DecodeError)
  }
  guard self.asked is Some(asked) else { raise @alert.fatal(UnexpectedMessage) }
  // §4.4.2: the context is what ties an answer to the request it answers.
  if context != asked.context {
    raise @alert.fatal(IllegalParameter)
  }
  if certs.length() == 0 {
    if asked.required {
      raise @alert.fatal(CertificateRequired)
    }
    self.record(raw[:])
    self.proved = false
    // A handshake-time request leaves only the client's Finished; a post-handshake one ends with
    // its own Finished, which carries no chain either.
    self.phase = if renewed { Renewing(Proof) } else { Finishing }
    return
  }
  self.check_client_chain(config.client_auth, certs)
  self.record(raw[:])
  self.phase = if renewed { Renewing(Proof) } else { Certifying(Proof) }
}

///|
/// The client's CertificateVerify: the signature that shows the key behind the chain it showed is
/// its own, over this handshake's transcript and the client's context string (RFC 8446 §4.4.3).
fn Conn::on_client_proof(
  self : Conn,
  body : Bytes,
  raw : Bytes,
  renewed~ : Bool,
) -> Unit raise @alert.Alert {
  guard @msg.read_certificate_verify(body[:]) is Some((scheme, signature)) else {
    raise @alert.fatal(DecodeError)
  }
  guard self.asked is Some(asked) else { raise @alert.fatal(UnexpectedMessage) }
  if !asked.schemes.contains(scheme) {
    raise @alert.fatal(IllegalParameter)
  }
  guard self.peer is [leaf, ..] else { raise @alert.fatal(UnexpectedMessage) }
  let cert = @x509.parse(leaf[:]) catch {
    _ => raise @alert.fatal(BadCertificate)
  }
  // §4.4.3: a scheme the key itself cannot use contradicts the certificate the peer showed, which
  // is a different complaint from a signature that does not check out.
  let key = cert.spki.key() catch { _ => raise @alert.fatal(BadCertificate) }
  if !fits(key, scheme, rsa=RsaKind::of(cert.spki)) {
    raise @alert.fatal(IllegalParameter)
  }
  let content = @msg.signed(@msg.client_context, self.th()[:])
  if !verified(cert, scheme, content, signature) {
    raise @alert.fatal(DecryptError)
  }
  self.record(raw[:])
  self.proved = true
  self.phase = if renewed { Renewing(Proof) } else { Finishing }
}

///|
/// The Finished that closes a post-handshake authentication (RFC 8446 §4.6.2): the client proves
/// it has the application traffic secret as well, so an answer lifted from another connection
/// would not do.
fn Conn::on_renewed(
  self : Conn,
  body : Bytes,
  raw : Bytes,
) -> Unit raise @alert.Alert {
  if self.peer.length() > 0 && !self.proved {
    raise @alert.fatal(UnexpectedMessage)
  }
  self.check_finished(self.client_app, body)
  self.record(raw[:])
  self.phase = Open
}

// ------------------------------------------------------------------ TLS 1.2

///|
/// The client's Certificate in a TLS 1.2 handshake (RFC 5246 §7.4.6), and the scheme its
/// CertificateVerify will use, which is `None` when this client has nothing the request admits.
///
/// A request that names a certificate type this key is not, or schemes none of which it can sign
/// under, is answered with an empty Certificate: §7.4.6 makes that the way to say "nothing to
/// show", and a server that required one says certificate_required.
fn Conn::send_certificate12(
  self : Conn,
  config : Client,
) -> Unit raise @alert.Alert {
  guard self.asked is Some(asked) else { return }
  let chosen = match config.cert_key {
    Some(key) =>
      if !type_admits(asked.types[:], key) {
        None
      } else if self.version is Some(Tls10 | Tls11) {
        // RFC 2246 §7.4.8: with no signature_algorithms to name one, the pair follows from the
        // certificate type, and for both of them it is SHA-1's.
        Some(if key is Rsa(_) { @ext.rsa_pkcs1_sha1 } else { @ext.ecdsa_sha1 })
      } else {
        pick_proof12(
          key,
          asked.schemes[:],
          config.schemes12[:],
          rsa=RsaKind::of_chain(config.cert),
        )
      }
    None => None
  }
  let certs = if chosen is Some(_) { config.cert } else { [] }
  let message = @msg.frame(Certificate, @msg.certificate12(certs[:])[:])
  self.record_sent(message[:])
  self.send_handshake(message)
  self.proof12 = chosen
}

///|
/// The client's CertificateVerify in a TLS 1.2 handshake (RFC 5246 §7.4.8): the signature covers
/// every handshake message so far, unhashed, from the ClientHello through the ClientKeyExchange.
fn Conn::send_proof12(self : Conn, config : Client) -> Unit raise @alert.Alert {
  guard self.proof12 is Some(scheme) else { return }
  guard config.cert_key is Some(key) else { raise @alert.fatal(InternalError) }
  guard self.transcript is Some(t) else { raise @alert.fatal(InternalError) }
  let signature = sign12(key, scheme, t.messages())
  // RFC 2246 §7.4.8: 1.0 and 1.1 name no scheme on the wire; the certificate type is the scheme.
  let body = if self.version is Some(Tls10 | Tls11) {
    @msg.certificate_verify_legacy(signature[:])
  } else {
    @msg.certificate_verify(signature[:], scheme)
  }
  let message = @msg.frame(CertificateVerify, body[:])
  self.record_sent(message[:])
  self.send_handshake(message)
}

///|
/// The client's Certificate in a TLS 1.2 handshake, judged by the server to the anchors it named
/// (RFC 5246 §7.4.6, RFC 5280 §4.2.1.12).
fn Conn::on_client_chain12(
  self : Conn,
  config : Server,
  body : Bytes,
  raw : Bytes,
) -> Unit raise @alert.Alert {
  guard @msg.read_certificate12(body[:]) is Some(certs) else {
    raise @alert.fatal(DecodeError)
  }
  guard self.asked is Some(asked) else { raise @alert.fatal(UnexpectedMessage) }
  if certs.length() == 0 {
    if asked.required {
      raise @alert.fatal(CertificateRequired)
    }
    self.record(raw[:])
    return
  }
  self.check_client_chain(config.client_auth, certs)
  self.record(raw[:])
}

///|
/// The client's CertificateVerify in a TLS 1.2 handshake: the signature over the handshake
/// messages, checked against the leaf it showed.
fn Conn::on_client_proof12(
  self : Conn,
  body : Bytes,
  raw : Bytes,
) -> Unit raise @alert.Alert {
  let legacy = self.version is Some(Tls10 | Tls11)
  let (scheme, signature) = if legacy {
    guard @msg.read_certificate_verify_legacy(body[:]) is Some(sig) else {
      raise @alert.fatal(DecodeError)
    }
    // RFC 2246 §7.4.8: with no scheme on the wire, the client's key type says which pair it is.
    let rsa = match self.peer {
      [leaf, ..] =>
        try (@x509.parse(leaf[:]).spki.key() is Rsa(_)) catch {
          _ => false
        }
      _ => false
    }
    (if rsa { @ext.rsa_pkcs1_sha1 } else { @ext.ecdsa_sha1 }, sig)
  } else {
    guard @msg.read_certificate_verify(body[:]) is Some(parsed) else {
      raise @alert.fatal(DecodeError)
    }
    parsed
  }
  guard self.asked is Some(asked) else { raise @alert.fatal(UnexpectedMessage) }
  if !legacy && !asked.schemes.contains(scheme) {
    raise @alert.fatal(IllegalParameter)
  }
  guard self.peer is [leaf, ..] else { raise @alert.fatal(UnexpectedMessage) }
  let cert = @x509.parse(leaf[:]) catch {
    _ => raise @alert.fatal(BadCertificate)
  }
  guard self.transcript is Some(t) else { raise @alert.fatal(InternalError) }
  if !verified12(cert, scheme, t.messages(), signature) {
    raise @alert.fatal(DecryptError)
  }
  self.record(raw[:])
  self.proved = true
}

///|
/// Read the TLS 1.2 CertificateRequest and keep what answers it (RFC 5246 §7.4.4). The context
/// field is TLS 1.3's; a 1.2 request has none, and an empty one is what the answer echoes.
fn Conn::note_request12(self : Conn, body : Bytes) -> Unit raise @alert.Alert {
  guard @msg.read_certificate_request12(body[:]) is Some((types, schemes, _)) else {
    raise @alert.fatal(DecodeError)
  }
  if types.length() == 0 {
    raise @alert.fatal(DecodeError)
  }
  self.asked = Some({ context: b"", schemes, types, required: false, })
}

///|
/// The CertificateRequest a TLS 1.2 server sends before its ServerHelloDone (RFC 5246 §7.4.4):
/// both certificate types this library can verify, the schemes it accepts, and the anchors.
fn Conn::ask_certificate12(
  self : Conn,
  config : Server,
  required : Bool,
) -> Bytes {
  let types : Array[Int32] = [@msg.rsa_sign, @msg.ecdsa_sign]
  let names : Array[Bytes] = []
  // As in the 1.3 request: one anchor is not a choice, so it is named only when there is more
  // than one to choose between (RFC 5246 §7.4.4).
  match config.client_auth.roots {
    Some(roots) =>
      if roots.length() > 1 {
        for cert in roots.iter() {
          names.push(cert.issuer.raw)
        }
      }
    None => ()
  }
  self.asked = Some({
    context: b"",
    schemes: config.schemes12,
    types,
    required,
  })
  @msg.frame(
    CertificateRequest,
    @msg.certificate_request12(
      types[:],
      names=names[:],
      schemes=config.schemes12[:],
    )[:],
  )
}
