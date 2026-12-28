// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Client authentication (RFC 8446 §4.4.2, RFC 5246 §7.4.6): the server asks, the client answers
// with its chain and a CertificateVerify, and the server judges both. TLS 1.3 asks in the
// handshake or after it; TLS 1.2 asks before its ServerHelloDone and reads the answer between
// ClientKeyExchange and the change_cipher_spec.

///|
/// The signature schemes a CertificateVerify over this key may use, in the order this library
/// prefers them: TLS 1.3 ties an ECDSA scheme to the key's own curve, so a key has one.
fn proof_schemes(key : @x509.PrivateKey, rsa~ : RsaKind = Rsae) -> Array[Int32] {
  schemes(key, rsa~)
}

///|
/// The first scheme in `accepted` that `key` can prove itself under, or `None` when the peer
/// accepts none of them. The peer's order wins: it is the one that has to verify the signature.
fn pick_proof(
  key : @x509.PrivateKey,
  accepted : ArrayView[Int32],
  rsa~ : RsaKind = Rsae,
) -> Int32? {
  let mine = proof_schemes(key, rsa~)
  accepted.iter().find_first(s => mine.contains(s))
}

///|
/// The client certificate type a key answers a TLS 1.2 CertificateRequest with (RFC 5246 §7.4.4,
/// RFC 8422 §5.8).
fn certificate_type(key : @x509.PrivateKey) -> Int32? {
  match key {
    Rsa(_) => Some(@msg.rsa_sign)
    Ec(_) | Ed25519(_) => Some(@msg.ecdsa_sign)
    Dsa(_) => Some(@msg.dss_sign)
    // TLS 1.2 has no scheme for ML-DSA, so a request there cannot be answered with one, and a
    // Diffie-Hellman key has no signature to answer it with.
    MlDsa(_) | Dh(..) | Ed448(_) | X25519(_) | MlKem(_) => None
  }
}

///|
/// Whether a TLS 1.2 request's `certificate_types` admits this key.
fn type_admits(types : ArrayView[Int32], key : @x509.PrivateKey) -> Bool {
  guard certificate_type(key) is Some(kind) else { return false }
  types.contains(kind)
}

///|
/// The scheme to answer a TLS 1.2 request with: the peer's first that this key has, and that this
/// client is willing to use. A request that names none — which only TLS 1.0 and 1.1 write — leaves
/// the scheme to the key, and SHA-1's pair is what those versions mean (RFC 5246 §7.4.1.4.1).
fn pick_proof12(
  key : @x509.PrivateKey,
  accepted : ArrayView[Int32],
  ours : ArrayView[Int32],
  rsa~ : RsaKind = Rsae,
) -> Int32? {
  let mine = key_schemes12(key, rsa~).filter(s => ours.contains(s))
  if accepted.length() == 0 {
    return mine
      .iter()
      .find_first(s => s == @ext.rsa_pkcs1_sha1 || s == @ext.ecdsa_sha1)
  }
  accepted.iter().find_first(s => mine.contains(s))
}

///|
/// Judge the chain a client showed, to the anchors the server named, with the client usage.
fn Conn::check_client_chain(
  self : Conn,
  config : ClientAuth,
  certs : Array[Bytes],
) -> Unit raise @alert.Alert {
  self.peer = certs
  guard config.roots is Some(roots) else { raise @alert.fatal(InternalError) }
  let _ = @x509.verify(certs[:], roots, now=self.now, policy=config.policy) catch {
    e => {
      self.refused = Some(e)
      raise @alert.fatal(alert_of(e))
    }
  }
}

///|
/// The extensions a CertificateRequest carries (RFC 8446 §4.4.2.2): the schemes this library can
/// verify with, the compression algorithms it can unpack, and the anchors it takes — the last only
/// when there is more than one to choose between.
fn request_extensions(
  auth : ClientAuth,
  compress~ : Bool,
  compressions~ : Array[Int32],
) -> Array[@ext.Ext] {
  let exts : Array[@ext.Ext] = [
    { kind: SignatureAlgorithms, data: @ext.schemes(verifiable[:]), },
  ]
  // RFC 8879 §3: this is the half that says which algorithms this server can unpack, so it is
  // named whenever the server speaks compression at all. The two directions of §4 are independent:
  // a client that never offered to take a compressed Certificate of its own may still send one.
  if compress {
    exts.push({
      kind: CompressCertificate,
      data: @ext.compression_algorithms(compressions[:]),
    })
  }
  // §4.4.2.2 makes the acceptable authorities optional, and one anchor is not a choice: a client
  // that chains to it needs no hint to find it, and a client that does not gains nothing from
  // being told. With more than one anchor the list is what a client holding several chains picks
  // by, so it goes out then.
  match auth.roots {
    Some(roots) =>
      if roots.length() > 1 {
        let names : Array[Bytes] = []
        for cert in roots.iter() {
          names.push(cert.issuer.raw)
        }
        exts.push({
          kind: CertificateAuthorities,
          data: @ext.authorities(names[:]),
        })
      }
    None => ()
  }
  exts
}

///|
/// The CertificateRequest a TLS 1.3 server sends: a fresh context, the schemes it can verify, and
/// the anchors it takes (RFC 8446 §4.4.2.2). Post-handshake requests reuse it with a context of
/// their own, so an answer to an old request cannot be replayed as one to a new request.
fn Conn::ask_certificate(
  self : Conn,
  config : Server,
  required : Bool,
  post~ : Bool = false,
) -> Bytes {
  // §4.3.2: the context is empty in the handshake and non-empty after it, which is what stops an
  // answer to an old request being replayed as one to a new request. BoringSSL refuses a handshake
  // CertificateRequest that carries one; OpenSSL lets it through.
  let context = if post { (self.rand)(32) } else { b"" }
  let exts = request_extensions(
    config.client_auth,
    compress=config.compress,
    compressions=config.compressions,
  )
  self.asked = Some({ context, schemes: verifiable, types: [], required, })
  @msg.frame(
    CertificateRequest,
    @msg.certificate_request(context[:], exts[:])[:],
  )
}

///|
/// The client's answer to a TLS 1.3 CertificateRequest: its chain, then the CertificateVerify that
/// shows it holds the key. A client with nothing to show, or with no scheme the server takes, sends
/// an empty Certificate — which is an answer, and is what a `Requested` server accepts.
fn Conn::send_proof13(self : Conn, config : Client) -> Unit raise @alert.Alert {
  guard self.asked is Some(asked) else { return }
  let scheme = if config.cert.length() > 0 {
    match config.cert_key {
      Some(key) =>
        pick_proof(key, asked.schemes[:], rsa=RsaKind::of_chain(config.cert))
      None => None
    }
  } else {
    None
  }
  match scheme {
    None => {
      let empty = @msg.frame(
        Certificate,
        @msg.certificate([][:], context=asked.context[:])[:],
      )
      self.record(empty[:])
      self.send_handshake(empty)
      self.proved = false
    }
    Some(scheme) => {
      let key = config.cert_key.unwrap()
      let chain = @msg.frame(
        Certificate,
        @msg.certificate(config.cert[:], context=asked.context[:])[:],
      )
      self.record(chain[:])
      self.send_handshake(chain)
      let signature = sign(
        key,
        scheme,
        @msg.signed(@msg.client_context, self.th()[:]),
      )
      let proof = @msg.frame(
        CertificateVerify,
        @msg.certificate_verify(signature[:], scheme)[:],
      )
      self.record(proof[:])
      self.send_handshake(proof)
      self.proved = true
    }
  }
}

///|
/// The client's answer to a TLS 1.3 CertificateRequest that arrived once the connection was open
/// (RFC 8446 §4.6.2): the two messages above, then a Finished under the application traffic secret.
///
/// Answering is only allowed when the ClientHello offered post_handshake_auth (§4.2.6); a client
/// that did not must treat the request as an unexpected_message, which is what a server that
/// ignores this would see as a plain alert.
fn Conn::answer_post_auth(
  self : Conn,
  config : Client,
) -> Unit raise @alert.Alert {
  guard self.asked is Some(_) else { raise @alert.fatal(UnexpectedMessage) }
  self.send_proof13(config)
  let d = self.digest()
  let fin = @msg.frame(
    Finished,
    @keys.finished(
      self.client_app[:],
      self.th()[:],
      digest=d,
      prefix=self.prefix(),
    )[:],
  )
  self.record(fin[:])
  self.send_handshake(fin)
}

///|
/// Read a TLS 1.3 CertificateRequest and keep what answers it (RFC 8446 §4.4.2).
///
/// `signature_algorithms` is the one extension the message cannot do without. §4.3.2 has a client
/// ignore what it does not recognise, and a server may say more here: MySQL 8 on OpenSSL 3.5 sends
/// compress_certificate. §4.2 refuses only what is known to belong to another message.
fn Conn::note_request(self : Conn, body : Bytes) -> Unit raise @alert.Alert {
  guard @msg.read_certificate_request(body[:]) is Some((context, exts)) else {
    raise @alert.fatal(DecodeError)
  }
  for i, e in exts {
    if exts[:i].iter().any(x => x.kind == e.kind) {
      raise @alert.fatal(DecodeError)
    }
  }
  guard @ext.find(exts[:], SignatureAlgorithms) is Some(e) else {
    raise @alert.fatal(MissingExtension)
  }
  for e in exts {
    match e.kind {
      ServerName
      | SupportedGroups
      | Alpn
      | KeyShare
      | PreSharedKey
      | PskKeyExchangeModes
      | EarlyData
      | Cookie
      | SupportedVersions
      | PostHandshakeAuth
      | RecordSizeLimit
      | UseSrtp => raise @alert.fatal(IllegalParameter)
      _ => ()
    }
  }
  match @ext.find(exts[:], CertificateAuthorities) {
    Some(e) =>
      if @ext.read_authorities(e.data[:]) is None {
        raise @alert.fatal(DecodeError)
      }
    None => ()
  }
  self.asked = Some({
    context,
    schemes: @alert.decoded(@ext.read_schemes(e.data[:])),
    types: [],
    required: false,
  })
}

///|
/// A CertificateRequest that arrives on an open connection (RFC 8446 §4.6.2), answered at once: a
/// certificate, its proof, and a Finished under the application traffic secret.
fn Conn::on_post_auth(
  self : Conn,
  config : Client,
  body : Bytes,
  raw : Bytes,
) -> Unit raise @alert.Alert {
  // §4.2.6: a client that did not offer post_handshake_auth is not to be asked.
  if config.cert.length() == 0 || self.version != Some(Tls13) {
    raise @alert.fatal(UnexpectedMessage)
  }
  self.note_request(body)
  self.record(raw[:])
  self.answer_post_auth(config)
}

///|
/// Ask the client for its certificate after the handshake (RFC 8446 §4.6.2), so a server can admit
/// a request without holding up the connection it came in on — this is how HTTP/2 and HTTP/3 do
/// certificate-based client authentication.
///
/// The answer arrives as three messages, a Certificate, a CertificateVerify and a Finished, which
/// `receive` reads in that order, and `peer` then holds the chain that was verified.
pub fn Conn::request_certificate(self : Conn) -> Unit raise @alert.Alert {
  guard self.phase is Open && !(self.version is Some(Tls10 | Tls11 | Tls12)) else {
    raise @alert.fatal(InternalError)
  }
  guard self.side is Server(config) else { raise @alert.fatal(InternalError) }
  if config.client_auth.mode is Off {
    raise @alert.fatal(InternalError)
  }
  if self.now == 0L {
    raise @alert.fatal(InternalError)
  }
  self.aligned()
  let request = self.ask_certificate(
    config,
    config.client_auth.mode is Required,
    post=true,
  )
  self.record(request[:])
  self.send_handshake(request)
  self.phase = Renewing(Chain)
}

///|
/// Whether the client said it would answer a CertificateRequest once the connection is open
/// (RFC 8446 §4.2.6). §4.2.6 forbids a server to ask a client that did not, so this is what a
/// caller checks before `request_certificate`.
pub fn Conn::post_handshake(self : Conn) -> Bool {
  self.post_auth
}

///|
/// The Certificate a client sent compressed (RFC 8879 §4), decompressed and held to the length the
/// message promised. The transcript keeps the message as it arrived, not what it unpacked to.
fn client_certificate(
  config : Server,
  body : Bytes,
) -> Bytes raise @alert.Alert {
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
  cert
}
