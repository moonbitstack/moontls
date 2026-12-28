// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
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
