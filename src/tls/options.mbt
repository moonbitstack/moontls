// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Opt-in connection accessors and @moonknob 3-layer Client::resolve / Server::resolve.

///|
/// Apply `@moonknob` 3-layer `Preset < Config < Flat` resolution onto a `Client`.
#callsite(autofill(loc))
pub fn Client::resolve(
  base : Client,
  preset~ : Profile = Modern,
  config? : Settings,
  versions? : Array[Version],
  suites? : Array[@record.Suite],
  groups? : Array[Int32],
  early? : Bool,
  compress? : Bool,
  record_limit? : Int32,
  wins~ : @moonknob.Wins = Extra,
  loc~ : SourceLoc,
) -> Client {
  let s = resolve_settings(
    preset~,
    config?,
    versions?,
    suites?,
    groups?,
    early?,
    compress?,
    record_limit?,
    wins~,
    loc~,
  )
  {
    ..base,
    versions: s.versions,
    suites: s.suites,
    groups: s.groups,
    early: s.early,
    compress: s.compress,
    record_limit: s.record_limit,
  }
}

///|
/// Apply `@moonknob` 3-layer `Preset < Config < Flat` resolution onto a `Server`.
#callsite(autofill(loc))
pub fn Server::resolve(
  base : Server,
  preset~ : Profile = Modern,
  config? : Settings,
  versions? : Array[Version],
  suites? : Array[@record.Suite],
  groups? : Array[Int32],
  early? : Bool,
  compress? : Bool,
  record_limit? : Int32,
  wins~ : @moonknob.Wins = Extra,
  loc~ : SourceLoc,
) -> Server {
  let _ = early
  let s = resolve_settings(
    preset~,
    config?,
    versions?,
    suites?,
    groups?,
    early?,
    compress?,
    record_limit?,
    wins~,
    loc~,
  )
  {
    ..base,
    versions: s.versions,
    suites: s.suites,
    groups: s.groups,
    compress: s.compress,
    record_limit: s.record_limit,
  }
}

///|
/// Negotiated peer ALPS (`application_settings`) payload, if any.
pub fn Conn::peer_alps(self : Conn) -> Bytes? {
  self.peer_alps
}

///|
/// Whether RFC 9849 Encrypted Client Hello was accepted for this connection.
pub fn Conn::ech_accepted(self : Conn) -> Bool {
  self.ech_ok
}

///|
/// Encoded RFC 9849 `retry_configs` received when ECH was rejected, if any.
pub fn Conn::ech_retry_configs(self : Conn) -> Bytes? {
  self.ech_retry
}

///|
/// Find configured ALPS settings matching an ALPN protocol name.
fn lookup_alps(entries : ArrayView[(String, Bytes)], proto : String) -> Bytes? {
  for entry in entries {
    if entry.0 == proto {
      return Some(entry.1)
    }
  }
  None
}

///|
/// Emit the server's `keylog` entry when configured.
fn Conn::log_secret(self : Conn, label : String, secret : BytesView) -> Unit {
  match self.side {
    Client(config, _) => config.keylog.log(label, self.client_random[:], secret)
    Server(config) => config.keylog.log(label, self.client_random[:], secret)
  }
}

///|
/// Encode a server `Certificate` message body carrying an optional RFC 9345
/// `delegated_credential` extension on the leaf entry.
fn dc_certificate_body(
  certs : ArrayView[Bytes],
  stapled : Bytes?,
  dc : DelegatedCredential,
) -> Bytes {
  let list = Buffer()
  for i, cert in certs {
    @wire.u24(list, cert.length())
    list.write_bytesview(cert[:])
    if i == 0 {
      let exts : Array[@ext.Ext] = []
      match stapled {
        Some(response) =>
          exts.push({
            kind: StatusRequest,
            data: @ext.certificate_status(response[:]),
          })
        None => ()
      }
      exts.push({ kind: DelegatedCredential, data: encode_dc(dc), })
      list.write_bytesview(@ext.encode(exts[:])[:])
    } else {
      @wire.u16(list, 0)
    }
  }
  let body = list.to_bytes()
  let out = Buffer()
  out.write_byte(0)
  @wire.u24(out, body.length())
  out.write_bytesview(body[:])
  out.to_bytes()
}
