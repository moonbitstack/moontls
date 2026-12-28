// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Zero-I/O SSLKEYLOGFILE hook (NSS Key Log Format).
// Never reads environment variables or opens files — callers wire persistence explicitly.

///|
/// Standard NSS Key Log label for TLS 1.2 master secret.
pub let label_client_random : String = "CLIENT_RANDOM"

///|
/// Standard NSS Key Log label for TLS 1.3 client early (0-RTT) traffic secret.
pub let label_client_early : String = "CLIENT_EARLY_TRAFFIC_SECRET"

///|
/// Standard NSS Key Log label for TLS 1.3 client handshake traffic secret.
pub let label_client_handshake : String = "CLIENT_HANDSHAKE_TRAFFIC_SECRET"

///|
/// Standard NSS Key Log label for TLS 1.3 server handshake traffic secret.
pub let label_server_handshake : String = "SERVER_HANDSHAKE_TRAFFIC_SECRET"

///|
/// Standard NSS Key Log label for TLS 1.3 client application traffic secret.
pub let label_client_traffic : String = "CLIENT_TRAFFIC_SECRET_0"

///|
/// Standard NSS Key Log label for TLS 1.3 server application traffic secret.
pub let label_server_traffic : String = "SERVER_TRAFFIC_SECRET_0"

///|
/// Standard NSS Key Log label for TLS 1.3 exporter master secret.
pub let label_exporter_secret : String = "EXPORTER_SECRET"

///|
/// Diagnostic sink notified whenever a TLS 1.2 master secret or TLS 1.3 traffic
/// secret is derived. Default implementations perform zero work and leak nothing.
pub(open) trait KeyLog {
  fn log(Self, label : String, client_random : BytesView, secret : BytesView) -> Unit
}

///|
/// Default zero-overhead key log sink that discards all secrets.
#derive(Default, Eq, Debug)
pub(all) struct NoopKeyLog {}

///|
pub impl KeyLog for NoopKeyLog with fn log(
  _self,
  _label,
  _client_random,
  _secret,
) {
  ()
}

///|
pub extend NoopKeyLog with KeyLog::{log}

///|
/// Callback-backed key log sink.
pub struct KeyLogFn {
  handler : (String, BytesView, BytesView) -> Unit
}

///|
pub fn KeyLogFn::new(
  handler : (String, BytesView, BytesView) -> Unit,
) -> KeyLogFn {
  { handler, }
}

///|
pub impl KeyLog for KeyLogFn with fn log(self, label, client_random, secret) {
  (self.handler)(label, client_random, secret)
}

///|
pub extend KeyLogFn with KeyLog::{log}

///|
/// Lowercase hex encoding helper for NSS Key Log lines.
fn hex_lower(bytes : BytesView) -> String {
  let digits = "0123456789abcdef"
  let buf = StringBuilder()
  for b in bytes {
    let v = b.to_int()
    buf.write_char(digits[(v >> 4) & 0xf].to_int().unsafe_to_char())
    buf.write_char(digits[v & 0xf].to_int().unsafe_to_char())
  }
  buf.to_string()
}

///|
/// Format one secret as a single NSS `SSLKEYLOGFILE` line (trailing `\n` included),
/// ready for `tshark -o tls.keylog_file:...`.
pub fn keylog_line(
  label : String,
  client_random : BytesView,
  secret : BytesView,
) -> String {
  "\{label} \{hex_lower(client_random)} \{hex_lower(secret)}\n"
}
