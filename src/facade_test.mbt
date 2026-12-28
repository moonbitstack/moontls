// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "root facade exports presets and resolver" {
  assert_eq(@moontls.modern.versions, [@tls.Version::Tls13, @tls.Version::Tls12])
  assert_eq(@moontls.pq_strict.versions, [@tls.Version::Tls13])
  assert_true(
    @moontls.compatible.suites.length() >= @moontls.modern.suites.length(),
  )
  let s = @moontls.resolve_settings(preset=Modern, record_limit=2048)
  assert_eq(s.record_limit, 2048)
  let a : @moontls.Alert = @alert.fatal(HandshakeFailure)
  assert_eq(a.to_string(), "fatal alert handshake_failure (40)")
}
