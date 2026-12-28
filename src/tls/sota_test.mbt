// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "anti-replay strike register rejects duplicates and prunes expired" {
  let reg = @tls.StrikeRegister::new(window_ms=1000L, capacity=4)
  assert_true(reg.check_and_record(b"binder-1"[:], now=100L))
  assert_false(reg.check_and_record(b"binder-1"[:], now=200L))
  assert_eq(reg.length(), 1)
  // After window expires, entry is pruned and accepted again.
  assert_true(reg.check_and_record(b"binder-1"[:], now=1200L))
}

///|
test "anti-replay bloom filter catches replay across rotation boundary" {
  let bloom = @tls.BloomAntiReplay::new(
    window_ms=1000L,
    bits=2048,
    hashes=4,
    now=0L,
  )
  assert_true(bloom.check_and_record(b"ticket-a"[:], now=100L))
  assert_false(bloom.check_and_record(b"ticket-a"[:], now=200L))
  // Rotate once: ticket-a moves to previous generation, still rejected.
  assert_false(bloom.check_and_record(b"ticket-a"[:], now=1200L))
  // Rotate twice: ticket-a ages out completely.
  assert_true(bloom.check_and_record(b"ticket-a"[:], now=3500L))
}

///|
test "keylog hook formats NSS keylog line" {
  let captured : Array[String] = []
  let sink = @tls.KeyLogFn::new(fn(label, cr, secret) {
    captured.push(@tls.keylog_line(label, cr, secret))
  })
  let cr = b"\x01\x02\x0a\xff"
  let sec = b"\xde\xad\xbe\xef"
  sink.log(@tls.label_client_traffic, cr[:], sec[:])
  assert_eq(captured.length(), 1)
  assert_eq(captured[0], "CLIENT_TRAFFIC_SECRET_0 01020aff deadbeef\n")
  @tls.NoopKeyLog::{ }.log(@tls.label_client_random, cr[:], sec[:])
}

///|
test "rawpk codec and pinning" {
  let encoded = @tls.encode_cert_types([@tls.cert_type_rpk, @tls.cert_type_x509])
  assert_eq(
    @tls.decode_cert_types(encoded[:]),
    Some([@tls.cert_type_rpk, @tls.cert_type_x509]),
  )
  let sel = @tls.encode_selected_cert_type(@tls.cert_type_rpk)
  assert_eq(@tls.decode_selected_cert_type(sel[:]), Some(@tls.cert_type_rpk))
  assert_eq(
    @tls.pick_cert_type(
      [@tls.cert_type_rpk, @tls.cert_type_x509][:],
      [@tls.cert_type_x509][:],
    ),
    Some(@tls.cert_type_x509),
  )
  let spki = b"mock-spki-der"
  let fp = @tls.spki_fingerprint(spki[:])
  assert_true(@tls.verify_rawpk_pin(spki[:], [fp][:]))
  assert_false(@tls.verify_rawpk_pin(b"other-spki"[:], [fp][:]))
}

///|
test "delegated credential codec and validity checks" {
  let dc : @tls.DelegatedCredential = {
    valid_time: 3600,
    expected_cert_verify_algorithm: @ext.ed25519,
    asn1_subject_public_key_info: b"spki",
    algorithm: @ext.ecdsa_secp256r1_sha256,
    signature: b"sig-bytes",
  }
  let enc = @tls.encode_dc(dc)
  assert_eq(@tls.decode_dc(enc[:]), Some(dc))
  assert_true(@tls.dc_time_and_alg_valid(dc, 1000L, 2000L, [@ext.ed25519][:]))
  // Expired.
  assert_false(@tls.dc_time_and_alg_valid(dc, 1000L, 5000L, [@ext.ed25519][:]))
  // Exceeds 7-day maximum lifetime.
  let too_long : @tls.DelegatedCredential = {
    ..dc,
    valid_time: @tls.max_dc_valid_seconds + 1,
  }
  assert_false(
    @tls.dc_time_and_alg_valid(too_long, 1000L, 1001L, [@ext.ed25519][:]),
  )
  // Disallowed algorithm.
  assert_false(
    @tls.dc_time_and_alg_valid(dc, 1000L, 2000L, [@ext.rsa_pss_rsae_sha256][:]),
  )
}

///|
test "alps offer and negotiation" {
  let offer = @tls.encode_alps_offer(["h2", "h3"][:])
  assert_eq(@tls.decode_alps_offer(offer[:]), Some(["h2", "h3"]))
  assert_true(@tls.alps_applies(Some("h2"), ["h2", "h3"][:]))
  assert_false(@tls.alps_applies(Some("http/1.1"), ["h2", "h3"][:]))
  let settings = @tls.encode_alps_settings(b"\x00\x03\x00\x00\x00\x64"[:])
  assert_eq(@tls.decode_alps_settings(settings[:]), b"\x00\x03\x00\x00\x00\x64")
}

///|
test "moonknob 3-layer Preset < Config < Flat precedence" {
  let cfg : @tls.Settings = {
    ..@tls.Profile::Modern.settings(),
    early: true,
    record_limit: 4096,
  }
  let resolved = @tls.resolve_settings(
    preset=Modern,
    config=cfg,
    record_limit=8192,
  )
  assert_true(resolved.early)
  assert_eq(resolved.record_limit, 8192)
  assert_false(resolved.compress)

  let pq = @tls.resolve_settings(preset=PqStrict)
  assert_eq(pq.versions, [@tls.Version::Tls13])
  assert_eq(pq.groups[0], @ext.x25519mlkem768)
}

///|
test "alert error classification" {
  assert_eq(@alert.fatal(InternalError).error_class(), @moonward.Broken)
  assert_eq(@alert.fatal(BadCertificate).error_class(), @moonward.Refused)
  assert_eq(@alert.warning(CloseNotify).error_class(), @moonward.Refused)
}
