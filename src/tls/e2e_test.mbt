// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "e2e: 0-RTT AntiReplay accepts first ClientHello and declines replay" {
  let store = @tls.Sessions::new()
  let key = ticket_key(11)
  let tickets = @tls.Tickets::new([key][:], count=1, early=4096)
  let anti_replay = @tls.StrikeRegister::new(window_ms=60_000L, capacity=16)
  let s_cfg = @tls.Server::new([der(p256_leaf)], p256(), tickets~, anti_replay~)
  let c_cfg = @tls.Client::new(
    @x509.Roots::new(certs=[der(root)][:]),
    sessions=store,
    early=true,
  )
  let first_c = @tls.Conn::client(c_cfg, "a.example", rand=rng(11), now~)
  let first_s = @tls.Conn::server(s_cfg, rand=rng(21), now~)
  shuttle(first_c, first_s)
  assert_true(first_c.is_connected())
  assert_true(store.length() > 0)

  // Construct both 0-RTT clients from the identical session & RNG before shuttling.
  let c1 = @tls.Conn::client(c_cfg, "a.example", rand=rng(31), now~)
  c1.write_early(b"early-1"[:])
  let first_flight = c1.take()
  let c2 = @tls.Conn::client(c_cfg, "a.example", rand=rng(31), now~)
  c2.write_early(b"early-1"[:])
  let replay_flight = c2.take()
  assert_eq(replay_flight, first_flight)

  // First 0-RTT connection: accepted.
  let s1 = @tls.Conn::server(s_cfg, rand=rng(41), now~)
  s1.receive(first_flight[:])
  c1.receive(s1.take()[:])
  shuttle(c1, s1)
  assert_true(c1.is_connected())
  assert_true(c1.early_accepted())
  assert_true(s1.early_accepted())

  // Replay exact same ClientHello + early data bytes against same StrikeRegister.
  let s2 = @tls.Conn::server(s_cfg, rand=rng(51), now~)
  s2.receive(replay_flight[:])
  c2.receive(s2.take()[:])
  shuttle(c2, s2)
  assert_true(c2.is_connected())
  assert_false(c2.early_accepted())
  assert_false(s2.early_accepted())
  c2.write(b"safe-1rtt"[:])
  shuttle(c2, s2)
  assert_eq(s2.read(), b"early-1safe-1rtt")
}

///|
test "e2e: KeyLog captures TLS 1.3 and TLS 1.2 NSS secrets" {
  let c_labels : Array[String] = []
  let s_labels : Array[String] = []
  let c_log = @tls.KeyLogFn::new((label, _cr, _sec) => c_labels.push(label))
  let s_log = @tls.KeyLogFn::new((label, _cr, _sec) => s_labels.push(label))
  let s_cfg = @tls.Server::new([der(p256_leaf)], p256(), keylog=s_log)
  let c_cfg = @tls.Client::new(
    @x509.Roots::new(certs=[der(root)][:]),
    keylog=c_log,
  )
  let c = @tls.Conn::client(c_cfg, "a.example", rand=rng(61), now~)
  let s = @tls.Conn::server(s_cfg, rand=rng(71), now~)
  shuttle(c, s)
  assert_true(c.is_connected())
  for
    want in [
      @tls.label_client_handshake, @tls.label_server_handshake, @tls.label_client_traffic,
      @tls.label_server_traffic, @tls.label_exporter_secret,
    ] {
    assert_true(c_labels.contains(want))
    assert_true(s_labels.contains(want))
  }

  let c12_labels : Array[String] = []
  let c12_log = @tls.KeyLogFn::new((label, _cr, _sec) => c12_labels.push(label))
  let s12_cfg = @tls.Server::new([der(p256_leaf)], p256(), versions=[Tls12])
  let c12_cfg = @tls.Client::new(
    @x509.Roots::new(certs=[der(root)][:]),
    versions=[Tls12],
    keylog=c12_log,
  )
  let c12 = @tls.Conn::client(c12_cfg, "a.example", rand=rng(81), now~)
  let s12 = @tls.Conn::server(s12_cfg, rand=rng(91), now~)
  shuttle(c12, s12)
  assert_true(c12.is_connected())
  assert_true(c12_labels.contains(@tls.label_client_random))
}

///|
test "e2e: Client::resolve, Server::resolve, and ALPS 1-RTT delivery" {
  let settings_payload = b"\x00\x03\x00\x00\x00\x64"
  let base_s = @tls.Server::new([der(p256_leaf)], p256(), alpn=["h2"], alps=[
    ("h2", settings_payload),
  ])
  let base_c = @tls.Client::new(
    @x509.Roots::new(certs=[der(root)][:]),
    alpn=["h2"],
    alps=[("h2", b"")],
  )
  let s_cfg = base_s.resolve(preset=Modern, record_limit=4096)
  let c_cfg = base_c.resolve(preset=Modern, record_limit=4096)
  assert_eq(s_cfg.record_limit, 4096)
  assert_eq(c_cfg.record_limit, 4096)
  let c = @tls.Conn::client(c_cfg, "a.example", rand=rng(101), now~)
  let s = @tls.Conn::server(s_cfg, rand=rng(111), now~)
  shuttle(c, s)
  assert_true(c.is_connected())
  assert_eq(c.alpn(), Some("h2"))
  assert_eq(c.peer_alps(), Some(settings_payload))
}

///|
test "e2e: Raw Public Key pin acceptance and mismatch rejection" {
  let leaf = @x509.parse(der(p256_leaf)[:])
  let spki = @x509.Spki::encode(leaf.spki.key())
  let good_pin = @tls.spki_fingerprint(spki[:])
  let s_cfg = @tls.Server::new([der(p256_leaf)], p256(), raw_pk=true)
  let c_ok = @tls.Client::new(@x509.Roots::new(certs=[]), raw_pk=true, raw_pk_pins=[
    good_pin,
  ])
  let c = @tls.Conn::client(c_ok, "a.example", rand=rng(121), now~)
  let s = @tls.Conn::server(s_cfg, rand=rng(131), now~)
  shuttle(c, s)
  assert_true(c.is_connected())

  let c_bad = @tls.Client::new(@x509.Roots::new(certs=[]), raw_pk=true, raw_pk_pins=[
    Bytes::make(32, b'\xff'),
  ])
  let cb = @tls.Conn::client(c_bad, "a.example", rand=rng(141), now~)
  let sb = @tls.Conn::server(s_cfg, rand=rng(151), now~)
  let rejected = try {
    shuttle(cb, sb)
    false
  } catch {
    @alert.Alert(kind=BadCertificate, ..) => true
    _ => false
  }
  assert_true(rejected)
}

///|
test "e2e: Delegated Credential accepted when valid and rejected when expired" {
  let leaf_bytes = der(p256_leaf)
  let leaf = @x509.parse(leaf_bytes[:])
  let leaf_key = p256()
  let dk = p256()
  let spki = @x509.Spki::encode(leaf.spki.key())
  let valid_time = 604_800
  let msg = @tls.dc_signed_message(
    true,
    leaf_bytes[:],
    valid_time,
    @ext.ecdsa_secp256r1_sha256,
    spki[:],
    @ext.ecdsa_secp256r1_sha256,
  )
  let sig = match leaf_key {
    Ec(k) => {
      let raw = k.sign(msg[:])
      let half = raw.length() / 2
      let r = @asn1.integer(raw[0:half].to_owned())
      let s = @asn1.integer(raw[half:].to_owned())
      @asn1.sequence([r, s])
    }
    _ => abort("expected EC key")
  }
  let dc : @tls.DelegatedCredential = {
    valid_time,
    expected_cert_verify_algorithm: @ext.ecdsa_secp256r1_sha256,
    asn1_subject_public_key_info: spki,
    algorithm: @ext.ecdsa_secp256r1_sha256,
    signature: sig,
  }
  let s_cfg = @tls.Server::new(
    [leaf_bytes],
    leaf_key,
    delegated_cred=dc,
    dc_key=dk,
  )
  let c_cfg = @tls.Client::new(
    @x509.Roots::new(certs=[der(root)][:]),
    accept_dc=true,
  )
  let dc_now = leaf.validity.not_before + 100L
  let c = @tls.Conn::client(c_cfg, "a.example", rand=rng(161), now=dc_now)
  let s = @tls.Conn::server(s_cfg, rand=rng(171), now=dc_now)
  shuttle(c, s)
  assert_true(c.is_connected())

  // Expired DC (now far past not_before + 7d) must be rejected.
  let late = leaf.validity.not_before + 900_000L
  let c_exp = @tls.Conn::client(c_cfg, "a.example", rand=rng(181), now=late)
  let s_exp = @tls.Conn::server(s_cfg, rand=rng(191), now=late)
  let expired_err = try {
    shuttle(c_exp, s_exp)
    false
  } catch {
    @alert.Alert(kind=BadCertificate | CertificateExpired, ..) => true
    _ => false
  }
  assert_true(expired_err)
}

///|
test "e2e: ECH accepted and mismatch triggers retry_configs fallback then retry succeeds" {
  let sk_bytes = Bytes::make(32, b'\x44')
  let pk_bytes = @x25519.public(sk_bytes[:])
  let cfg : @ech.EchConfig = {
    config_id: 9,
    kem_id: 0x0020,
    public_key: pk_bytes,
    cipher_suites: [@ech.CipherSuite::hkdf_sha256_aes128()],
    maximum_name_length: 64,
    public_name: "public.example",
    extensions: [],
  }
  let stale : @ech.EchConfig = { ..cfg, config_id: 1, }
  let server_key : @ech.ServerKey = { config: cfg, secret_key: sk_bytes, }
  let s_cfg = @tls.Server::new([der(p256_leaf)], p256(), ech_keys=[server_key])

  // 1) Stale client config -> outer fallback + retry_configs.
  let c_stale_cfg = @tls.Client::new(
    @x509.Roots::new(certs=[der(root)][:]),
    ech_configs=@ech.encode_config_list([stale][:]),
  )
  let cs = @tls.Conn::client(c_stale_cfg, "a.example", rand=rng(201), now~)
  let ss = @tls.Conn::server(s_cfg, rand=rng(211), now~)
  shuttle(cs, ss)
  assert_true(cs.is_connected())
  assert_false(cs.ech_accepted())
  assert_false(ss.ech_accepted())
  guard cs.ech_retry_configs() is Some(retry) else {
    fail("expected retry_configs")
  }

  // 2) Retry with server-supplied retry_configs -> accepted!
  let c_ok_cfg = @tls.Client::new(
    @x509.Roots::new(certs=[der(root)][:]),
    ech_configs=retry,
  )
  let c = @tls.Conn::client(c_ok_cfg, "a.example", rand=rng(221), now~)
  let s = @tls.Conn::server(s_cfg, rand=rng(231), now~)
  shuttle(c, s)
  assert_true(c.is_connected())
  assert_true(c.ech_accepted())
  assert_true(s.ech_accepted())
}
