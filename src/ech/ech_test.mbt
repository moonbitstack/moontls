// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "ech config list round-trip and retry_configs" {
  let cfg : @ech.EchConfig = {
    config_id: 7,
    kem_id: 0x0020,
    public_key: Bytes::make(32, b'\xaa'),
    cipher_suites: [@ech.CipherSuite::hkdf_sha256_aes128()],
    maximum_name_length: 64,
    public_name: "public.example",
    extensions: [],
  }
  let encoded = @ech.encode_config_list([cfg])
  let decoded = @ech.decode_config_list(encoded[:])
  assert_eq(decoded, Some([cfg]))

  let ext = @ech.retry_configs_ext([cfg])
  assert_eq(ext.kind, @ext.Kind::EncryptedClientHello)
  assert_eq(@ech.extract_retry_configs(ext.data[:]), Some([cfg]))
}

///|
test "ech hpke seal and open round-trip with accept_confirmation" {
  let server_sk = Bytes::make(32, b'\x33')
  let server_pk = @x25519.public(server_sk[:])
  let eph_sk = Bytes::make(32, b'\x55')
  let cfg : @ech.EchConfig = {
    config_id: 1,
    kem_id: 0x0020,
    public_key: server_pk,
    cipher_suites: [@ech.CipherSuite::hkdf_sha256_aes128()],
    maximum_name_length: 64,
    public_name: "cover.example",
    extensions: [],
  }
  let aad = b"client-hello-outer-aad"
  let inner = b"client-hello-inner-secret-sni"
  let outer = @ech.encrypt_inner(cfg, eph_sk[:], aad[:], inner[:])
  let wire = outer.encode_outer()
  assert_eq(@ech.decode_outer_payload(wire[:]), Some(outer))

  let opened = @ech.decrypt_inner(cfg, server_sk[:], outer, aad[:])
  assert_eq(opened, Some(inner))

  // Wrong config_id falls back gracefully to None.
  let wrong : @ech.EchConfig = { ..cfg, config_id: 2, }
  assert_eq(@ech.decrypt_inner(wrong, server_sk[:], outer, aad[:]), None)

  // Tampered payload fails decryption gracefully.
  let bad_payload = outer.payload.to_array()
  bad_payload[0] = (bad_payload[0].to_int() ^ 0xff).to_byte()
  let tampered : @ech.EchPayload = {
    ..outer,
    payload: Bytes::from_array(bad_payload),
  }
  assert_eq(@ech.decrypt_inner(cfg, server_sk[:], tampered, aad[:]), None)

  // accept_confirmation verification.
  let client_random = Bytes::make(32, b'\x12')
  let th = Bytes::make(32, b'\x34')
  let conf = @ech.accept_confirmation(client_random[:], th[:])
  assert_eq(conf.length(), 8)
  let stamped = @ech.apply_accept_confirmation(
    Bytes::make(32, b'\x00')[:],
    conf[:],
  )
  assert_true(@ech.verify_accept_confirmation(stamped[:], conf[:]))
  assert_false(
    @ech.verify_accept_confirmation(stamped[:], Bytes::make(8, b'\xff')[:]),
  )
}

///|
test "ech grease payload shape" {
  let g = @ech.grease_ech(n => Bytes::make(n, b'\x7a'), payload_len=128)
  assert_eq(g.enc.length(), 32)
  assert_eq(g.payload.length(), 128)
  assert_true(@ech.decode_outer_payload(g.encode_outer()[:]) is Some(_))
}
