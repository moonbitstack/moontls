// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "tls 1.3: Conn::exporter derives matching RFC 8446 §7.5 keying material" {
  let s = server_with(p256_leaf, p256())
  let c = client_with()
  let early_fail = try {
    ignore(c.exporter(b"EXPORTER-early"[:], len=32))
    false
  } catch {
    @alert.Alert(kind=InternalError, ..) => true
    _ => false
  }
  assert_true(early_fail)
  shuttle(c, s)
  assert_true(c.is_connected())
  assert_true(s.is_connected())
  let ck1 = c.exporter(b"EXPORTER-test"[:], context=b"ctx-a"[:], len=32)
  let sk1 = s.exporter(b"EXPORTER-test"[:], context=b"ctx-a"[:], len=32)
  assert_eq(ck1.length(), 32)
  assert_eq(ck1, sk1)
  let ck2 = c.exporter(b"EXPORTER-test"[:], context=b"ctx-b"[:], len=32)
  let ck3 = c.exporter(b"EXPORTER-other"[:], context=b"ctx-a"[:], len=32)
  assert_not_eq(ck1, ck2)
  assert_not_eq(ck1, ck3)
  let ck_empty = c.exporter(b"EXPORTER-test"[:], len=16)
  let sk_empty = s.exporter(b"EXPORTER-test"[:], context=b""[:], len=16)
  assert_eq(ck_empty, sk_empty)
}

///|
test "tls 1.2: Conn::exporter follows RFC 5705 with and without context" {
  let s = server12(p256_leaf, p256())
  let c = client12()
  shuttle(c, s)
  assert_true(c.is_connected())
  assert_true(s.is_connected())
  let ck_none = c.exporter(b"EXPORTER-rfc5705"[:], len=32)
  let sk_none = s.exporter(b"EXPORTER-rfc5705"[:], len=32)
  assert_eq(ck_none.length(), 32)
  assert_eq(ck_none, sk_none)
  let ck_ctx = c.exporter(b"EXPORTER-rfc5705"[:], context=b"binding"[:], len=32)
  let sk_ctx = s.exporter(b"EXPORTER-rfc5705"[:], context=b"binding"[:], len=32)
  assert_eq(ck_ctx, sk_ctx)
  assert_not_eq(ck_none, ck_ctx)
  let ck_ctx2 = c.exporter(
    b"EXPORTER-rfc5705"[:],
    context=b"bindinX"[:],
    len=32,
  )
  assert_not_eq(ck_ctx, ck_ctx2)
  // Per RFC 5705 §4, an empty context differs from omitting context because the 2-byte length prefix enters seed.
  let ck_empty_ctx = c.exporter(b"EXPORTER-rfc5705"[:], context=b""[:], len=32)
  assert_not_eq(ck_none, ck_empty_ctx)
  let neg_fail = try {
    ignore(c.exporter(b"EXPORTER-rfc5705"[:], len=-1))
    false
  } catch {
    @alert.Alert(kind=IllegalParameter, ..) => true
    _ => false
  }
  assert_true(neg_fail)
}

///|
test "tls 1.2 RSA: malformed PKCS#1 ClientKeyExchange fails only at Finished (Bleichenbacher defense)" {
  let rsa_suite = @record.Suite12::of(0x009c).unwrap()
  let s = server12(rsa_leaf, key(rsa_key), suites12=[rsa_suite])
  let c = client12(suites12=[rsa_suite])
  // ClientHello -> ServerHello..ServerHelloDone
  s.receive(c.take()[:])
  c.receive(s.take()[:])
  // Intercept client flight: ClientKeyExchange + ChangeCipherSpec + Finished
  let raw_flight = c.take()
  // Locate the first record (Handshake / ClientKeyExchange) and flip a ciphertext byte inside it.
  assert_eq(raw_flight[0], b'\x16')
  let cke_len = (raw_flight[3].to_int() << 8) | raw_flight[4].to_int()
  let cke_end = 5 + cke_len
  let tampered = raw_flight.to_array()
  tampered[cke_end - 1] = tampered[cke_end - 1] ^ b'\xff'
  let tampered_bytes = Bytes::from_array(tampered)
  // Feed ONLY the tampered ClientKeyExchange record first: server must NOT abort with DecryptError!
  s.receive(tampered_bytes[:cke_end])
  assert_false(s.is_closed())
  // Feeding ChangeCipherSpec + Finished fails only at Finished authentication (BadRecordMac / DecryptError).
  let alert_kind = try {
    s.receive(tampered_bytes[cke_end:])
    "none"
  } catch {
    @alert.Alert(kind=BadRecordMac, ..) => "BadRecordMac"
    @alert.Alert(kind=DecryptError, ..) => "DecryptError"
    _ => "other"
  }
  assert_true(alert_kind == "BadRecordMac" || alert_kind == "DecryptError")
}
