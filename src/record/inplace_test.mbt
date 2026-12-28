// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "seal_into and open_in_place match allocating paths" {
  let secret = Bytes::make(32, b'\x42')
  let suites : Array[@record.Suite] = [Aes128Gcm, Aes256Gcm, ChaCha20Poly1305]
  for suite in suites {
    let payload = b"zero-copy record layer round-trip payload"
    let s1 = @record.Cipher::new(secret[:], suite~)
    let s2 = @record.Cipher::new(secret[:], suite~)
    let expected = s1.seal(ApplicationData, payload[:], padding=5)
    let out = @slice.MutByteSlice::alloc(expected.length())
    let written = s2.seal_into(ApplicationData, payload[:], out, padding=5)
    assert_eq(written, expected.length())
    assert_eq(out.to_bytes(), expected)
    assert_eq(s2.seq(), s1.seq())

    let o1 = @record.Cipher::new(secret[:], suite~)
    let o2 = @record.Cipher::new(secret[:], suite~)
    let (k1, p1) = o1.open(expected[:])
    let work = @slice.MutByteSlice::from_bytes(expected[:])
    let (k2, n2) = o2.open_in_place(work)
    assert_eq(k1, k2)
    assert_eq(n2, p1.length())
    assert_eq(work[0:n2].to_bytes(), p1)
  }
}

///|
test "seal_into rejects undersized destination" {
  let secret = Bytes::make(32, b'\x11')
  let c = @record.Cipher::new(secret[:], suite=Aes128Gcm)
  let tiny = @slice.MutByteSlice::alloc(8)
  let failed = try {
    let _ = c.seal_into(ApplicationData, b"hello world"[:], tiny)
    false
  } catch {
    @alert.Alert(kind=RecordOverflow, ..) => true
    _ => false
  }
  assert_true(failed)
}
