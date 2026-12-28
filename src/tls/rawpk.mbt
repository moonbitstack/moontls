// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 7250 Raw Public Keys (client_certificate_type / server_certificate_type)
// for CA-less peer authentication (e.g. moonp2p, IoT).

///|
/// CertificateType code for X.509 certificate chains (RFC 7250 §3).
pub let cert_type_x509 : Int32 = 0

///|
/// CertificateType code for Raw Public Keys (RFC 7250 §3).
pub let cert_type_rpk : Int32 = 2

///|
/// Encode a ClientHello `client_certificate_type` or `server_certificate_type`
/// extension payload: a one-octet length followed by preference-ordered types.
pub fn encode_cert_types(types : ArrayView[Int32]) -> Bytes {
  let out = Buffer()
  out.write_byte((types.length() & 0xff).to_byte())
  for t in types {
    out.write_byte((t & 0xff).to_byte())
  }
  out.to_bytes()
}

///|
/// Decode a ClientHello certificate type list, or `None` if malformed.
pub fn decode_cert_types(view : BytesView) -> Array[Int32]? {
  @wire.try_decode(view, r => {
    let list = r.vec(1, min=1)
    let out : Array[Int32] = []
    while !list.is_empty() {
      out.push(list.u8())
    }
    out
  })
}

///|
/// Encode a server-selected single CertificateType (RFC 7250 §4.2).
pub fn encode_selected_cert_type(kind : Int32) -> Bytes {
  let out = Buffer()
  out.write_byte((kind & 0xff).to_byte())
  out.to_bytes()
}

///|
/// Decode a server-selected single CertificateType.
pub fn decode_selected_cert_type(view : BytesView) -> Int32? {
  guard view.length() == 1 else { return None }
  Some(view[0].to_int())
}

///|
/// Select the first certificate type present in both `offered` and `ours`.
pub fn pick_cert_type(
  offered : ArrayView[Int32],
  ours : ArrayView[Int32],
) -> Int32? {
  offered.iter().find_first(fn(t) { ours.contains(t) })
}

///|
/// Compute the SHA-256 fingerprint of a DER-encoded `SubjectPublicKeyInfo`.
pub fn spki_fingerprint(spki_der : BytesView) -> Bytes {
  @sha2.hash(spki_der)
}

///|
/// Verify a peer's raw `SubjectPublicKeyInfo` against an allowlist of SHA-256
/// fingerprints using constant-time comparison.
pub fn verify_rawpk_pin(
  spki_der : BytesView,
  allowed : ArrayView[Bytes],
) -> Bool {
  let fp = spki_fingerprint(spki_der)
  let mut matched = false
  for pin in allowed {
    if pin.length() == fp.length() && @spec.eq(pin[:], fp[:]) {
      matched = true
    }
  }
  matched
}
