// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Encode a Certificate body (RFC 8446 §4.4.2): the
/// `certificate_request_context`, then the `certificate_list` — each entry a
/// three-octet-length DER certificate and a two-octet-length extensions block.
///
/// `context` is empty when a server sends its certificate unprompted, which is
/// every case until client certificates land. The DER is carried opaque: what
/// is in a certificate is `mooncred`'s question, not the handshake's.
pub fn certificate(
  certs : ArrayView[Bytes],
  context~ : BytesView = b""[:],
) -> Bytes {
  let list = Buffer()
  for cert in certs {
    @wire.u24(list, cert.length())
    list.write_bytesview(cert)
    @wire.u16(list, 0)
  }
  let body = list.to_bytes()
  let out = Buffer()
  out.write_byte((context.length() & 0xff).to_byte())
  out.write_bytesview(context)
  @wire.u24(out, body.length())
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// Decode a Certificate body into its `certificate_request_context` and the DER certificates,
/// skipping each entry's extensions, or `None` when it does not fit its lengths: an empty
/// certificate is not one (`cert_data<1..2^24-1>`).
pub fn read_certificate(body : BytesView) -> (Bytes, Array[Bytes])? {
  @wire.try_decode(body, r => {
    let context = r.vec(1).rest().to_owned()
    let list = r.vec(3)
    let certs = []
    while !list.is_empty() {
      certs.push(list.vec(3, min=1).rest().to_owned())
      list.vec(2).rest() |> ignore
    }
    (context, certs)
  })
}

///|
/// The server's CertificateVerify context string (RFC 8446 §4.4.3).
pub let server_context : String = "TLS 1.3, server CertificateVerify"

///|
/// The client's CertificateVerify context string (RFC 8446 §4.4.3).
pub let client_context : String = "TLS 1.3, client CertificateVerify"

///|
/// What a CertificateVerify signs (RFC 8446 §4.4.3): 64 octets of `0x20`, the
/// context string, a single `0x00` separator, then the transcript hash through
/// the Certificate message.
///
/// The 64 spaces and the context string are what stop a signature made for one
/// role, or for an earlier version of the protocol, from counting as one made
/// for another.
pub fn signed(context : String, transcript : BytesView) -> Bytes {
  let out = Buffer()
  out.write_bytesview(Bytes::make(64, b'\x20'))
  out.write_bytesview(@utf8.encode(context))
  out.write_byte(0)
  out.write_bytesview(transcript)
  out.to_bytes()
}

///|
/// Encode a CertificateVerify body: the SignatureScheme and the two-octet-
/// length-prefixed signature (RFC 8446 §4.4.3).
///
/// `scheme` is the code the signature was made under, which the verifier reads
/// back to decide what to check it with; it is a parameter because the
/// certificate's key decides it, not this package.
pub fn certificate_verify(signature : BytesView, scheme : Int32) -> Bytes {
  let out = Buffer()
  @wire.u16(out, scheme)
  @wire.u16(out, signature.length())
  out.write_bytesview(signature)
  out.to_bytes()
}

///|
/// Decode a CertificateVerify body into its scheme and signature, or `None` when it does not
/// fit its lengths.
pub fn read_certificate_verify(body : BytesView) -> (Int32, Bytes)? {
  @wire.try_decode(body, r => {
    let scheme = r.u16()
    (scheme, r.vec(2).rest().to_owned())
  })
}

///|
/// A Finished body (RFC 8446 §4.4.4): the `verify_data` and nothing else.
///
/// Computing it is `keys`' job — `@keys.finished` — because it is the key
/// schedule that says what is MACed under what.
pub fn finished(verify_data : BytesView) -> Bytes {
  verify_data.to_owned()
}

///|
/// A CertificateRequest body (RFC 8446 §4.4.2): the context the client's
/// Certificate must echo, and the extensions that say what it may answer with.
///
/// `signature_algorithms` is mandatory in one of these (§4.4.2.2), and a
/// `certificate_authorities` list is a hint about which anchors the server
/// takes. A post-handshake request carries a fresh context of its own.
pub fn certificate_request(
  context : BytesView,
  exts : ArrayView[@ext.Ext],
) -> Bytes {
  let out = Buffer()
  out.write_byte((context.length() & 0xff).to_byte())
  out.write_bytesview(context)
  out.write_bytesview(@ext.encode(exts))
  out.to_bytes()
}

///|
/// Decode a CertificateRequest body into its context and extensions, or `None`
/// when it does not fit its lengths.
pub fn read_certificate_request(body : BytesView) -> (Bytes, Array[@ext.Ext])? {
  @wire.try_decode(body, r => {
    let context = r.vec(1).rest().to_owned()
    let exts = @ext.decode(r.rest())
    (context, exts)
  })
}

// -------------------------------------------------------------- TLS 1.2 ---

///|
/// A TLS 1.2 Certificate body (RFC 5246 §7.4.2): the chain with no context and no extensions.
pub fn certificate12(certs : ArrayView[Bytes]) -> Bytes {
  let list = Buffer()
  for cert in certs {
    @wire.u24(list, cert.length())
    list.write_bytesview(cert)
  }
  let out = Buffer()
  @wire.u24(out, list.length())
  out.write_bytesview(list.to_bytes())
  out.to_bytes()
}

///|
/// A TLS 1.2 Certificate body as DER certificates, or `None` when it does not fit its lengths.
pub fn read_certificate12(body : BytesView) -> Array[Bytes]? {
  let r = @wire.Reader::new(body)
  let certs : Array[Bytes] = []
  try {
    let list = r.vec(3)
    r.end()
    while !list.is_empty() {
      certs.push(list.vec(3, min=1).rest().to_owned())
    }
  } catch {
    _ => return None
  }
  Some(certs)
}

///|
/// A TLS 1.0 or 1.1 CertificateVerify body (RFC 2246 §7.4.8): the signature with no scheme in
/// front of it, because there is no signature_algorithms to name one — the certificate type fixes
/// it.
pub fn certificate_verify_legacy(signature : BytesView) -> Bytes {
  let out = Buffer()
  @wire.u16(out, signature.length())
  out.write_bytesview(signature)
  out.to_bytes()
}

///|
/// The signature such a body carries, or `None` when it does not fit its own length.
pub fn read_certificate_verify_legacy(body : BytesView) -> Bytes? {
  @wire.try_decode(body, r => r.vec(2, min=1).rest().to_owned())
}

// --------------------------------------------------------- certificate status

///|
/// A Certificate body whose leaf entry carries extensions — which is how TLS 1.3 staples an OCSP
/// response to it (RFC 8446 §4.4.2.1).
pub fn certificate_status(
  certs : ArrayView[Bytes],
  status : BytesView,
) -> Bytes {
  let list = Buffer()
  for i, cert in certs {
    @wire.u24(list, cert.length())
    list.write_bytesview(cert)
    if i == 0 {
      let exts : Array[@ext.Ext] = [
        { kind: StatusRequest, data: @ext.certificate_status(status), },
      ]
      list.write_bytesview(@ext.encode(exts[:]))
    } else {
      @wire.u16(list, 0)
    }
  }
  let body = list.to_bytes()
  let out = Buffer()
  out.write_byte(0)
  @wire.u24(out, body.length())
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// A Certificate body's context, its chain, and the extensions of each entry — which is what a
/// client needs to find the OCSP response stapled to the leaf.
pub fn read_certificate_entries(
  body : BytesView,
) -> (Bytes, Array[Bytes], Array[Array[@ext.Ext]])? {
  @wire.try_decode(body, r => {
    let context = r.vec(1).rest().to_owned()
    let list = r.vec(3)
    let certs = []
    let all : Array[Array[@ext.Ext]] = []
    while !list.is_empty() {
      certs.push(list.vec(3, min=1).rest().to_owned())
      let tail = list.vec(2).rest()
      let parsed = if tail.length() == 0 {
        Some([])
      } else {
        @ext.read_block(tail)
      }
      let exts = match parsed {
        Some(exts) => exts
        None => raise @wire.Refused
      }
      all.push(exts)
    }
    (context, certs, all)
  })
}

///|
/// A TLS 1.2 CertificateStatus message body (RFC 6066 §8).
pub fn certificate_status12(response : BytesView) -> Bytes {
  @ext.certificate_status12(response)
}

///|
/// The response a TLS 1.2 CertificateStatus carries.
pub fn read_certificate_status12(body : BytesView) -> Bytes? {
  @ext.read_certificate_status12(body)
}

///|
/// A CompressedCertificate body (RFC 8879 §4): the algorithm, the length the Certificate will have
/// once decompressed, and the compressed octets.
///
/// The uncompressed length is what lets a receiver refuse a decompression bomb before it happens,
/// so it is a promise the sender is held to rather than a hint.
pub fn compressed_certificate(
  algorithm : Int32,
  uncompressed : Int32,
  compressed : BytesView,
) -> Bytes {
  let out = Buffer()
  @wire.u16(out, algorithm)
  @wire.u24(out, uncompressed)
  @wire.u24(out, compressed.length())
  out.write_bytesview(compressed)
  out.to_bytes()
}

///|
/// The algorithm, uncompressed length and compressed octets such a body carries, or `None` when it
/// does not fit its lengths.
pub fn read_compressed_certificate(body : BytesView) -> (Int32, Int32, Bytes)? {
  @wire.try_decode(body, r => {
    let algorithm = r.u16()
    let uncompressed = r.u24()
    (algorithm, uncompressed, r.vec(3, min=1).rest().to_owned())
  })
}
