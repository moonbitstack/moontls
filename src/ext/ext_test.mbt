// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// The extension codec against the wire encodings RFC 8446 §4.2 and RFC 7301
// §3.1 define, built separately in Python from the RFC's own prose. Every
// expected string below is that construction, not this package's output.

///|
/// The 32-octet x25519 key used throughout: the octets 0..31.
fn key() -> Bytes {
  Bytes::from_array(Array::makei(32, fn(i) { i.to_byte() }))
}

///|
test "the extension type codes are the registry's" {
  let assigned = [
    (@ext.Kind::ServerName, 0x0000),
    (@ext.Kind::SupportedGroups, 0x000a),
    (@ext.Kind::SignatureAlgorithms, 0x000d),
    (@ext.Kind::Alpn, 0x0010),
    (@ext.Kind::SupportedVersions, 0x002b),
    (@ext.Kind::KeyShare, 0x0033),
    (@ext.Kind::QuicTransportParameters, 0x0039),
    (@ext.Kind::EncryptedClientHello, 0xfe0d),
  ]
  for pair in assigned {
    assert_eq(pair.0.code(), pair.1)
    assert_eq(@ext.Kind::of(pair.1), pair.0)
  }
  // An extension with no codec here keeps its number rather than vanishing:
  // §4.2 has a receiver carry one it does not recognise.
  assert_eq(@ext.Kind::of(0xfeff), @ext.Kind::Other(0xfeff))
  assert_eq(@ext.Kind::Other(0xfeff).code(), 0xfeff)
}

///|
test "supported_versions is a one-octet list going out and one version coming back" {
  assert_eq(@base16.encode(@ext.versions([0x0304, 0x0303][:])), "0403040303")
  assert_eq(
    @ext.read_versions(@base16.decode("0403040303")[:]),
    Some([0x0304, 0x0303]),
  )
  // versions<2..254>: an empty list, an odd length or octets after it is not one.
  assert_eq(@ext.read_versions(b"\x00"[:]), None)
  assert_eq(@ext.read_versions(b"\x03\x03\x04\x03"[:]), None)
  assert_eq(@ext.read_versions(b"\x02\x03\x04\x00"[:]), None)
  assert_eq(@base16.encode(@ext.selected_version(@ext.version_13)), "0304")
  assert_eq(@ext.read_selected_version(@base16.decode("0304")[:]), Some(0x0304))
  // A ServerHello's payload is exactly two octets; anything else is not one.
  assert_eq(@ext.read_selected_version(b"\x03"[:]), None)
  assert_eq(@ext.read_selected_version(b"\x03\x04\x00"[:]), None)
}

///|
test "supported_groups and signature_algorithms share the u16-list shape" {
  assert_eq(
    @base16.encode(
      @ext.groups([@ext.x25519, @ext.secp256r1, @ext.secp384r1][:]),
    ),
    "0006001d00170018",
  )
  assert_eq(
    @ext.read_groups(@base16.decode("0006001d00170018")[:]),
    Some([0x001d, 0x0017, 0x0018]),
  )
  assert_eq(
    @base16.encode(
      @ext.schemes([@ext.rsa_pss_rsae_sha256, @ext.ecdsa_secp256r1_sha256][:]),
    ),
    "000408040403",
  )
  assert_eq(
    @ext.read_schemes(@base16.decode("000408040403")[:]),
    Some([0x0804, 0x0403]),
  )
  // A declared length past what is there, an empty list, half a code, or octets after the list
  // is a malformed payload, not a shorter list.
  assert_eq(@ext.read_groups(b"\x00\xff\x00\x1d"[:]), None)
  assert_eq(@ext.read_groups(b""[:]), None)
  assert_eq(@ext.read_groups(b"\x00\x00"[:]), None)
  assert_eq(@ext.read_groups(b"\x00\x03\x00\x1d\x00"[:]), None)
  assert_eq(@ext.read_schemes(b"\x00\x02\x04\x03\x00"[:]), None)
}

///|
test "ALPN names round-trip through RFC 7301's list" {
  let names = [@ext.h3, @ext.h2, @ext.http11]
  assert_eq(
    @base16.encode(@ext.protocols(names[:])),
    "000f02683302683208687474702f312e31",
  )
  assert_eq(
    @ext.read_protocols(@base16.decode("000f02683302683208687474702f312e31")[:]),
    Some(names),
  )
  // A truncated name, an empty name or an empty list is malformed (RFC 7301 §3.1).
  assert_eq(@ext.read_protocols(b""[:]), None)
  assert_eq(@ext.read_protocols(b"\x00\x09\x08http"[:]), None)
  assert_eq(@ext.read_protocols(b"\x00\x01\x00"[:]), None)
  assert_eq(@ext.read_protocols(b"\x00\x00"[:]), None)
}

///|
test "key_share carries one entry from a server and a list from a client" {
  assert_eq(
    @base16.encode(@ext.selected_share(@ext.x25519, key()[:])),
    "001d0020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  )
  guard @ext.read_selected_share(
      @base16.decode(
        "001d0020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
      )[:],
    )
    is Some((group, got)) else {
    fail("a server key_share did not read")
  }
  assert_eq(group, @ext.x25519)
  assert_eq(got, key())
  assert_eq(
    @base16.encode(@ext.shares([(@ext.x25519, key())][:])),
    "0024001d0020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  )
  guard @ext.read_shares(
      @base16.decode(
        "0024001d0020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
      )[:],
    )
    is Some(shares) else {
    fail("a client key_share did not read")
  }
  assert_eq(shares.length(), 1)
  assert_eq(shares[0].0, @ext.x25519)
  assert_eq(shares[0].1, key())
  // An empty list is how a client asks the server to choose (RFC 8446 §4.2.8).
  assert_eq(@ext.read_shares(b"\x00\x00"[:]), Some([]))
  // A partial entry, a missing list length, or a second server entry is malformed rather than
  // guessed at. An empty key reads, and fails later as a key for its group.
  assert_eq(@ext.read_selected_share(b"\x00\x1d\x00\x20\x01"[:]), None)
  assert_eq(@ext.read_shares(b"\x00\x24\x00\x1d\x00\x20\x01"[:]), None)
  assert_eq(
    @ext.read_shares(b"\x00\x04\x00\x1d\x00\x00"[:]),
    Some([(0x001d, b"")]),
  )
  assert_eq(@ext.read_shares(b""[:]), None)
  assert_eq(
    @ext.read_selected_share(b"\x00\x1d\x00\x01\x01\x00\x1d\x00\x01\x01"[:]),
    None,
  )
}

///|
test "an extension block frames every extension in order" {
  let block = [
    @ext.Ext::{
      kind: SupportedVersions,
      data: @ext.versions([0x0304, 0x0303][:]),
    },
    @ext.Ext::{
      kind: SupportedGroups,
      data: @ext.groups([@ext.x25519, @ext.secp256r1, @ext.secp384r1][:]),
    },
    @ext.Ext::{
      kind: Alpn,
      data: @ext.protocols([@ext.h3, @ext.h2, @ext.http11][:]),
    },
    @ext.Ext::{ kind: KeyShare, data: @ext.shares([(@ext.x25519, key())][:]), },
  ]
  assert_eq(
    @base16.encode(@ext.encode(block[:])),
    "0054002b00050403040303000a00080006001d0017001800100011000f02683302683208687474702f312e31003300260024001d0020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  )
  let back = @ext.decode(
    @base16.decode(
      "0054002b00050403040303000a00080006001d0017001800100011000f02683302683208687474702f312e31003300260024001d0020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    )[:],
  )
  assert_eq(back.length(), 4)
  assert_eq(back, block)
}

///|
test "find picks the first extension of a type" {
  let exts = @ext.decode(
    @base16.decode(
      "0054002b00050403040303000a00080006001d0017001800100011000f02683302683208687474702f312e31003300260024001d0020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    )[:],
  )
  guard @ext.find(exts[:], Alpn) is Some(found) else {
    fail("ALPN was in the block")
  }
  assert_eq(
    @ext.read_protocols(found.data[:]),
    Some([@ext.h3, @ext.h2, @ext.http11]),
  )
  assert_eq(@ext.find(exts[:], ServerName), None)
}

///|
/// A length that overruns the block is a refusal, not a short answer: the block
/// is framed, so an overrun means the message is malformed rather than
/// incomplete.
test "decode refuses a block whose lengths do not fit" {
  let refuses = fn(view : BytesView) -> Bool {
    try @ext.decode(view) catch {
      @wire.Refused => true
    } noraise {
      _ => false
    }
  }
  assert_true(refuses(b""[:]))
  assert_true(refuses(b"\x00"[:]))
  // Declares four octets of extensions and carries two.
  assert_true(refuses(b"\x00\x04\x00\x2b"[:]))
  // Declares an extension payload longer than the block.
  assert_true(refuses(b"\x00\x05\x00\x2b\x00\xff\x01"[:]))
  // An empty block is a block.
  assert_eq(@ext.decode(b"\x00\x00"[:]), [])
  // Octets after the block, or one type twice (RFC 8446 §4.2), is not.
  assert_true(refuses(b"\x00\x00\x00"[:]))
  assert_true(refuses(b"\x00\x08\x00\x2b\x00\x00\x00\x2b\x00\x00"[:]))
}

///|
test "server_name carries one host_name" {
  assert_eq(
    @ext.read_server_names(@ext.server_name("a.example")[:]),
    Some(["a.example"]),
  )
  // An empty list or an empty name is malformed; another name type is passed over.
  assert_eq(@ext.read_server_names(b"\x00\x00"[:]), None)
  assert_eq(@ext.read_server_names(b"\x00\x03\x00\x00\x00"[:]), None)
  assert_eq(@ext.read_server_names(b"\x00\x04\x01\x00\x01a"[:]), Some([]))
  assert_eq(
    @ext.read_server_names(b"\x00\x08\x00\x00\x01a\x00\x00\x01b"[:]),
    Some(["a", "b"]),
  )
}

///|
/// quic_transport_parameters has a code and no codec on purpose: the payload is
/// QUIC's and this package carries it without claiming to read it.
test "an extension with no codec here still travels" {
  let blob = b"\x01\x02\x03\x04"
  let block = [@ext.Ext::{ kind: QuicTransportParameters, data: blob, }]
  let wire = @ext.encode(block[:])
  assert_eq(@base16.encode(wire), "00080039000401020304")
  let back = @ext.decode(wire[:])
  assert_eq(back[0].kind, @ext.Kind::QuicTransportParameters)
  assert_eq(back[0].data, blob)
}

///|
test "ext: renegotiation_info may name the client's verify_data alone" {
  // RFC 5746 §3.4: a ClientHello carries the client's half and only that, so a reader that accepts
  // twelve octets is what keeps a renegotiation from any other implementation from being refused
  // with handshake_failure — which is what happened while this only knew the empty and 24-octet
  // shapes.
  let client = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
  assert_eq(
    @ext.read_renegotiation(@ext.renegotiation(client[:], b"")),
    Some((client, b"")),
  )
  let server = b"\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18"
  assert_eq(
    @ext.read_renegotiation(@ext.renegotiation(client[:], server[:])),
    Some((client, server)),
  )
  assert_eq(@ext.read_renegotiation(@ext.no_renegotiation()), Some((b"", b"")))
  // Anything else is a payload that does not fit its own length.
  assert_eq(@ext.read_renegotiation(b"\x05\x01\x02\x03\x04\x05"), None)
}

///|
test "ext: a session ticket is read with or without its inner length" {
  // RFC 5077 §3.2 writes the ticket as `opaque ticket<0..2^16-1>`, and this library emits that
  // form. OpenSSL 3.5 sends the ticket raw, so a reader that only knew the first form read the
  // ticket's own first two octets as a length of zero and turned every resumption into an empty
  // ticket — which the server then answered with a full handshake.
  let ticket = b"\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11"
  assert_eq(
    @ext.read_session_ticket(@ext.session_ticket(ticket[:])),
    Some(ticket),
  )
  assert_eq(@ext.read_session_ticket(ticket[:]), Some(ticket))
  // An empty extension is a client saying it supports tickets, not a ticket.
  assert_eq(@ext.read_session_ticket(b""), Some(b""))
  assert_eq(@ext.read_session_ticket(b"\x00"), Some(b""))
  // A prefix that does describe the rest is taken at its word.
  assert_eq(@ext.read_session_ticket(b"\x00\x02ab"), Some(b"ab"))
}
