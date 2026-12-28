// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Where a record sits in the stream: which epoch's keys protect it, and which
/// number it has within that epoch (RFC 9147 §4).
///
/// The RFC calls this a RecordNumber and gives both fields 64 bits. Sequence
/// numbers restart at zero on every epoch, so the pair — not the sequence
/// alone — is what names a record; the ACK message carries exactly this.
#derive(Eq, Compare, Debug)
pub(all) struct Number {
  epoch : UInt64
  seq : UInt64
}

///|
pub extend Number with Eq::{equal, not_equal}

///|
pub extend Number with Compare::{compare, lt, le, ge, gt}

///|
pub extend Number with Debug::{to_repr}

///|
/// The DTLSPlaintext header (RFC 9147 §4): type, legacy version, a 16-bit
/// epoch, a 48-bit sequence number and a 16-bit length.
pub let plaintext_header : Int32 = 13

///|
/// `{254, 253}` — DTLS 1.2's version number, which every DTLS 1.3 record after
/// the first ClientHello carries and every receiver ignores (RFC 9147 §4).
pub let legacy_version : Int32 = 0xfefd

///|
/// The largest sequence number a DTLSPlaintext can carry: 2^48 - 1
/// (RFC 9147 §4).
pub let max_plaintext_seq : UInt64 = 0xffff_ffff_ffffUL

// ------------------------------------------------------------------ plaintext

///|
/// Frame `fragment` as a DTLSPlaintext record (RFC 9147 §4).
///
/// Only the records sent before there are keys travel this way: the two Hellos,
/// an alert, and an ACK covering them. Everything after is a
/// [`Cipher::seal`]ed DTLSCiphertext.
pub fn encode(
  kind : @record.Kind,
  number : Number,
  fragment : BytesView,
) -> Bytes raise @alert.Alert {
  if fragment.length() > @record.max_fragment {
    raise @alert.fatal(RecordOverflow)
  }
  if number.seq > max_plaintext_seq {
    raise @alert.fatal(InternalError)
  }
  let out = Buffer()
  out.write_byte((kind.code() & 0xff).to_byte())
  @wire.u16(out, legacy_version)
  @wire.u16(out, (number.epoch & 0xffffUL).to_int())
  for i = 5; i >= 0; i = i - 1 {
    out.write_byte(((number.seq >> (i * 8)) & 0xffUL).to_byte())
  }
  @wire.u16(out, fragment.length())
  out.write_bytesview(fragment)
  out.to_bytes()
}

///|
/// Read one DTLSPlaintext record off the front of `view`: its content type, its
/// record number, its fragment, and how many octets it took.
///
/// `None` means the view does not hold a whole record yet — which over UDP
/// means the datagram was truncated, since RFC 9147 §4.3 makes every record fit
/// one datagram.
pub fn decode(
  view : BytesView,
) -> (@record.Kind, Number, Bytes, Int32)? raise @alert.Alert {
  if view.length() < plaintext_header {
    return None
  }
  guard @record.Kind::of(view[0].to_int()) is Some(kind) else {
    raise @alert.fatal(UnexpectedMessage)
  }
  let epoch = @wire.read_u16(view, 3).to_uint64()
  let mut seq = 0UL
  for i = 5; i < 11; i = i + 1 {
    seq = (seq << 8) | view[i].to_uint64()
  }
  let len = @wire.read_u16(view, 11)
  if len > @record.max_fragment {
    raise @alert.fatal(RecordOverflow)
  }
  let end = plaintext_header + len
  if view.length() < end {
    return None
  }
  Some((kind, { epoch, seq, }, view[plaintext_header:end].to_owned(), end))
}

// ----------------------------------------------------------------- demuxing

///|
/// What the first octet of a datagram says the next record is (RFC 9147 §4.1).
#derive(Eq, Debug)
pub(all) enum Shape {
  /// A DTLSPlaintext record of this content type.
  Plain(@record.Kind)
  /// A DTLSCiphertext record: the leading bits are `001` and the real content
  /// type is inside the protected body.
  Sealed
  /// Not a DTLS 1.3 record. §4.1 says to reject it as if deprotection had
  /// failed — which over UDP means dropping it and keeping the association.
  Foreign
}

///|
pub extend Shape with Eq::{equal, not_equal}

///|
pub extend Shape with Debug::{to_repr}

///|
/// Which of the three a datagram's next record is, from its first octet alone
/// (RFC 9147 §4.1).
///
/// Only alert, handshake and ack may appear unprotected; application data
/// unprotected is DTLS 1.2's shape, not this one's, and is `Foreign` here.
pub fn shape(first : Byte) -> Shape {
  match first.to_int() {
    21 => Plain(Alert)
    22 => Plain(Handshake)
    26 => Plain(Ack)
    other => if (other & 0xe0) == 0x20 { Sealed } else { Foreign }
  }
}

// ------------------------------------------------------------ unified header

///|
/// How much of the unified header a sender chooses to send (RFC 9147 §4).
///
/// Every field here is a knob because the RFC leaves every one of them to the
/// sender: a connection may mix sequence number widths and may omit the length
/// on the last record of a datagram. The preset is the shape a peer on a plain
/// UDP association sends — no connection ID, a 16-bit sequence number so
/// reordering past 256 records still reconstructs, and the length present so
/// more than one record fits a datagram.
#derive(Eq, Debug)
pub(all) struct Shell {
  /// The negotiated connection ID, or empty for none (RFC 9146).
  cid : Bytes
  /// A 16-bit sequence number rather than an 8-bit one.
  wide : Bool
  /// Whether the 16-bit length is written.
  length : Bool
}

///|
pub extend Shell with Eq::{equal, not_equal}

///|
pub extend Shell with Debug::{to_repr}

///|
/// The unified header shape a plain UDP association sends.
pub let shell : Shell = { cid: b"", wide: true, length: true, }

///|
/// A `Shell` by name, so a caller changes one field without restating the rest.
pub fn Shell::new(
  cid~ : Bytes = shell.cid,
  wide~ : Bool = shell.wide,
  length~ : Bool = shell.length,
) -> Shell {
  { cid, wide, length, }
}

///|
/// Write the unified header (RFC 9147 §4), with the sequence number still in
/// the clear — [`Cipher::seal`] encrypts it afterwards, and the header as
/// written here is the AEAD's additional data.
fn header(shape : Shell, number : Number, len : Int32) -> Bytes {
  let mut first = 0x20 | (number.epoch & 0x3UL).to_int()
  if shape.cid.length() > 0 {
    first = first | 0x10
  }
  if shape.wide {
    first = first | 0x08
  }
  if shape.length {
    first = first | 0x04
  }
  let out = Buffer()
  out.write_byte(first.to_byte())
  out.write_bytesview(shape.cid)
  if shape.wide {
    out.write_byte(((number.seq >> 8) & 0xffUL).to_byte())
  }
  out.write_byte((number.seq & 0xffUL).to_byte())
  if shape.length {
    @wire.u16(out, len)
  }
  out.to_bytes()
}

///|
/// How long a unified header is, and where its sequence number starts, given
/// the first octet and the connection ID length the association negotiated.
///
/// `None` means the octet does not begin a DTLSCiphertext.
pub fn measure(first : Byte, cid : Int32) -> (Int32, Int32, Bool)? {
  let bits = first.to_int()
  if (bits & 0xe0) != 0x20 {
    return None
  }
  let cid_len = if (bits & 0x10) != 0 { cid } else { 0 }
  let wide = (bits & 0x08) != 0
  let seq_at = 1 + cid_len
  let seq_len = if wide { 2 } else { 1 }
  let len_len = if (bits & 0x04) != 0 { 2 } else { 0 }
  Some((seq_at + seq_len + len_len, seq_at, wide))
}
