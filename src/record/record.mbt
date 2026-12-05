// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// What a record carries (RFC 8446 §5).
///
/// `Other` keeps a content type the RFC does not define rather than losing it,
/// but the parser refuses one: an unknown type is an `UnexpectedMessage`, not
/// something to skip past.
#derive(Eq, Debug)
pub(all) enum Kind {
  /// TLS 1.3 has no change_cipher_spec message. The record survives only so
  /// middleboxes watching for a TLS 1.2 handshake see one.
  ChangeCipherSpec
  /// An alert (RFC 8446 §6).
  Alert
  /// A handshake message (RFC 8446 §4).
  Handshake
  /// Application data — and the outer `opaque_type` of every TLSCiphertext,
  /// whatever the real type sealed inside turns out to be.
  ApplicationData
  /// An ACK (RFC 9147 §7). DTLS only — the TLS record parser here refuses it,
  /// because a reliable transport has nothing to acknowledge. It is in this
  /// enum rather than a second one because the ContentType registry is one
  /// registry, and `moontls/dtls` reads and writes these same records.
  Ack
  /// A content type RFC 8446 §5 does not define.
  Other(Int32)
}

///|
pub extend Kind with Eq::{equal, not_equal}

///|
pub extend Kind with Debug::{to_repr}

///|
/// The octet this content type goes on the wire as.
pub fn Kind::code(self : Kind) -> Int32 {
  match self {
    ChangeCipherSpec => 20
    Alert => 21
    Handshake => 22
    ApplicationData => 23
    Ack => 26
    Other(code) => code
  }
}

///|
/// The content type an octet names, or `None` for one RFC 8446 §5 does not
/// define — which the record parser turns into an alert rather than tolerating.
pub fn Kind::of(code : Int32) -> Kind? {
  match code {
    20 => Some(ChangeCipherSpec)
    21 => Some(Alert)
    22 => Some(Handshake)
    23 => Some(ApplicationData)
    26 => Some(Ack)
    _ => None
  }
}

///|
/// The largest TLSPlaintext fragment (RFC 8446 §5.1): 2^14 octets.
///
/// The RFC fixes it, so it is a constant and not a parameter: a record past it
/// is not a record.
pub let max_fragment : Int32 = 16384

///|
/// The largest TLSCiphertext encrypted_record (RFC 8446 §5.2): 2^14 + 256 — the
/// fragment limit plus the room the inner content type, the padding and the
/// AEAD tag need.
pub let max_encrypted : Int32 = 16640

///|
/// The record header: content type, legacy_record_version, and a 16-bit length.
pub let header : Int32 = 5

///|
/// One record's content type and fragment (RFC 8446 §5.1).
///
/// For a TLSCiphertext the `kind` is the outer `ApplicationData` and the
/// `fragment` is still sealed.
#derive(Eq, Debug)
pub(all) struct Record {
  kind : Kind
  fragment : Bytes
}

///|
pub extend Record with Eq::{equal, not_equal}

///|
pub extend Record with Debug::{to_repr}

///|
/// Frame `fragment` as a TLSPlaintext record (RFC 8446 §5.1).
///
/// `legacy_record_version` is `0x0303` whatever the negotiated version is; a
/// receiver ignores it.
pub fn encode(
  kind : Kind,
  fragment : BytesView,
  version~ : Int32 = @wire.legacy_version,
) -> Bytes raise @alert.Alert {
  if fragment.length() > max_fragment {
    raise @alert.fatal(RecordOverflow)
  }
  let out = Buffer()
  out.write_byte((kind.code() & 0xff).to_byte())
  @wire.u16(out, version)
  @wire.u16(out, fragment.length())
  out.write_bytesview(fragment)
  out.to_bytes()
}

///|
/// Read one record off the front of `view`, capping the fragment at `limit`.
///
/// `None` means the view does not hold a whole record yet. The length is
/// checked before the wait, so an oversized record fails immediately rather
/// than waiting forever for octets that may never come.
fn read(view : BytesView, limit : Int32) -> (Record, Int32)? raise @alert.Alert {
  if view.length() < header {
    return None
  }
  guard Kind::of(view[0].to_int()) is Some(kind) && kind != Ack else {
    raise @alert.fatal(UnexpectedMessage)
  }
  let len = @wire.read_u16(view, 3)
  if len > limit {
    raise @alert.fatal(RecordOverflow)
  }
  // §5.1: only application_data may be sent zero-length, as a traffic-analysis
  // countermeasure. An empty handshake or alert record is a framing error.
  if len == 0 && kind != ApplicationData {
    raise @alert.fatal(UnexpectedMessage)
  }
  let end = header + len
  if view.length() < end {
    return None
  }
  Some(({ kind, fragment: view[header:end].to_owned(), }, end))
}

///|
/// Read one TLSPlaintext record (RFC 8446 §5.1) and how many octets it
/// consumed, or `None` while the view is short of a whole record.
pub fn decode(view : BytesView) -> (Record, Int32)? raise @alert.Alert {
  read(view, max_fragment)
}

///|
/// Read one TLSCiphertext record (RFC 8446 §5.2) and how many octets it
/// consumed.
///
/// The fragment is the still-sealed encrypted_record, so the ceiling is the
/// larger §5.2 one.
pub fn decode_encrypted(
  view : BytesView,
) -> (Record, Int32)? raise @alert.Alert {
  read(view, max_encrypted)
}

///|
/// A TLSInnerPlaintext (RFC 8446 §5.2): the content, then the content type the
/// outer header is hiding, then `padding` zero octets.
///
/// The padding is §5.4's length-hiding knob — a record's length leaks how much
/// was said, and zero octets after the type cost only bandwidth.
pub fn inner(kind : Kind, content : BytesView, padding~ : Int32 = 0) -> Bytes {
  let out = Buffer()
  out.write_bytesview(content)
  out.write_byte((kind.code() & 0xff).to_byte())
  for _i = 0; _i < padding; _i = _i + 1 {
    out.write_byte(b'\x00')
  }
  out.to_bytes()
}

///|
/// Split a TLSInnerPlaintext back into its content type and content
/// (RFC 8446 §5.2).
///
/// Scan back over the zero padding to the last non-zero octet, which is the
/// type. An inner plaintext of nothing but zeros names no type at all, which
/// §5.2 makes an `UnexpectedMessage` rather than an empty record.
pub fn unpad(plaintext : BytesView) -> (Kind, Bytes) raise @alert.Alert {
  let mut i = plaintext.length() - 1
  while i >= 0 && plaintext[i] == b'\x00' {
    i = i - 1
  }
  if i < 0 {
    raise @alert.fatal(UnexpectedMessage)
  }
  guard Kind::of(plaintext[i].to_int()) is Some(kind) else {
    raise @alert.fatal(UnexpectedMessage)
  }
  (kind, plaintext[0:i].to_owned())
}

///|
/// The AEAD key and IV one direction protects its records with
/// (RFC 8446 §7.3), at `TLS_AES_128_GCM_SHA256`'s lengths.
#derive(Eq, Debug)
pub(all) struct Traffic {
  key : Bytes
  iv : Bytes
}

///|
pub extend Traffic with Eq::{equal, not_equal}

///|
pub extend Traffic with Debug::{to_repr}

///|
/// The key length `TLS_AES_128_GCM_SHA256` fixes: AES-128.
pub let key_size : Int32 = 16

///|
/// The IV length AEAD_AES_128_GCM fixes (RFC 5116 §5.1).
pub let iv_size : Int32 = 12

///|
/// The longest AEAD tag a TLS 1.3 suite has, 16 octets; `Suite::tag_size` is a suite's own.
pub let tag_size : Int32 = 16

///|
/// Derive a direction's record-protection key and IV from its traffic secret
/// (RFC 8446 §7.3).
///
/// QUIC expands the same secret under `"quic key"`/`"quic iv"` and adds a
/// header-protection key (RFC 9001 §5.1); over TCP the labels are bare and
/// there is no header to protect.
pub fn traffic(
  secret : BytesView,
  digest~ : @keys.Digest = @keys.digest,
  prefix~ : BytesView = @keys.prefix[:],
  len~ : Int32 = key_size,
) -> Traffic {
  {
    key: @keys.expand_label(secret, b"key", b"", len~, digest~, prefix~),
    iv: @keys.expand_label(secret, b"iv", b"", len=iv_size, digest~, prefix~),
  }
}

///|
/// The per-record AEAD nonce (RFC 8446 §5.3): the 64-bit sequence number, big-
/// endian and left-padded with zeros to the IV's length, XORed with the static
/// write IV.
///
/// The IV never changes, so the sequence number alone is what keeps two records
/// under one key from ever sharing a nonce.
pub fn nonce(iv : BytesView, seq : UInt64) -> Bytes {
  let out = Buffer()
  for i = 0; i < iv.length(); i = i + 1 {
    let from_end = iv.length() - 1 - i
    let s = if from_end < 8 {
      (seq >> (from_end * 8)).to_byte().to_int()
    } else {
      0
    }
    out.write_byte((iv[i].to_int() ^ s).to_byte())
  }
  out.to_bytes()
}

///|
/// A TLS 1.3 cipher suite (RFC 8446 §B.4): the AEAD and the hash, which fix the key length.
#derive(Eq, Debug)
pub(all) enum Suite {
  Aes128Gcm
  Aes256Gcm
  ChaCha20Poly1305
  /// AES-128 in CCM with a 16-octet tag.
  Aes128Ccm
  /// AES-128 in CCM with an 8-octet tag, for links where eight octets a record count (RFC 6655).
  Aes128Ccm8
}

///|
/// The suite's code on the wire.
pub fn Suite::code(self : Suite) -> Int32 {
  match self {
    Aes128Gcm => 0x1301
    Aes256Gcm => 0x1302
    ChaCha20Poly1305 => 0x1303
    Aes128Ccm => 0x1304
    Aes128Ccm8 => 0x1305
  }
}

///|
/// The suite a code names, `None` for one this library does not implement.
pub fn Suite::of(code : Int32) -> Suite? {
  match code {
    0x1301 => Some(Aes128Gcm)
    0x1302 => Some(Aes256Gcm)
    0x1303 => Some(ChaCha20Poly1305)
    0x1304 => Some(Aes128Ccm)
    0x1305 => Some(Aes128Ccm8)
    _ => None
  }
}

///|
/// The hash the suite's key schedule runs.
pub fn Suite::digest(self : Suite) -> @keys.Digest {
  match self {
    Aes256Gcm => Sha384
    Aes128Gcm | ChaCha20Poly1305 | Aes128Ccm | Aes128Ccm8 => Sha256
  }
}

///|
/// The AEAD key length.
pub fn Suite::key_size(self : Suite) -> Int32 {
  match self {
    Aes128Gcm | Aes128Ccm | Aes128Ccm8 => 16
    Aes256Gcm | ChaCha20Poly1305 => 32
  }
}

///|
/// The AEAD tag length.
pub fn Suite::tag_size(self : Suite) -> Int32 {
  match self {
    Aes128Ccm8 => 8
    _ => 16
  }
}

///|
/// The suite's AEAD over `key`. Aborts on a key of the wrong length: every key reaching it came
/// from [`traffic`] at the suite's length.
pub fn Suite::aead(self : Suite, key : Bytes) -> &@spec.Aead {
  match self {
    Aes128Gcm | Aes256Gcm => {
      let block = @aes.Cipher::new(key[:]) catch {
        _ => abort("moontls: AES refused a key of the suite's length")
      }
      let aead : &@spec.Aead = @gcm.Gcm::new(block) catch {
        _ => abort("moontls: GCM refused its block cipher")
      }
      aead
    }
    ChaCha20Poly1305 => {
      let aead : &@spec.Aead = @chachapoly.ChaChaPoly::new(key[:]) catch {
        _ => abort("moontls: ChaCha20-Poly1305 refused a 32-octet key")
      }
      aead
    }
    Aes128Ccm | Aes128Ccm8 => {
      let block = @aes.Cipher::new(key[:]) catch {
        _ => abort("moontls: AES refused a key of the suite's length")
      }
      let aead : &@spec.Aead = @ccm.Ccm::new(block, tag=self.tag_size()) catch {
        _ => abort("moontls: CCM refused its block cipher")
      }
      aead
    }
  }
}

///|
/// One direction's record protection: its suite, traffic keys, and the sequence number that keeps
/// their nonces apart. RFC 8446 §5.3 restarts the sequence at zero on every key change.
pub struct Cipher {
  suite : Suite
  mut traffic : Traffic
  mut seq : UInt64
  // TLS 1.2's framing, which `protect12.mbt` holds.
  priv frame : Frame?
  /// TLS 1.0's CBC chaining value: the last ciphertext block, which is the next record's IV and is
  /// not sent (RFC 2246 §6.2.3.2). Empty for every version that writes its IV out.
  priv mut chain : Bytes
  priv implicit : Bool
  /// The version a TLS 1.2 record header carries: the negotiated one, which for 1.0 and 1.1 is not
  /// the 0x0303 TLS 1.3 freezes.
  priv wire : Int32
  /// Whether an AEAD's eight-octet nonce travels on the wire ahead of the ciphertext (RFC 5288).
  /// DTLS 1.2 derives it from the epoch and sequence number instead, which the record header
  /// already carries.
  priv explicit : Bool
}

///|
fn traffic_of(suite : Suite, secret : BytesView) -> Traffic {
  traffic(secret, digest=suite.digest(), len=suite.key_size())
}

///|
/// Record protection under the traffic `secret`, starting at sequence zero.
pub fn Cipher::new(secret : BytesView, suite~ : Suite = Aes128Gcm) -> Cipher {
  {
    suite,
    traffic: traffic_of(suite, secret),
    seq: 0UL,
    frame: None,
    chain: b"",
    implicit: false,
    wire: @wire.legacy_version,
    explicit: true,
  }
}

///|
/// Install a new traffic secret and restart the sequence number at zero (RFC 8446 §5.3).
pub fn Cipher::rekey(self : Cipher, secret : BytesView) -> Unit {
  self.traffic = traffic_of(self.suite, secret)
  self.seq = 0UL
}

///|
/// The traffic keys in force.
pub fn Cipher::traffic(self : Cipher) -> Traffic {
  self.traffic
}

///|
/// The sequence number the next record will use.
pub fn Cipher::seq(self : Cipher) -> UInt64 {
  self.seq
}

///|
/// The nonce the next record will be sealed or opened under (RFC 8446 §5.3).
pub fn Cipher::nonce(self : Cipher) -> Bytes {
  nonce(self.traffic.iv[:], self.seq)
}

///|
/// The five header octets of a TLSCiphertext whose encrypted_record is `len`
/// long.
///
/// They are also the AEAD's additional data (RFC 8446 §5.2), which is why the
/// length has to be settled before the seal rather than measured after it.
fn ciphertext_header(len : Int32) -> Bytes {
  let out = Buffer()
  out.write_byte((Kind::ApplicationData.code() & 0xff).to_byte())
  @wire.u16(out, @wire.legacy_version)
  @wire.u16(out, len)
  out.to_bytes()
}

///|
/// Seal `content` as a TLSCiphertext record (RFC 8446 §5.2) with `padding` zero
/// octets after the inner content type, and advance the sequence number.
pub fn Cipher::seal(
  self : Cipher,
  kind : Kind,
  content : BytesView,
  padding~ : Int32 = 0,
) -> Bytes raise @alert.Alert {
  if self.frame is Some(frame) {
    return self.seal12(frame, kind, content)
  }
  if content.length() > max_fragment {
    raise @alert.fatal(RecordOverflow)
  }
  let plaintext = inner(kind, content, padding~)
  let len = plaintext.length() + self.suite.tag_size()
  if len > max_encrypted {
    raise @alert.fatal(RecordOverflow)
  }
  let aad = ciphertext_header(len)
  let body = self.suite
    .aead(self.traffic.key)
    .seal(nonce=self.nonce()[:], plain=plaintext[:], aad=aad[:])
  self.seq = self.seq + 1UL
  let out = Buffer()
  out.write_bytesview(aad)
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// Open one whole TLSCiphertext record — header included, since RFC 8446 §5.2
/// makes that header the AEAD's additional data — into the content type and
/// content sealed inside, advancing the sequence number.
///
/// A tag that does not verify is a `BadRecordMac` and the sequence does not
/// move, because §5.2 ends the connection there.
pub fn Cipher::open(
  self : Cipher,
  record : BytesView,
) -> (Kind, Bytes) raise @alert.Alert {
  if self.frame is Some(frame) {
    return self.open12(frame, record)
  }
  guard read(record, max_encrypted) is Some((rec, _)) else {
    raise @alert.fatal(DecodeError)
  }
  let aad = record[0:header].to_owned()
  let plaintext = self.suite
    .aead(self.traffic.key)
    .open(nonce=self.nonce()[:], cipher=rec.fragment[:], aad=aad[:]) catch {
      _ => raise @alert.fatal(BadRecordMac)
    }
  self.seq = self.seq + 1UL
  // §5.4: padding does not stretch the limit; the whole TLSInnerPlaintext is at most 2^14 + 1.
  if plaintext.length() > max_fragment + 1 {
    raise @alert.fatal(RecordOverflow)
  }
  unpad(plaintext[:])
}

///|
pub extend Suite with Eq::{equal, not_equal}

///|
pub extend Suite with Debug::{to_repr}
