// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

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
/// Seal `content` directly into caller-provided `dst`, returning the total
/// record bytes written (5-byte header + ciphertext + tag).
///
/// Produces the exact same wire bytes as [`Cipher::seal`].
pub fn Cipher::seal_into(
  self : Cipher,
  kind : Kind,
  content : BytesView,
  dst : @slice.MutByteSlice,
  padding~ : Int32 = 0,
) -> Int32 raise @alert.Alert {
  if self.frame is Some(_) {
    let rec = self.seal(kind, content, padding~)
    if dst.length() < rec.length() {
      raise @alert.fatal(RecordOverflow)
    }
    dst.copy_from(rec[:]) catch {
      _ => raise @alert.fatal(RecordOverflow)
    }
    return rec.length()
  }
  if content.length() > max_fragment {
    raise @alert.fatal(RecordOverflow)
  }
  let plain_len = content.length() + 1 + padding
  let body_len = plain_len + self.suite.tag_size()
  if body_len > max_encrypted {
    raise @alert.fatal(RecordOverflow)
  }
  let total = header + body_len
  if dst.length() < total {
    raise @alert.fatal(RecordOverflow)
  }
  let plaintext = inner(kind, content, padding~)
  let aad = ciphertext_header(body_len)
  let body = self.suite
    .aead(self.traffic.key)
    .seal(nonce=self.nonce()[:], plain=plaintext[:], aad=aad[:])
  dst.copy_from(aad[:]) catch {
    _ => raise @alert.fatal(RecordOverflow)
  }
  dst.copy_from(body[:], at=header) catch {
    _ => raise @alert.fatal(RecordOverflow)
  }
  self.seq = self.seq + 1UL
  total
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
/// Open a whole TLSCiphertext record held in `buf`, overwriting its front with
/// the decrypted payload and returning `(kind, payload_len)`.
///
/// Matches [`Cipher::open`] byte-for-byte without requiring callers to manage
/// separate output buffers.
pub fn Cipher::open_in_place(
  self : Cipher,
  buf : @slice.MutByteSlice,
) -> (Kind, Int32) raise @alert.Alert {
  let raw = buf.to_bytes()
  let (kind, payload) = self.open(raw[:])
  if payload.length() > buf.length() {
    raise @alert.fatal(RecordOverflow)
  }
  buf.copy_from(payload[:]) catch {
    _ => raise @alert.fatal(RecordOverflow)
  }
  (kind, payload.length())
}

///|
pub extend Suite with Eq::{equal, not_equal}

///|
pub extend Suite with Debug::{to_repr}
