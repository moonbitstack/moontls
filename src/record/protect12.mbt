// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// TLS 1.2's record protection. An AEAD record is the simple one; CBC lives in `cbc12.mbt`.

///|
/// The longest TLSCiphertext fragment TLS 1.2 allows (RFC 5246 §6.2.3).
pub let max_fragment12 : Int32 = 18432

///|
/// How long an AEAD's nonce is on the wire.
let explicit_size : Int32 = 8

///|
/// Read a TLS 1.2 record, whose ciphertext may run past what 1.3 allows.
pub fn decode12(view : BytesView) -> (Record, Int32)? raise @alert.Alert {
  read(view, max_fragment12)
}

///|
/// What a TLS 1.2 cipher does, besides the keys it holds. An AEAD's nonce is either RFC 5288's
/// salt and eight explicit octets (`salted`) or RFC 7905's sequence number over the IV.
priv enum Frame {
  Aead(make~ : (Bytes) -> &@spec.Aead, salted~ : Bool, tag~ : Int32)
  Cbc(
    cipher~ : BlockCipher,
    mac_key~ : Bytes,
    mac~ : Mac,
    etm~ : Bool,
    rand~ : (Int32) -> Bytes,
  )
}

///|
fn gcm_of(cipher : BlockCipher) -> (Bytes) -> &@spec.Aead {
  key => {
    let aead : &@spec.Aead = @gcm.Gcm::new(cipher.block(key[:])) catch {
      _ => abort("moontls: GCM refused a 128-bit block cipher")
    }
    aead
  }
}

///|
fn ccm_of(cipher : BlockCipher, tag : Int32) -> (Bytes) -> &@spec.Aead {
  key => {
    let aead : &@spec.Aead = @ccm.Ccm::new(cipher.block(key[:]), tag~) catch {
      _ => abort("moontls: CCM refused its tag length")
    }
    aead
  }
}

///|
/// Record protection for TLS 1.2 under keys from the key block. `etm` is whether RFC 7366 was
/// agreed, and `rand` is where CBC's per-record IVs come from.
pub fn Cipher::of12(
  suite : Suite12,
  key : BytesView,
  iv : BytesView,
  mac_key~ : BytesView = b""[:],
  etm~ : Bool = false,
  rand~ : (Int32) -> Bytes,
  implicit~ : Bool = false,
  wire~ : Int32 = @wire.legacy_version,
  explicit~ : Bool = true,
) -> Cipher {
  let frame : Frame = match suite.bulk {
    Gcm(cipher) => Aead(make=gcm_of(cipher), salted=true, tag=tag_size)
    Ccm(cipher, tag~) => Aead(make=ccm_of(cipher, tag), salted=true, tag~)
    ChaCha20Poly1305 =>
      Aead(
        make=k => Suite::ChaCha20Poly1305.aead(k),
        salted=false,
        tag=tag_size,
      )
    Cbc(cipher, mac~) =>
      Cbc(cipher~, mac_key=mac_key.to_owned(), mac~, etm~, rand~)
  }
  {
    // The TLS 1.3 suite is unused under a TLS 1.2 frame.
    suite: Aes128Gcm,
    traffic: { key: key.to_owned(), iv: iv.to_owned(), },
    seq: 0UL,
    frame: Some(frame),
    // RFC 2246 §6.2.3.2: TLS 1.0's first record uses the key block's IV and every later one the
    // ciphertext block before it.
    chain: if implicit {
      iv.to_owned()
    } else {
      b""
    },
    implicit,
    wire,
    explicit,
  }
}

///|
/// Whether this cipher frames records the TLS 1.2 way.
pub fn Cipher::is_tls12(self : Cipher) -> Bool {
  self.frame is Some(_)
}

///|
/// The eight octets of a sequence number.
fn seq_octets(seq : UInt64) -> Bytes {
  let out = Buffer()
  for shift = 56; shift >= 0; shift = shift - 8 {
    out.write_byte(((seq >> shift) & 0xffUL).to_byte())
  }
  out.to_bytes()
}

///|
/// What a TLS 1.2 record's AEAD or MAC covers ahead of the data (RFC 5246 §6.2.3): the sequence
/// number, the type, the version and a length.
fn aad12(seq : UInt64, kind : Kind, size : Int32, version : Int32) -> Bytes {
  let out = Buffer()
  out.write_bytesview(seq_octets(seq))
  out.write_byte((kind.code() & 0xff).to_byte())
  @wire.u16(out, version)
  @wire.u16(out, size)
  out.to_bytes()
}

///|
/// The nonce of an AEAD record: for ChaCha20-Poly1305 the sequence number over the IV (RFC 7905),
/// otherwise the salt and the explicit part (RFC 5288 §3).
fn Cipher::nonce12(self : Cipher, explicit : BytesView) -> Bytes {
  match self.frame {
    Some(Aead(salted=false, ..)) => nonce(self.traffic.iv[:], self.seq)
    _ => {
      // Where the eight octets are not on the wire they are still the sequence number: a frame
      // that carries it in its header — DTLS 1.2 — hands the same value to the nonce.
      let tail = if self.explicit { explicit } else { seq_octets(self.seq) }
      let out = Buffer()
      out.write_bytesview(self.traffic.iv)
      out.write_bytesview(tail)
      out.to_bytes()
    }
  }
}

///|
fn Cipher::seal_aead(
  self : Cipher,
  kind : Kind,
  content : BytesView,
  make : (Bytes) -> &@spec.Aead,
  salted : Bool,
) -> Bytes {
  let explicit = if !salted || !self.explicit {
    b""
  } else {
    seq_octets(self.seq)
  }
  let aad = aad12(self.seq, kind, content.length(), self.wire)
  let nonce = self.nonce12(explicit[:])
  let body = make(self.traffic.key).seal(
    nonce=nonce[:],
    plain=content,
    aad=aad[:],
  )
  let out = Buffer()
  out.write_bytesview(explicit)
  out.write_bytesview(body)
  out.to_bytes()
}

///|
fn Cipher::open_aead(
  self : Cipher,
  kind : Kind,
  fragment : Bytes,
  make : (Bytes) -> &@spec.Aead,
  salted : Bool,
  tag : Int32,
) -> Bytes raise @alert.Alert {
  let skip = if !salted || !self.explicit { 0 } else { explicit_size }
  let size = fragment.length() - skip - tag
  if size < 0 {
    raise @alert.fatal(BadRecordMac)
  }
  let aad = aad12(self.seq, kind, size, self.wire)
  let nonce = self.nonce12(fragment[0:skip])
  make(self.traffic.key).open(
    nonce=nonce[:],
    cipher=fragment[skip:],
    aad=aad[:],
  ) catch {
    _ => raise @alert.fatal(BadRecordMac)
  }
}

///|
fn Cipher::seal12(
  self : Cipher,
  frame : Frame,
  kind : Kind,
  content : BytesView,
) -> Bytes raise @alert.Alert {
  let _ = frame
  let body = self.seal_body(kind, content)
  let out = Buffer()
  out.write_byte((kind.code() & 0xff).to_byte())
  @wire.u16(out, self.wire)
  @wire.u16(out, body.length())
  out.write_bytesview(body)
  out.to_bytes()
}

///|
/// Seal one record's payload and advance to the next sequence number: everything a TLS 1.2 record
/// covers, without the five-octet header, which is what a frame that is not TLS 1.2's — a DTLS 1.2
/// datagram, whose header carries an epoch — writes for itself.
pub fn Cipher::seal_body(
  self : Cipher,
  kind : Kind,
  content : BytesView,
) -> Bytes raise @alert.Alert {
  if content.length() > max_fragment {
    raise @alert.fatal(RecordOverflow)
  }
  guard self.frame is Some(frame) else { raise @alert.fatal(InternalError) }
  let body = match frame {
    Aead(make~, salted~, ..) => self.seal_aead(kind, content, make, salted)
    Cbc(cipher~, mac_key~, mac~, etm~, rand~) =>
      self.seal_cbc(kind, content, cipher, mac_key, mac, etm, rand)
  }
  self.seq = self.seq + 1UL
  body
}

///|
fn Cipher::open12(
  self : Cipher,
  frame : Frame,
  record : BytesView,
) -> (Kind, Bytes) raise @alert.Alert {
  guard read(record, max_fragment12) is Some((rec, _)) else {
    raise @alert.fatal(DecodeError)
  }
  let _ = frame
  let plain = self.open_body(rec.kind, rec.fragment)
  (rec.kind, plain)
}

///|
/// Open one record's payload and advance to the next sequence number, for a frame that reads its
/// own header.
pub fn Cipher::open_body(
  self : Cipher,
  kind : Kind,
  fragment : Bytes,
) -> Bytes raise @alert.Alert {
  guard self.frame is Some(frame) else { raise @alert.fatal(InternalError) }
  let plain = match frame {
    Aead(make~, salted~, tag~) =>
      self.open_aead(kind, fragment, make, salted, tag)
    Cbc(cipher~, mac_key~, mac~, etm=false, ..) =>
      self.open_cbc(kind, fragment, cipher, mac_key, mac)
    Cbc(cipher~, mac_key~, mac~, etm=true, ..) =>
      self.open_etm(kind, fragment, cipher, mac_key, mac)
  }
  self.seq = self.seq + 1UL
  if plain.length() > max_fragment {
    raise @alert.fatal(RecordOverflow)
  }
  plain
}

///|
/// Continue the sequence at `seq`. DTLS 1.2 numbers a record with an epoch and a sequence number
/// inside one epoch, which is exactly the eight octets a TLS 1.2 record puts in its associated
/// data: an epoch-shifted value is what makes one cipher serve a datagram header.
pub fn Cipher::seek(self : Cipher, seq : UInt64) -> Unit {
  self.seq = seq
}
