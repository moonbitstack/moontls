// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// TLS 1.2 CBC record protection. `open_cbc` does the same work whatever is wrong with the record:
// padding and MAC are checked together, and the hash runs the same number of blocks for any
// padding length (Lucky Thirteen countermeasure). RFC 7366's encrypt-then-MAC avoids that path.

///|
/// The padding that brings `size` octets up to a whole number of blocks, its length octet included
/// (RFC 5246 §6.2.3.2).
fn padding(size : Int32, block : Int32) -> Bytes {
  let n = block - size % block
  Bytes::make(n, (n - 1).to_byte())
}

///|
fn cbc(cipher : BlockCipher, key : Bytes, iv : BytesView) -> @mode.Cbc {
  @mode.Cbc::new(cipher.block(key[:]), iv) catch {
    _ => abort("moontls: CBC refused an IV of the block's length")
  }
}

///|
fn Cipher::seal_cbc(
  self : Cipher,
  kind : Kind,
  content : BytesView,
  cipher : BlockCipher,
  mac_key : Bytes,
  mac : Mac,
  etm : Bool,
  rand : (Int32) -> Bytes,
) -> Bytes {
  let block = cipher.block_size()
  let iv = if self.implicit { self.chain } else { rand(block) }
  let out = Buffer()
  if !self.implicit {
    out.write_bytesview(iv)
  }
  if etm {
    let plain = Buffer()
    plain.write_bytesview(content)
    plain.write_bytesview(padding(content.length(), block))
    let body = cbc(cipher, self.traffic.key, iv[:]).encrypt(plain.to_bytes()[:])
    out.write_bytesview(body)
    let signed = Buffer()
    let covered = if self.implicit {
      body.length()
    } else {
      iv.length() + body.length()
    }
    signed.write_bytesview(aad12(self.seq, kind, covered, self.wire))
    if !self.implicit {
      signed.write_bytesview(iv)
    }
    signed.write_bytesview(body)
    out.write_bytesview(
      @hmac.mac(mac_key[:], signed.to_bytes()[:], mac.hasher()),
    )
    self.chained(body, block)
    return out.to_bytes()
  }
  let signed = Buffer()
  signed.write_bytesview(aad12(self.seq, kind, content.length(), self.wire))
  signed.write_bytesview(content)
  let tag = @hmac.mac(mac_key[:], signed.to_bytes()[:], mac.hasher())
  let plain = Buffer()
  plain.write_bytesview(content)
  plain.write_bytesview(tag)
  plain.write_bytesview(padding(content.length() + tag.length(), block))
  let body = cbc(cipher, self.traffic.key, iv[:]).encrypt(plain.to_bytes()[:])
  out.write_bytesview(body)
  self.chained(body, block)
  out.to_bytes()
}

///|
/// Remember the last ciphertext block as the next record's IV, which is the only place TLS 1.0
/// keeps an IV — a receiver reconstructs it from the ciphertext the same way.
fn Cipher::chained(
  self : Cipher,
  ciphertext : BytesView,
  block : Int32,
) -> Unit {
  if self.implicit && ciphertext.length() >= block {
    self.chain = ciphertext[ciphertext.length() - block:].to_owned()
  }
}

///|
/// Run `blocks` compression blocks through a hash and throw the result away.
fn burn(mac : Mac, blocks : Int32) -> Unit {
  guard blocks > 0 else { return }
  let h = mac.hasher()()
  h.write(Bytes::make(blocks * h.block(), b'\x36')[:])
  h.finish() |> ignore
}

///|
/// How many compression blocks hashing `size` octets takes, the length encoding included.
fn blocks_of(size : Int32, block : Int32) -> Int32 {
  let tail = if block == 128 { 17 } else { 9 }
  (size + tail + block - 1) / block
}

///|
/// A CBC record, MAC-then-encrypt. Every way of being wrong ends in the same `bad_record_mac` after
/// the same work.
fn Cipher::open_cbc(
  self : Cipher,
  kind : Kind,
  fragment : Bytes,
  cipher : BlockCipher,
  mac_key : Bytes,
  mac : Mac,
) -> Bytes raise @alert.Alert {
  let size = mac.size()
  let block = cipher.block_size()
  let skip = if self.implicit { 0 } else { block }
  let body = fragment.length() - skip
  if body < block || body % block != 0 || body < size + 1 {
    raise @alert.fatal(BadRecordMac)
  }
  let iv = if self.implicit { self.chain } else { fragment[0:block].to_owned() }
  self.chained(fragment, block)
  let plain = cbc(cipher, self.traffic.key, iv).decrypt(fragment[skip:])
  let last = plain[body - 1].to_int()
  // Every candidate padding octet is looked at whatever `last` says, and the masks below are all
  // ones or all zeros, so no branch depends on the padding.
  let mut wrong = 0
  let reach = if body - size < 256 { body - size } else { 256 }
  for i = 0; i < reach; i = i + 1 {
    let inside = (i - last - 1) >> 31
    wrong = wrong | ((plain[body - 1 - i].to_int() ^ last) & inside)
  }
  let bad = ((body - size - last - 1) >> 31) | ((0 - wrong) >> 31)
  let content = body - size - ((last + 1) & bad.lnot())
  let signed = Buffer()
  signed.write_bytesview(aad12(self.seq, kind, content, self.wire))
  signed.write_bytesview(plain[0:content])
  let tag = @hmac.mac(mac_key[:], signed.to_bytes()[:], mac.hasher())
  // HMAC's outer pass is fixed, so the inner one is what differs with the padding.
  let block = if mac is Sha384 { 128 } else { 64 }
  let most = blocks_of(block + 13 + body - size, block)
  burn(mac, most - blocks_of(block + 13 + content, block))
  let good = @spec.eq(tag[:], plain[content:content + size])
  if bad != 0 || !good {
    raise @alert.fatal(BadRecordMac)
  }
  plain[0:content].to_owned()
}

///|
/// A CBC record, encrypt-then-MAC: nothing is decrypted until the MAC has been checked.
fn Cipher::open_etm(
  self : Cipher,
  kind : Kind,
  fragment : Bytes,
  cipher : BlockCipher,
  mac_key : Bytes,
  mac : Mac,
) -> Bytes raise @alert.Alert {
  let size = mac.size()
  let block = cipher.block_size()
  let skip = if self.implicit { 0 } else { block }
  let covered = fragment.length() - size
  let body = covered - skip
  if body < block || body % block != 0 {
    raise @alert.fatal(BadRecordMac)
  }
  let signed = Buffer()
  signed.write_bytesview(aad12(self.seq, kind, covered, self.wire))
  signed.write_bytesview(fragment[0:covered])
  let tag = @hmac.mac(mac_key[:], signed.to_bytes()[:], mac.hasher())
  if !@spec.eq(tag[:], fragment[covered:]) {
    raise @alert.fatal(BadRecordMac)
  }
  let iv = if self.implicit { self.chain } else { fragment[0:block].to_owned() }
  self.chained(fragment[0:covered], block)
  let plain = cbc(cipher, self.traffic.key, iv).decrypt(fragment[skip:covered])
  let last = plain[body - 1].to_int()
  if last + 1 > body {
    raise @alert.fatal(BadRecordMac)
  }
  for i = 0; i <= last; i = i + 1 {
    if plain[body - 1 - i].to_int() != last {
      raise @alert.fatal(BadRecordMac)
    }
  }
  plain[0:body - last - 1].to_owned()
}
