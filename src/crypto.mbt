///|
/// Pure MoonBit cryptographic primitives for Apache Parquet Modular Encryption
/// (AES-128/192/256-GCM) and WebAuthn PRF key derivation (SHA-256, HMAC-SHA256,
/// HKDF-SHA256, Base64URL).

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

///|
let sha256_k : FixedArray[UInt32] = [
  0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
  0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
  0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
  0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
  0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
  0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
  0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
  0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
  0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
  0xc67178f2U,
]

///|
fn rotr32(x : UInt32, n : Int32) -> UInt32 {
  (x >> n) | (x << (32 - n))
}

///|
/// Computes the 32-byte SHA-256 digest of `data`.
pub fn sha256(data : Bytes) -> Bytes {
  let mut h0 : UInt32 = 0x6a09e667U
  let mut h1 : UInt32 = 0xbb67ae85U
  let mut h2 : UInt32 = 0x3c6ef372U
  let mut h3 : UInt32 = 0xa54ff53aU
  let mut h4 : UInt32 = 0x510e527fU
  let mut h5 : UInt32 = 0x9b05688cU
  let mut h6 : UInt32 = 0x1f83d9abU
  let mut h7 : UInt32 = 0x5be0cd19U

  let msg_len = data.length()
  let bit_len : UInt64 = msg_len.to_uint64() * 8UL
  let pad_zero_len = (55 - msg_len % 64 + 64) % 64
  let total_len = msg_len + 1 + pad_zero_len + 8
  let padded = FixedArray::make(total_len, b'\x00')
  for i in 0..<msg_len {
    padded[i] = data[i]
  }
  padded[msg_len] = b'\x80'
  for i in 0..<8 {
    padded[total_len - 1 - i] = ((bit_len >> (i * 8)) & 0xFFUL)
      .to_int()
      .to_byte()
  }

  let w = FixedArray::make(64, 0U)
  let mut off = 0
  while off < total_len {
    for i in 0..<16 {
      let j = off + i * 4
      w[i] = (padded[j].to_int().reinterpret_as_uint() << 24) |
        (padded[j + 1].to_int().reinterpret_as_uint() << 16) |
        (padded[j + 2].to_int().reinterpret_as_uint() << 8) |
        padded[j + 3].to_int().reinterpret_as_uint()
    }
    for i in 16..<64 {
      let s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
      let s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
      w[i] = w[i - 16] + s0 + w[i - 7] + s1
    }
    let mut a = h0
    let mut b = h1
    let mut c = h2
    let mut d = h3
    let mut e = h4
    let mut f = h5
    let mut g = h6
    let mut h = h7
    for i in 0..<64 {
      let s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)
      let ch = (e & f) ^ (e.lnot() & g)
      let temp1 = h + s1 + ch + sha256_k[i] + w[i]
      let s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)
      let maj = (a & b) ^ (a & c) ^ (b & c)
      let temp2 = s0 + maj
      h = g
      g = f
      f = e
      e = d + temp1
      d = c
      c = b
      b = a
      a = temp1 + temp2
    }
    h0 = h0 + a
    h1 = h1 + b
    h2 = h2 + c
    h3 = h3 + d
    h4 = h4 + e
    h5 = h5 + f
    h6 = h6 + g
    h7 = h7 + h
    off += 64
  }

  let hs : FixedArray[UInt32] = [h0, h1, h2, h3, h4, h5, h6, h7]
  Bytes::makei(32, fn(i) {
    ((hs[i / 4] >> ((3 - i % 4) * 8)) & 0xFFU).reinterpret_as_int().to_byte()
  })
}

///|
/// Computes the 32-byte HMAC-SHA256 of `data` under `key`.
pub fn hmac_sha256(key : Bytes, data : Bytes) -> Bytes {
  let k = if key.length() > 64 { sha256(key) } else { key }
  let ipad = FixedArray::make(64 + data.length(), b'\x36')
  for i in 0..<k.length() {
    ipad[i] = (k[i].to_int() ^ 0x36).to_byte()
  }
  for i in 0..<data.length() {
    ipad[64 + i] = data[i]
  }
  let inner_hash = sha256(Bytes::makei(ipad.length(), fn(i) { ipad[i] }))
  let opad = FixedArray::make(64 + 32, b'\x5c')
  for i in 0..<k.length() {
    opad[i] = (k[i].to_int() ^ 0x5c).to_byte()
  }
  for i in 0..<32 {
    opad[64 + i] = inner_hash[i]
  }
  sha256(Bytes::makei(opad.length(), fn(i) { opad[i] }))
}

///|
/// RFC 5869 HKDF-SHA256 key derivation.
pub fn hkdf_sha256(
  ikm : Bytes,
  salt : Bytes,
  info : Bytes,
  length : Int32,
) -> Bytes raise ParquetError {
  if length < 0 || length > 255 * 32 {
    raise EncryptionError("HKDF output length out of range: \{length}")
  }
  if length == 0 {
    return Bytes::make(0, b'\x00')
  }
  let actual_salt = if salt.length() == 0 {
    Bytes::make(32, b'\x00')
  } else {
    salt
  }
  let prk = hmac_sha256(actual_salt, ikm)
  let n = (length + 31) / 32
  let okm = Buffer(capacity=n * 32)
  let mut t = Bytes::make(0, b'\x00')
  for i in 1..<=n {
    let input = Buffer(capacity=t.length() + info.length() + 1)
    input.write_bytesview(t)
    input.write_bytesview(info)
    input.write_byte(i.to_byte())
    t = hmac_sha256(prk, input.to_bytes())
    okm.write_bytesview(t)
  }
  let full = okm.to_bytes()
  Bytes::makei(length, fn(i) { full[i] })
}

// ---------------------------------------------------------------------------
// AES-128 / AES-192 / AES-256 (FIPS 197)
// ---------------------------------------------------------------------------

///|
let aes_sbox : FixedArray[Int32] = [
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
  0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf,
  0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5,
  0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
  0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e,
  0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
  0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef,
  0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff,
  0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d,
  0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee,
  0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
  0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5,
  0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25, 0x2e,
  0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
  0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55,
  0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
  0xb0, 0x54, 0xbb, 0x16,
]

///|
let aes_rcon : FixedArray[UInt32] = [
  0x00000000U, 0x01000000U, 0x02000000U, 0x04000000U, 0x08000000U, 0x10000000U, 0x20000000U,
  0x40000000U, 0x80000000U, 0x1b000000U, 0x36000000U,
]

///|
priv struct AesKey {
  nr : Int32
  rk : FixedArray[UInt32]
}

///|
fn sub_word(w : UInt32) -> UInt32 {
  let b0 = aes_sbox[((w >> 24) & 0xFFU).reinterpret_as_int()]
  let b1 = aes_sbox[((w >> 16) & 0xFFU).reinterpret_as_int()]
  let b2 = aes_sbox[((w >> 8) & 0xFFU).reinterpret_as_int()]
  let b3 = aes_sbox[(w & 0xFFU).reinterpret_as_int()]
  (b0.reinterpret_as_uint() << 24) |
  (b1.reinterpret_as_uint() << 16) |
  (b2.reinterpret_as_uint() << 8) |
  b3.reinterpret_as_uint()
}

///|
fn rot_word(w : UInt32) -> UInt32 {
  (w << 8) | (w >> 24)
}

///|
fn AesKey::new(key : Bytes) -> AesKey raise ParquetError {
  let nk = match key.length() {
    16 => 4
    24 => 6
    32 => 8
    n =>
      raise EncryptionError(
        "invalid AES key length \{n} bytes (must be 16, 24, or 32)",
      )
  }
  let nr = nk + 6
  let total_words = 4 * (nr + 1)
  let rk = FixedArray::make(total_words, 0U)
  for i in 0..<nk {
    rk[i] = (key[i * 4].to_int().reinterpret_as_uint() << 24) |
      (key[i * 4 + 1].to_int().reinterpret_as_uint() << 16) |
      (key[i * 4 + 2].to_int().reinterpret_as_uint() << 8) |
      key[i * 4 + 3].to_int().reinterpret_as_uint()
  }
  for i in nk..<total_words {
    let mut temp = rk[i - 1]
    if i % nk == 0 {
      temp = sub_word(rot_word(temp)) ^ aes_rcon[i / nk]
    } else if nk > 6 && i % nk == 4 {
      temp = sub_word(temp)
    }
    rk[i] = rk[i - nk] ^ temp
  }
  { nr, rk, }
}

///|
fn xtime(x : Int32) -> Int32 {
  let hi = (x >> 7) & 1
  ((x << 1) ^ (hi * 0x1b)) & 0xFF
}

///|
fn AesKey::encrypt_block(
  self : AesKey,
  input : FixedArray[Int32],
  out : FixedArray[Int32],
) -> Unit {
  let s = FixedArray::make(16, 0)
  // Initial AddRoundKey (round 0)
  for c in 0..<4 {
    let w = self.rk[c]
    s[c * 4] = input[c * 4] ^ ((w >> 24) & 0xFFU).reinterpret_as_int()
    s[c * 4 + 1] = input[c * 4 + 1] ^ ((w >> 16) & 0xFFU).reinterpret_as_int()
    s[c * 4 + 2] = input[c * 4 + 2] ^ ((w >> 8) & 0xFFU).reinterpret_as_int()
    s[c * 4 + 3] = input[c * 4 + 3] ^ (w & 0xFFU).reinterpret_as_int()
  }
  let t = FixedArray::make(16, 0)
  for round in 1..<self.nr {
    // SubBytes + ShiftRows
    t[0] = aes_sbox[s[0]]
    t[1] = aes_sbox[s[5]]
    t[2] = aes_sbox[s[10]]
    t[3] = aes_sbox[s[15]]
    t[4] = aes_sbox[s[4]]
    t[5] = aes_sbox[s[9]]
    t[6] = aes_sbox[s[14]]
    t[7] = aes_sbox[s[3]]
    t[8] = aes_sbox[s[8]]
    t[9] = aes_sbox[s[13]]
    t[10] = aes_sbox[s[2]]
    t[11] = aes_sbox[s[7]]
    t[12] = aes_sbox[s[12]]
    t[13] = aes_sbox[s[1]]
    t[14] = aes_sbox[s[6]]
    t[15] = aes_sbox[s[11]]

    // MixColumns + AddRoundKey
    let rk_off = round * 4
    for c in 0..<4 {
      let i = c * 4
      let a0 = t[i]
      let a1 = t[i + 1]
      let a2 = t[i + 2]
      let a3 = t[i + 3]
      let xor_all = a0 ^ a1 ^ a2 ^ a3
      let w = self.rk[rk_off + c]
      s[i] = a0 ^
        xor_all ^
        xtime(a0 ^ a1) ^
        ((w >> 24) & 0xFFU).reinterpret_as_int()
      s[i + 1] = a1 ^
        xor_all ^
        xtime(a1 ^ a2) ^
        ((w >> 16) & 0xFFU).reinterpret_as_int()
      s[i + 2] = a2 ^
        xor_all ^
        xtime(a2 ^ a3) ^
        ((w >> 8) & 0xFFU).reinterpret_as_int()
      s[i + 3] = a3 ^
        xor_all ^
        xtime(a3 ^ a0) ^
        (w & 0xFFU).reinterpret_as_int()
    }
  }
  // Final round (SubBytes + ShiftRows + AddRoundKey, no MixColumns)
  t[0] = aes_sbox[s[0]]
  t[1] = aes_sbox[s[5]]
  t[2] = aes_sbox[s[10]]
  t[3] = aes_sbox[s[15]]
  t[4] = aes_sbox[s[4]]
  t[5] = aes_sbox[s[9]]
  t[6] = aes_sbox[s[14]]
  t[7] = aes_sbox[s[3]]
  t[8] = aes_sbox[s[8]]
  t[9] = aes_sbox[s[13]]
  t[10] = aes_sbox[s[2]]
  t[11] = aes_sbox[s[7]]
  t[12] = aes_sbox[s[12]]
  t[13] = aes_sbox[s[1]]
  t[14] = aes_sbox[s[6]]
  t[15] = aes_sbox[s[11]]
  let last_off = self.nr * 4
  for c in 0..<4 {
    let i = c * 4
    let w = self.rk[last_off + c]
    out[i] = t[i] ^ ((w >> 24) & 0xFFU).reinterpret_as_int()
    out[i + 1] = t[i + 1] ^ ((w >> 16) & 0xFFU).reinterpret_as_int()
    out[i + 2] = t[i + 2] ^ ((w >> 8) & 0xFFU).reinterpret_as_int()
    out[i + 3] = t[i + 3] ^ (w & 0xFFU).reinterpret_as_int()
  }
}

// ---------------------------------------------------------------------------
// AES-GCM (NIST SP 800-38D)
// ---------------------------------------------------------------------------

///|
fn block_to_u64_pair(b : FixedArray[Int32]) -> (UInt64, UInt64) {
  let mut hi : UInt64 = 0UL
  let mut lo : UInt64 = 0UL
  for i in 0..<8 {
    hi = (hi << 8) | b[i].to_uint64()
    lo = (lo << 8) | b[8 + i].to_uint64()
  }
  (hi, lo)
}

///|
fn ghash_mul(
  x_hi : UInt64,
  x_lo : UInt64,
  h_hi : UInt64,
  h_lo : UInt64,
) -> (UInt64, UInt64) {
  let mut z_hi : UInt64 = 0UL
  let mut z_lo : UInt64 = 0UL
  let mut v_hi = h_hi
  let mut v_lo = h_lo
  for i in 0..<128 {
    let bit = if i < 64 {
      (x_hi >> (63 - i)) & 1UL
    } else {
      (x_lo >> (127 - i)) & 1UL
    }
    if bit != 0UL {
      z_hi = z_hi ^ v_hi
      z_lo = z_lo ^ v_lo
    }
    let lsb = v_lo & 1UL
    v_lo = (v_lo >> 1) | ((v_hi & 1UL) << 63)
    v_hi = v_hi >> 1
    if lsb != 0UL {
      v_hi = v_hi ^ 0xe100000000000000UL
    }
  }
  (z_hi, z_lo)
}

///|
fn ghash_update(
  y_hi : UInt64,
  y_lo : UInt64,
  h_hi : UInt64,
  h_lo : UInt64,
  data : Bytes,
) -> (UInt64, UInt64) {
  let mut cur_hi = y_hi
  let mut cur_lo = y_lo
  let len = data.length()
  let mut off = 0
  while off < len {
    let mut b_hi : UInt64 = 0UL
    let mut b_lo : UInt64 = 0UL
    for i in 0..<8 {
      let idx = off + i
      let byte_val = if idx < len {
        data[idx].to_int().to_uint64()
      } else {
        0UL
      }
      b_hi = (b_hi << 8) | byte_val
    }
    for i in 0..<8 {
      let idx = off + 8 + i
      let byte_val = if idx < len {
        data[idx].to_int().to_uint64()
      } else {
        0UL
      }
      b_lo = (b_lo << 8) | byte_val
    }
    let (nhi, nlo) = ghash_mul(cur_hi ^ b_hi, cur_lo ^ b_lo, h_hi, h_lo)
    cur_hi = nhi
    cur_lo = nlo
    off += 16
  }
  (cur_hi, cur_lo)
}

///|
fn inc32_counter(ctr : FixedArray[Int32]) -> Unit {
  let mut carry = 1
  for i = 15; i >= 12; i = i - 1 {
    let sum = ctr[i] + carry
    ctr[i] = sum & 0xFF
    carry = sum >> 8
  }
}

///|
fn gcm_gctr(aes : AesKey, j0 : FixedArray[Int32], input : Bytes) -> Bytes {
  let len = input.length()
  if len == 0 {
    return Bytes::make(0, b'\x00')
  }
  let ctr = FixedArray::make(16, 0)
  for i in 0..<16 {
    ctr[i] = j0[i]
  }
  let keystream = FixedArray::make(16, 0)
  let out = FixedArray::make(len, b'\x00')
  let mut off = 0
  while off < len {
    inc32_counter(ctr)
    aes.encrypt_block(ctr, keystream)
    let rem = len - off
    let chunk = if rem < 16 { rem } else { 16 }
    for i in 0..<chunk {
      out[off + i] = (input[off + i].to_int() ^ keystream[i]).to_byte()
    }
    off += 16
  }
  Bytes::makei(len, fn(i) { out[i] })
}

///|
fn gcm_compute_tag(
  aes : AesKey,
  j0 : FixedArray[Int32],
  h_hi : UInt64,
  h_lo : UInt64,
  aad : Bytes,
  ciphertext : Bytes,
) -> Bytes {
  let (y1_hi, y1_lo) = ghash_update(0UL, 0UL, h_hi, h_lo, aad)
  let (y2_hi, y2_lo) = ghash_update(y1_hi, y1_lo, h_hi, h_lo, ciphertext)
  let aad_bits = aad.length().to_uint64() * 8UL
  let ct_bits = ciphertext.length().to_uint64() * 8UL
  let (s_hi, s_lo) = ghash_mul(y2_hi ^ aad_bits, y2_lo ^ ct_bits, h_hi, h_lo)
  let e_j0 = FixedArray::make(16, 0)
  aes.encrypt_block(j0, e_j0)
  let (ej0_hi, ej0_lo) = block_to_u64_pair(e_j0)
  let t_hi = s_hi ^ ej0_hi
  let t_lo = s_lo ^ ej0_lo
  Bytes::makei(16, fn(i) {
    if i < 8 {
      ((t_hi >> ((7 - i) * 8)) & 0xFFUL).to_int().to_byte()
    } else {
      ((t_lo >> ((15 - i) * 8)) & 0xFFUL).to_int().to_byte()
    }
  })
}

///|
/// Encrypts `plaintext` with AES-GCM (128/192/256-bit key, 12-byte nonce) and
/// returns `(ciphertext, tag_16)`.
pub fn aes_gcm_encrypt(
  key : Bytes,
  nonce : Bytes,
  aad : Bytes,
  plaintext : Bytes,
) -> (Bytes, Bytes) raise ParquetError {
  if nonce.length() != 12 {
    raise EncryptionError(
      "AES-GCM nonce must be 12 bytes, got \{nonce.length()}",
    )
  }
  let aes = AesKey::new(key)
  let zero = FixedArray::make(16, 0)
  let h_block = FixedArray::make(16, 0)
  aes.encrypt_block(zero, h_block)
  let (h_hi, h_lo) = block_to_u64_pair(h_block)
  let j0 = FixedArray::make(16, 0)
  for i in 0..<12 {
    j0[i] = nonce[i].to_int()
  }
  j0[15] = 1
  let ciphertext = gcm_gctr(aes, j0, plaintext)
  let tag = gcm_compute_tag(aes, j0, h_hi, h_lo, aad, ciphertext)
  (ciphertext, tag)
}

///|
/// Decrypts `ciphertext` with AES-GCM (128/192/256-bit key, 12-byte nonce,
/// 16-byte tag), verifying the authentication tag in constant time.
pub fn aes_gcm_decrypt(
  key : Bytes,
  nonce : Bytes,
  aad : Bytes,
  ciphertext : Bytes,
  tag : Bytes,
) -> Bytes raise ParquetError {
  if nonce.length() != 12 {
    raise EncryptionError(
      "AES-GCM nonce must be 12 bytes, got \{nonce.length()}",
    )
  }
  if tag.length() != 16 {
    raise EncryptionError("AES-GCM tag must be 16 bytes, got \{tag.length()}")
  }
  let aes = AesKey::new(key)
  let zero = FixedArray::make(16, 0)
  let h_block = FixedArray::make(16, 0)
  aes.encrypt_block(zero, h_block)
  let (h_hi, h_lo) = block_to_u64_pair(h_block)
  let j0 = FixedArray::make(16, 0)
  for i in 0..<12 {
    j0[i] = nonce[i].to_int()
  }
  j0[15] = 1
  let expected_tag = gcm_compute_tag(aes, j0, h_hi, h_lo, aad, ciphertext)
  let mut diff = 0
  for i in 0..<16 {
    diff = diff | (expected_tag[i].to_int() ^ tag[i].to_int())
  }
  if diff != 0 {
    raise EncryptionError("AES-GCM authentication tag mismatch")
  }
  gcm_gctr(aes, j0, ciphertext)
}

///|
/// Encrypts a Parquet AES_GCM_V1 module payload into the Parquet wire format:
/// `[4-byte LE total_length][12-byte nonce][ciphertext][16-byte tag]`.
fn parquet_gcm_encrypt(
  key : Bytes,
  nonce : Bytes,
  aad : Bytes,
  plaintext : Bytes,
) -> Bytes raise ParquetError {
  let (ct, tag) = aes_gcm_encrypt(key, nonce, aad, plaintext)
  let total_len = 12 + ct.length() + 16
  let buf = Buffer(capacity=4 + total_len)
  write_le_i32(buf, total_len)
  buf.write_bytesview(nonce)
  buf.write_bytesview(ct)
  buf.write_bytesview(tag)
  buf.to_bytes()
}

///|
/// Decrypts a Parquet AES_GCM_V1 module starting at `offset` in `data`.
/// Returns `(plaintext, next_offset)`.
fn parquet_gcm_decrypt_at(
  key : Bytes,
  aad : Bytes,
  data : Bytes,
  offset : Int32,
  end : Int32,
) -> (Bytes, Int32) raise ParquetError {
  if offset + 4 > end {
    raise UnexpectedEof(
      "unexpected EOF reading encrypted Parquet module length",
    )
  }
  let total_len = read_le_i32(data, offset)
  if total_len < 28 || offset + 4 + total_len > end {
    raise EncryptionError(
      "invalid encrypted Parquet module length: \{total_len}",
    )
  }
  let body_start = offset + 4
  let nonce = Bytes::makei(12, fn(i) { data[body_start + i] })
  let ct_len = total_len - 28
  let ct_start = body_start + 12
  let ct = Bytes::makei(ct_len, fn(i) { data[ct_start + i] })
  let tag_start = ct_start + ct_len
  let tag = Bytes::makei(16, fn(i) { data[tag_start + i] })
  let plaintext = aes_gcm_decrypt(key, nonce, aad, ct, tag)
  (plaintext, body_start + total_len)
}

// ---------------------------------------------------------------------------
// Base64URL (RFC 4648 §5, no padding) for simple-webauthn.mbt interop
// ---------------------------------------------------------------------------

///|
let b64url_alphabet : FixedArray[Byte] = [
  b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H', b'I', b'J', b'K', b'L', b'M', b'N',
  b'O', b'P', b'Q', b'R', b'S', b'T', b'U', b'V', b'W', b'X', b'Y', b'Z', b'a', b'b',
  b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j', b'k', b'l', b'm', b'n', b'o', b'p',
  b'q', b'r', b's', b't', b'u', b'v', b'w', b'x', b'y', b'z', b'0', b'1', b'2', b'3',
  b'4', b'5', b'6', b'7', b'8', b'9', b'-', b'_',
]

///|
/// Encodes raw bytes as unpadded Base64URL (matching `simple-webauthn`'s
/// `Base64URLString`).
pub fn base64url_encode(data : Bytes) -> String {
  let len = data.length()
  let out = Buffer(capacity=(len * 4 + 2) / 3)
  let mut i = 0
  while i < len {
    let b0 = data[i].to_int()
    let rem = len - i
    if rem >= 3 {
      let b1 = data[i + 1].to_int()
      let b2 = data[i + 2].to_int()
      out.write_byte(b64url_alphabet[b0 >> 2])
      out.write_byte(b64url_alphabet[((b0 & 0x03) << 4) | (b1 >> 4)])
      out.write_byte(b64url_alphabet[((b1 & 0x0F) << 2) | (b2 >> 6)])
      out.write_byte(b64url_alphabet[b2 & 0x3F])
      i += 3
    } else if rem == 2 {
      let b1 = data[i + 1].to_int()
      out.write_byte(b64url_alphabet[b0 >> 2])
      out.write_byte(b64url_alphabet[((b0 & 0x03) << 4) | (b1 >> 4)])
      out.write_byte(b64url_alphabet[(b1 & 0x0F) << 2])
      i += 2
    } else {
      out.write_byte(b64url_alphabet[b0 >> 2])
      out.write_byte(b64url_alphabet[(b0 & 0x03) << 4])
      i += 1
    }
  }
  @utf8.decode_lossy(out.to_bytes())
}

///|
fn b64url_val(c : Int32) -> Int32 {
  if c >= 65 && c <= 90 {
    c - 65
  } else if c >= 97 && c <= 122 {
    c - 97 + 26
  } else if c >= 48 && c <= 57 {
    c - 48 + 52
  } else if c == 45 || c == 43 {
    // '-' or '+'
    62
  } else if c == 95 || c == 47 {
    // '_' or '/'
    63
  } else {
    -1
  }
}

///|
/// Decodes a Base64URL string (with or without `=` padding) into raw bytes.
pub fn base64url_decode(s : String) -> Bytes raise ParquetError {
  let raw = @utf8.encode(s)
  let mut len = raw.length()
  while len > 0 && raw[len - 1] == b'=' {
    len -= 1
  }
  if len % 4 == 1 {
    raise EncryptionError("invalid Base64URL length: \{len}")
  }
  let out = Buffer(capacity=len * 3 / 4)
  let mut i = 0
  while i < len {
    let v0 = b64url_val(raw[i].to_int())
    let v1 = b64url_val(raw[i + 1].to_int())
    if v0 < 0 || v1 < 0 {
      raise EncryptionError("invalid Base64URL character")
    }
    let rem = len - i
    if rem >= 4 {
      let v2 = b64url_val(raw[i + 2].to_int())
      let v3 = b64url_val(raw[i + 3].to_int())
      if v2 < 0 || v3 < 0 {
        raise EncryptionError("invalid Base64URL character")
      }
      out.write_byte(((v0 << 2) | (v1 >> 4)).to_byte())
      out.write_byte((((v1 & 0x0F) << 4) | (v2 >> 2)).to_byte())
      out.write_byte((((v2 & 0x03) << 6) | v3).to_byte())
      i += 4
    } else if rem == 3 {
      let v2 = b64url_val(raw[i + 2].to_int())
      if v2 < 0 {
        raise EncryptionError("invalid Base64URL character")
      }
      out.write_byte(((v0 << 2) | (v1 >> 4)).to_byte())
      out.write_byte((((v1 & 0x0F) << 4) | (v2 >> 2)).to_byte())
      i += 3
    } else {
      out.write_byte(((v0 << 2) | (v1 >> 4)).to_byte())
      i += 2
    }
  }
  out.to_bytes()
}
