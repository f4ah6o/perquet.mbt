///|
/// Pure MoonBit Snappy decompressor and compressor (raw block format as used
/// by Apache Parquet pages).

///|
/// Decompresses a Snappy-compressed block into raw bytes.
pub fn snappy_decompress(src : Bytes) -> Bytes raise ParquetError {
  let src_len = src.length()
  if src_len == 0 {
    return Bytes::make(0, b'\x00')
  }
  // Read uncompressed length (unsigned varint).
  let mut pos = 0
  let mut uncompressed_len = 0
  let mut shift = 0
  while true {
    if pos >= src_len {
      raise CompressionError("Snappy: truncated uncompressed length varint")
    }
    if shift >= 35 {
      raise CompressionError("Snappy: uncompressed length varint overflow")
    }
    let b = src[pos].to_int()
    pos += 1
    uncompressed_len = uncompressed_len | ((b & 0x7F) << shift)
    if (b & 0x80) == 0 {
      break
    }
    shift += 7
  }
  if uncompressed_len < 0 {
    raise CompressionError("Snappy: negative uncompressed length")
  }
  if uncompressed_len.to_int64() > src_len.to_int64() * 22L {
    raise CompressionError(
      "Snappy: uncompressed length exceeds maximum possible expansion",
    )
  }
  let out = FixedArray::make(uncompressed_len, b'\x00')
  let mut out_pos = 0
  while pos < src_len {
    let tag = src[pos].to_int()
    pos += 1
    let tag_type = tag & 0x03
    if tag_type == 0 {
      // Literal
      let len_code = (tag >> 2) & 0x3F
      let lit_len = if len_code < 60 {
        len_code + 1
      } else {
        let extra = len_code - 59
        if pos + extra > src_len {
          raise CompressionError("Snappy: truncated literal length")
        }
        let mut n = 0
        for i in 0..<extra {
          n = n | (src[pos + i].to_int() << (i * 8))
        }
        pos += extra
        n + 1
      }
      if lit_len <= 0 || lit_len > src_len - pos {
        raise CompressionError("Snappy: truncated literal data")
      }
      if lit_len > uncompressed_len - out_pos {
        raise CompressionError("Snappy: literal exceeds uncompressed length")
      }
      for i in 0..<lit_len {
        out[out_pos + i] = src[pos + i]
      }
      pos += lit_len
      out_pos += lit_len
    } else if tag_type == 1 {
      // Copy with 1-byte offset
      if pos >= src_len {
        raise CompressionError("Snappy: truncated 1-byte copy offset")
      }
      let length = ((tag >> 2) & 0x07) + 4
      let offset = ((tag & 0xE0) << 3) | src[pos].to_int()
      pos += 1
      snappy_copy(out, out_pos, uncompressed_len, offset, length)
      out_pos += length
    } else if tag_type == 2 {
      // Copy with 2-byte offset
      if pos + 2 > src_len {
        raise CompressionError("Snappy: truncated 2-byte copy offset")
      }
      let length = ((tag >> 2) & 0x3F) + 1
      let offset = src[pos].to_int() | (src[pos + 1].to_int() << 8)
      pos += 2
      snappy_copy(out, out_pos, uncompressed_len, offset, length)
      out_pos += length
    } else {
      // Copy with 4-byte offset
      if pos + 4 > src_len {
        raise CompressionError("Snappy: truncated 4-byte copy offset")
      }
      let length = ((tag >> 2) & 0x3F) + 1
      let offset = src[pos].to_int() |
        (src[pos + 1].to_int() << 8) |
        (src[pos + 2].to_int() << 16) |
        (src[pos + 3].to_int() << 24)
      pos += 4
      snappy_copy(out, out_pos, uncompressed_len, offset, length)
      out_pos += length
    }
  }
  if out_pos != uncompressed_len {
    raise CompressionError(
      "Snappy: decoded length \{out_pos} does not match header \{uncompressed_len}",
    )
  }
  Bytes::makei(uncompressed_len, fn(i) { out[i] })
}

///|
fn snappy_copy(
  out : FixedArray[Byte],
  out_pos : Int32,
  uncompressed_len : Int32,
  offset : Int32,
  length : Int32,
) -> Unit raise ParquetError {
  if offset <= 0 || offset > out_pos {
    raise CompressionError(
      "Snappy: invalid copy offset \{offset} at \{out_pos}",
    )
  }
  if out_pos + length > uncompressed_len {
    raise CompressionError("Snappy: copy exceeds uncompressed length")
  }
  let mut dst = out_pos
  let mut src_i = out_pos - offset
  for _ in 0..<length {
    out[dst] = out[src_i]
    dst += 1
    src_i += 1
  }
}

///|
fn snappy_hash4(src : Bytes, pos : Int32, shift : Int32) -> Int32 {
  let v = src[pos].to_int().reinterpret_as_uint() |
    (src[pos + 1].to_int().reinterpret_as_uint() << 8) |
    (src[pos + 2].to_int().reinterpret_as_uint() << 16) |
    (src[pos + 3].to_int().reinterpret_as_uint() << 24)
  ((v * 0x1e35a7bdU) >> shift).reinterpret_as_int()
}

///|
fn snappy_emit_literal(
  buf : Buffer,
  src : Bytes,
  start : Int32,
  length : Int32,
) -> Unit {
  if length <= 0 {
    return
  }
  let n = length - 1
  if n < 60 {
    buf.write_byte((n << 2).to_byte())
  } else if n < 256 {
    buf.write_byte((60 << 2).to_byte())
    buf.write_byte(n.to_byte())
  } else if n < 65536 {
    buf.write_byte((61 << 2).to_byte())
    buf.write_byte((n & 0xFF).to_byte())
    buf.write_byte(((n >> 8) & 0xFF).to_byte())
  } else if n < 16777216 {
    buf.write_byte((62 << 2).to_byte())
    buf.write_byte((n & 0xFF).to_byte())
    buf.write_byte(((n >> 8) & 0xFF).to_byte())
    buf.write_byte(((n >> 16) & 0xFF).to_byte())
  } else {
    buf.write_byte((63 << 2).to_byte())
    buf.write_byte((n & 0xFF).to_byte())
    buf.write_byte(((n >> 8) & 0xFF).to_byte())
    buf.write_byte(((n >> 16) & 0xFF).to_byte())
    buf.write_byte(((n >> 24) & 0xFF).to_byte())
  }
  for i in 0..<length {
    buf.write_byte(src[start + i])
  }
}

///|
fn snappy_emit_copy_chunk(buf : Buffer, offset : Int32, length : Int32) -> Unit {
  if length < 12 && offset < 2048 {
    let tag = 1 | ((length - 4) << 2) | (offset >> 8 << 5)
    buf.write_byte(tag.to_byte())
    buf.write_byte((offset & 0xFF).to_byte())
  } else if offset < 65536 {
    let tag = 2 | ((length - 1) << 2)
    buf.write_byte(tag.to_byte())
    buf.write_byte((offset & 0xFF).to_byte())
    buf.write_byte(((offset >> 8) & 0xFF).to_byte())
  } else {
    let tag = 3 | ((length - 1) << 2)
    buf.write_byte(tag.to_byte())
    buf.write_byte((offset & 0xFF).to_byte())
    buf.write_byte(((offset >> 8) & 0xFF).to_byte())
    buf.write_byte(((offset >> 16) & 0xFF).to_byte())
    buf.write_byte(((offset >> 24) & 0xFF).to_byte())
  }
}

///|
fn snappy_emit_copy(buf : Buffer, offset : Int32, length : Int32) -> Unit {
  let mut rem = length
  while rem >= 68 {
    snappy_emit_copy_chunk(buf, offset, 64)
    rem -= 64
  }
  if rem > 64 {
    snappy_emit_copy_chunk(buf, offset, 60)
    rem -= 60
  }
  if rem > 0 {
    snappy_emit_copy_chunk(buf, offset, rem)
  }
}

///|
/// Compresses raw bytes into the Snappy block format.
pub fn snappy_compress(src : Bytes) -> Bytes {
  let src_len = src.length()
  let buf = Buffer()
  // Write uncompressed length varint.
  let mut v = src_len.reinterpret_as_uint()
  while true {
    if v < 0x80U {
      buf.write_byte(v.reinterpret_as_int().to_byte())
      break
    }
    buf.write_byte(((v & 0x7FU).reinterpret_as_int() | 0x80).to_byte())
    v = v >> 7
  }
  if src_len == 0 {
    return buf.to_bytes()
  }
  // Process in 64 KiB blocks so 16-bit offsets cover intra-block matches.
  let block_size = 65536
  let mut block_start = 0
  while block_start < src_len {
    let block_end = if block_start + block_size < src_len {
      block_start + block_size
    } else {
      src_len
    }
    let block_len = block_end - block_start
    if block_len < 15 {
      snappy_emit_literal(buf, src, block_start, block_len)
      block_start = block_end
      continue
    }
    // Choose hash table size (power of 2 up to 16384).
    let mut table_bits = 8
    while table_bits < 14 && 1 << table_bits < block_len {
      table_bits += 1
    }
    let table_size = 1 << table_bits
    let shift = 32 - table_bits
    let table = FixedArray::make(table_size, -1)
    let mut ip = block_start
    let mut next_emit = block_start
    let ip_limit = block_end - 4
    while ip <= ip_limit {
      let h = snappy_hash4(src, ip, shift)
      let candidate = table[h]
      table[h] = ip
      if candidate >= block_start &&
        ip - candidate <= 65535 &&
        src[candidate] == src[ip] &&
        src[candidate + 1] == src[ip + 1] &&
        src[candidate + 2] == src[ip + 2] &&
        src[candidate + 3] == src[ip + 3] {
        // Emit preceding literal bytes.
        if ip > next_emit {
          snappy_emit_literal(buf, src, next_emit, ip - next_emit)
        }
        // Extend match.
        let mut match_len = 4
        while ip + match_len < block_end &&
              src[candidate + match_len] == src[ip + match_len] {
          match_len += 1
        }
        snappy_emit_copy(buf, ip - candidate, match_len)
        ip += match_len
        next_emit = ip
      } else {
        ip += 1
      }
    }
    if next_emit < block_end {
      snappy_emit_literal(buf, src, next_emit, block_end - next_emit)
    }
    block_start = block_end
  }
  buf.to_bytes()
}
