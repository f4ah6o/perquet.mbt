///|
/// Parquet RLE / Bit-Packing Hybrid encoding and decoding (used for
/// definition/repetition levels and dictionary indices).

///|
/// Computes the minimum bit width needed to represent unsigned values in
/// `0..=max_value`.
pub fn bit_width_for_max(max_value : Int32) -> Int32 {
  if max_value <= 0 {
    return 0
  }
  let mut w = 0
  let mut v = max_value
  while v > 0 {
    w += 1
    v = v >> 1
  }
  w
}

///|
/// Decodes `num_values` unsigned integers from Parquet RLE/Bit-Packing hybrid
/// bytes (without the 4-byte length prefix) using the given `bit_width`.
pub fn rle_decode_hybrid(
  data : Bytes,
  start : Int32,
  end : Int32,
  bit_width : Int32,
  num_values : Int32,
) -> Array[Int32] raise ParquetError {
  if bit_width < 0 || bit_width > 32 {
    raise InvalidFormat("RLE bit_width out of range: \{bit_width}")
  }
  if num_values < 0 {
    raise InvalidFormat("RLE num_values must be non-negative: \{num_values}")
  }
  if start < 0 || end < start || end > data.length() {
    raise InvalidFormat("RLE slice bounds out of range")
  }
  if num_values == 0 {
    return []
  }
  if bit_width == 0 {
    return Array::make(num_values, 0)
  }
  let out : Array[Int32] = Array(capacity=num_values)
  let mut pos = start
  let mask : UInt64 = if bit_width == 32 {
    0xFFFFFFFFUL
  } else {
    (1UL << bit_width) - 1UL
  }
  while out.length() < num_values {
    if pos >= end {
      raise UnexpectedEof(
        "unexpected EOF in RLE hybrid stream (decoded \{out.length()}/\{num_values})",
      )
    }
    // Read unsigned varint header.
    let mut header = 0U
    let mut shift = 0
    while true {
      if pos >= end {
        raise UnexpectedEof("unexpected EOF reading RLE header varint")
      }
      let b = data[pos].to_int()
      pos += 1
      header = header | ((b & 0x7F).reinterpret_as_uint() << shift)
      if (b & 0x80) == 0 {
        break
      }
      shift += 7
      if shift >= 35 {
        raise InvalidFormat("RLE header varint overflow")
      }
    }
    if (header & 1U) == 0U {
      // RLE run: count = header >> 1, value = ceil(bit_width / 8) bytes LE.
      let count = (header >> 1).reinterpret_as_int()
      let byte_width = (bit_width + 7) / 8
      if pos + byte_width > end {
        raise UnexpectedEof("unexpected EOF reading RLE run value")
      }
      let mut val = 0
      for i in 0..<byte_width {
        val = val | (data[pos + i].to_int() << (i * 8))
      }
      pos += byte_width
      let remaining = num_values - out.length()
      let to_emit = if count < 0 || count > remaining {
        remaining
      } else {
        count
      }
      for _ in 0..<to_emit {
        out.push(val)
      }
    } else {
      // Bit-packed run: num_groups = header >> 1, 8 values per group.
      let num_groups = (header >> 1).reinterpret_as_int()
      let bytes_needed64 = num_groups.to_int64() * bit_width.to_int64()
      if num_groups < 0 || bytes_needed64 > (end - pos).to_int64() {
        raise UnexpectedEof("unexpected EOF reading bit-packed run")
      }
      let bytes_needed = bytes_needed64.to_int()
      let total_packed_values64 = num_groups.to_int64() * 8L
      let remaining64 = (num_values - out.length()).to_int64()
      let total_packed_values = if total_packed_values64 > remaining64 {
        remaining64.to_int()
      } else {
        total_packed_values64.to_int()
      }
      let mut bit_buf : UInt64 = 0UL
      let mut bits_in_buf = 0
      let mut byte_idx = pos
      let end_byte = pos + bytes_needed
      for _ in 0..<total_packed_values {
        while bits_in_buf < bit_width && byte_idx < end_byte {
          bit_buf = bit_buf |
            (data[byte_idx].to_int().to_uint64() << bits_in_buf)
          bits_in_buf += 8
          byte_idx += 1
        }
        let val = (bit_buf & mask).to_int()
        bit_buf = bit_buf >> bit_width
        bits_in_buf -= bit_width
        if out.length() < num_values {
          out.push(val)
        }
      }
      pos = end_byte
    }
  }
  out
}

///|
/// Encodes unsigned integers into Parquet RLE/Bit-Packing hybrid bytes
/// (without the 4-byte length prefix).
pub fn rle_encode_hybrid(values : Array[Int32], bit_width : Int32) -> Bytes {
  if values.is_empty() || bit_width == 0 {
    return Bytes::make(0, b'\x00')
  }
  let buf = Buffer()
  let byte_width = (bit_width + 7) / 8
  let n = values.length()
  let mut i = 0
  while i < n {
    // Count identical run starting at i.
    let v = values[i]
    let mut run_len = 1
    while i + run_len < n && values[i + run_len] == v {
      run_len += 1
    }
    if run_len >= 8 || i + run_len == n {
      // Emit RLE run.
      write_varint_u32_buf(buf, (run_len << 1).reinterpret_as_uint())
      for b in 0..<byte_width {
        buf.write_byte(((v >> (b * 8)) & 0xFF).to_byte())
      }
      i += run_len
    } else {
      // Collect up to 8*63 values for a bit-packed run until a run of >= 8
      // identical values starts.
      let start = i
      let mut count = 0
      while i < n && count < 504 {
        let cur = values[i]
        let mut same = 1
        while i + same < n && values[i + same] == cur && same < 8 {
          same += 1
        }
        if same >= 8 && count >= 8 && count % 8 == 0 {
          break
        }
        i += 1
        count += 1
      }
      let num_groups = (count + 7) / 8
      write_varint_u32_buf(buf, ((num_groups << 1) | 1).reinterpret_as_uint())
      let total_slots = num_groups * 8
      let mut bit_buf : UInt64 = 0UL
      let mut bits_in_buf = 0
      for k in 0..<total_slots {
        let val = if start + k < start + count {
          values[start + k].to_uint64()
        } else {
          0UL
        }
        bit_buf = bit_buf | (val << bits_in_buf)
        bits_in_buf += bit_width
        while bits_in_buf >= 8 {
          buf.write_byte((bit_buf & 0xFFUL).to_int().to_byte())
          bit_buf = bit_buf >> 8
          bits_in_buf -= 8
        }
      }
      if bits_in_buf > 0 {
        buf.write_byte((bit_buf & 0xFFUL).to_int().to_byte())
      }
    }
  }
  buf.to_bytes()
}

///|
fn write_varint_u32_buf(buf : Buffer, value : UInt32) -> Unit {
  let mut v = value
  while true {
    if v < 0x80U {
      buf.write_byte(v.reinterpret_as_int().to_byte())
      break
    }
    buf.write_byte(((v & 0x7FU).reinterpret_as_int() | 0x80).to_byte())
    v = v >> 7
  }
}

///|
/// Encodes levels with the 4-byte little-endian length prefix required by
/// Parquet DATA_PAGE (v1).
pub fn rle_encode_levels_v1(values : Array[Int32], bit_width : Int32) -> Bytes {
  let body = rle_encode_hybrid(values, bit_width)
  let len = body.length()
  let buf = Buffer()
  buf.write_byte((len & 0xFF).to_byte())
  buf.write_byte(((len >> 8) & 0xFF).to_byte())
  buf.write_byte(((len >> 16) & 0xFF).to_byte())
  buf.write_byte(((len >> 24) & 0xFF).to_byte())
  buf.write_bytesview(body)
  buf.to_bytes()
}
