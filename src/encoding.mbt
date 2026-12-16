///|
/// Parquet PLAIN and DICTIONARY value encoders and decoders for physical types.

///|
fn read_le_i32(data : Bytes, pos : Int32) -> Int32 {
  data[pos].to_int() |
  (data[pos + 1].to_int() << 8) |
  (data[pos + 2].to_int() << 16) |
  (data[pos + 3].to_int() << 24)
}

///|
fn read_le_u32(data : Bytes, pos : Int32) -> UInt32 {
  read_le_i32(data, pos).reinterpret_as_uint()
}

///|
fn read_le_i64(data : Bytes, pos : Int32) -> Int64 {
  let mut v : UInt64 = 0UL
  for i in 0..<8 {
    v = v | (data[pos + i].to_int().to_uint64() << (i * 8))
  }
  v.reinterpret_as_int64()
}

///|
fn read_le_u64(data : Bytes, pos : Int32) -> UInt64 {
  read_le_i64(data, pos).reinterpret_as_uint64()
}

///|
fn write_le_i32(buf : Buffer, v : Int32) -> Unit {
  buf.write_byte((v & 0xFF).to_byte())
  buf.write_byte(((v >> 8) & 0xFF).to_byte())
  buf.write_byte(((v >> 16) & 0xFF).to_byte())
  buf.write_byte(((v >> 24) & 0xFF).to_byte())
}

///|
fn write_le_u32(buf : Buffer, v : UInt32) -> Unit {
  write_le_i32(buf, v.reinterpret_as_int())
}

///|
fn write_le_i64(buf : Buffer, v : Int64) -> Unit {
  let u = v.reinterpret_as_uint64()
  for i in 0..<8 {
    buf.write_byte(((u >> (i * 8)) & 0xFFUL).to_int().to_byte())
  }
}

///|
fn write_le_u64(buf : Buffer, v : UInt64) -> Unit {
  write_le_i64(buf, v.reinterpret_as_int64())
}

///|
fn decode_plain_booleans(
  data : Bytes,
  start : Int32,
  end : Int32,
  count : Int32,
) -> Array[Bool] raise ParquetError {
  if count < 0 {
    raise InvalidFormat("negative count decoding PLAIN booleans")
  }
  let bytes_needed64 = (count.to_int64() + 7L) / 8L
  if bytes_needed64 > (end - start).to_int64() {
    raise UnexpectedEof("unexpected EOF decoding PLAIN booleans")
  }
  let out : Array[Bool] = Array(capacity=count)
  for i in 0..<count {
    let byte_val = data[start + i / 8].to_int()
    out.push(((byte_val >> (i % 8)) & 1) != 0)
  }
  out
}

///|
fn encode_plain_booleans(values : Array[Bool]) -> Bytes {
  let count = values.length()
  let byte_len = (count + 7) / 8
  let out = FixedArray::make(byte_len, 0)
  for i in 0..<count {
    if values[i] {
      out[i / 8] = out[i / 8] | (1 << (i % 8))
    }
  }
  Bytes::makei(byte_len, fn(i) { out[i].to_byte() })
}

///|
fn decode_plain_int32(
  data : Bytes,
  start : Int32,
  end : Int32,
  count : Int32,
) -> Array[Int32] raise ParquetError {
  if count < 0 {
    raise InvalidFormat("negative count decoding PLAIN int32")
  }
  if count.to_int64() * 4L > (end - start).to_int64() {
    raise UnexpectedEof("unexpected EOF decoding PLAIN int32")
  }
  let out : Array[Int32] = Array(capacity=count)
  for i in 0..<count {
    out.push(read_le_i32(data, start + i * 4))
  }
  out
}

///|
fn encode_plain_int32(values : Array[Int32]) -> Bytes {
  let buf = Buffer(capacity=values.length() * 4)
  for v in values {
    write_le_i32(buf, v)
  }
  buf.to_bytes()
}

///|
fn decode_plain_int64(
  data : Bytes,
  start : Int32,
  end : Int32,
  count : Int32,
) -> Array[Int64] raise ParquetError {
  if count < 0 {
    raise InvalidFormat("negative count decoding PLAIN int64")
  }
  if count.to_int64() * 8L > (end - start).to_int64() {
    raise UnexpectedEof("unexpected EOF decoding PLAIN int64")
  }
  let out : Array[Int64] = Array(capacity=count)
  for i in 0..<count {
    out.push(read_le_i64(data, start + i * 8))
  }
  out
}

///|
fn encode_plain_int64(values : Array[Int64]) -> Bytes {
  let buf = Buffer(capacity=values.length() * 8)
  for v in values {
    write_le_i64(buf, v)
  }
  buf.to_bytes()
}

///|
fn decode_plain_float(
  data : Bytes,
  start : Int32,
  end : Int32,
  count : Int32,
) -> Array[Float] raise ParquetError {
  if count < 0 {
    raise InvalidFormat("negative count decoding PLAIN float")
  }
  if count.to_int64() * 4L > (end - start).to_int64() {
    raise UnexpectedEof("unexpected EOF decoding PLAIN float")
  }
  let out : Array[Float] = Array(capacity=count)
  for i in 0..<count {
    out.push(Float::reinterpret_from_uint(read_le_u32(data, start + i * 4)))
  }
  out
}

///|
fn encode_plain_float(values : Array[Float]) -> Bytes {
  let buf = Buffer(capacity=values.length() * 4)
  for v in values {
    write_le_u32(buf, v.reinterpret_as_uint())
  }
  buf.to_bytes()
}

///|
fn decode_plain_double(
  data : Bytes,
  start : Int32,
  end : Int32,
  count : Int32,
) -> Array[Double] raise ParquetError {
  if count < 0 {
    raise InvalidFormat("negative count decoding PLAIN double")
  }
  if count.to_int64() * 8L > (end - start).to_int64() {
    raise UnexpectedEof("unexpected EOF decoding PLAIN double")
  }
  let out : Array[Double] = Array(capacity=count)
  for i in 0..<count {
    out.push(read_le_u64(data, start + i * 8).reinterpret_as_double())
  }
  out
}

///|
fn encode_plain_double(values : Array[Double]) -> Bytes {
  let buf = Buffer(capacity=values.length() * 8)
  for v in values {
    write_le_u64(buf, v.reinterpret_as_uint64())
  }
  buf.to_bytes()
}

///|
fn decode_plain_byte_array(
  data : Bytes,
  start : Int32,
  end : Int32,
  count : Int32,
) -> Array[Bytes] raise ParquetError {
  if count < 0 {
    raise InvalidFormat("negative count decoding PLAIN byte_array")
  }
  if count.to_int64() * 4L > (end - start).to_int64() {
    raise UnexpectedEof("unexpected EOF decoding PLAIN byte_array count")
  }
  let out : Array[Bytes] = Array(capacity=count)
  let mut pos = start
  for _ in 0..<count {
    if pos + 4 > end {
      raise UnexpectedEof("unexpected EOF decoding PLAIN byte_array length")
    }
    let len = read_le_i32(data, pos)
    pos += 4
    if len < 0 || len > end - pos {
      raise UnexpectedEof(
        "unexpected EOF decoding PLAIN byte_array payload of length \{len}",
      )
    }
    let slice_start = pos
    pos += len
    out.push(Bytes::makei(len, fn(i) { data[slice_start + i] }))
  }
  out
}

///|
fn encode_plain_byte_array(values : Array[Bytes]) -> Bytes {
  let buf = Buffer()
  for b in values {
    write_le_i32(buf, b.length())
    buf.write_bytesview(b)
  }
  buf.to_bytes()
}

///|
fn decode_plain_fixed_len_byte_array(
  data : Bytes,
  start : Int32,
  end : Int32,
  type_length : Int32,
  count : Int32,
) -> Array[Bytes] raise ParquetError {
  if count < 0 {
    raise InvalidFormat("negative count decoding PLAIN fixed_len_byte_array")
  }
  if type_length < 0 {
    raise InvalidFormat("negative FIXED_LEN_BYTE_ARRAY length: \{type_length}")
  }
  if count.to_int64() * type_length.to_int64() > (end - start).to_int64() {
    raise UnexpectedEof("unexpected EOF decoding PLAIN fixed_len_byte_array")
  }
  let out : Array[Bytes] = Array(capacity=count)
  for i in 0..<count {
    let offset = start + i * type_length
    out.push(Bytes::makei(type_length, fn(j) { data[offset + j] }))
  }
  out
}

///|
fn encode_plain_fixed_len_byte_array(
  values : Array[Bytes],
  type_length : Int32,
) -> Bytes raise ParquetError {
  let buf = Buffer(capacity=values.length() * type_length)
  for b in values {
    if b.length() != type_length {
      raise SchemaError(
        "fixed-length byte array element length \{b.length()} != expected \{type_length}",
      )
    }
    buf.write_bytesview(b)
  }
  buf.to_bytes()
}

///|
/// Decodes dictionary-encoded indices: 1-byte bit-width followed by
/// RLE/Bit-Packing hybrid stream.
fn decode_dictionary_indices(
  data : Bytes,
  start : Int32,
  end : Int32,
  count : Int32,
) -> Array[Int32] raise ParquetError {
  if count == 0 {
    return []
  }
  if start >= end {
    raise UnexpectedEof("unexpected EOF reading dictionary index bit width")
  }
  let bit_width = data[start].to_int()
  rle_decode_hybrid(data, start + 1, end, bit_width, count)
}
