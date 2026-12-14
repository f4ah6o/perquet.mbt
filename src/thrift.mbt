///|
/// Apache Thrift Compact Protocol reader and writer used by Parquet metadata
/// and page headers.

///|
/// Thrift Compact Protocol wire type IDs.
#derive(Debug, Eq)
pub(all) enum ThriftType {
  Stop // 0
  BoolTrue // 1
  BoolFalse // 2
  Byte // 3
  I16 // 4
  I32 // 5
  I64 // 6
  Double // 7
  Binary // 8
  List // 9
  Set // 10
  Map // 11
  Struct // 12
}

///|
fn thrift_type_from_code(code : Int32) -> ThriftType raise ParquetError {
  match code {
    0 => Stop
    1 => BoolTrue
    2 => BoolFalse
    3 => Byte
    4 => I16
    5 => I32
    6 => I64
    7 => Double
    8 => Binary
    9 => List
    10 => Set
    11 => Map
    12 => Struct
    _ => raise InvalidThrift("unknown Thrift compact type code: \{code}")
  }
}

///|
fn thrift_type_to_code(t : ThriftType) -> Int32 {
  match t {
    Stop => 0
    BoolTrue => 1
    BoolFalse => 2
    Byte => 3
    I16 => 4
    I32 => 5
    I64 => 6
    Double => 7
    Binary => 8
    List => 9
    Set => 10
    Map => 11
    Struct => 12
  }
}

///|
priv struct ThriftReader {
  data : Bytes
  mut pos : Int32
  end : Int32
}

///|
fn ThriftReader::new(data : Bytes, start : Int32, end : Int32) -> ThriftReader {
  { data, pos: start, end, }
}

///|
fn ThriftReader::read_u8(self : ThriftReader) -> Int32 raise ParquetError {
  if self.pos >= self.end {
    raise UnexpectedEof("unexpected EOF reading Thrift byte at \{self.pos}")
  }
  let b = self.data[self.pos].to_int()
  self.pos += 1
  b
}

///|
fn ThriftReader::read_bytes_slice(
  self : ThriftReader,
  len : Int32,
) -> Bytes raise ParquetError {
  if len < 0 || self.pos + len > self.end {
    raise UnexpectedEof(
      "unexpected EOF reading \{len} Thrift bytes at \{self.pos}",
    )
  }
  let start = self.pos
  self.pos += len
  Bytes::makei(len, fn(i) { self.data[start + i] })
}

///|
fn ThriftReader::read_varint_u64(
  self : ThriftReader,
) -> UInt64 raise ParquetError {
  let mut result : UInt64 = 0UL
  let mut shift = 0
  while true {
    if shift >= 70 {
      raise InvalidThrift("varint overflow")
    }
    let b = self.read_u8()
    result = result | ((b & 0x7F).to_uint64() << shift)
    if (b & 0x80) == 0 {
      break
    }
    shift += 7
  }
  result
}

///|
fn ThriftReader::read_varint_u32(
  self : ThriftReader,
) -> UInt32 raise ParquetError {
  let v = self.read_varint_u64()
  v.to_uint()
}

///|
fn zigzag_decode_i32(n : UInt32) -> Int32 {
  let shifted = (n >> 1).reinterpret_as_int()
  let sign = -(n & 1U).reinterpret_as_int()
  shifted ^ sign
}

///|
fn zigzag_decode_i64(n : UInt64) -> Int64 {
  let shifted = (n >> 1).reinterpret_as_int64()
  let sign = -(n & 1UL).reinterpret_as_int64()
  shifted ^ sign
}

///|
fn zigzag_encode_i32(n : Int32) -> UInt32 {
  ((n << 1) ^ (n >> 31)).reinterpret_as_uint()
}

///|
fn zigzag_encode_i64(n : Int64) -> UInt64 {
  ((n << 1) ^ (n >> 63)).reinterpret_as_uint64()
}

///|
fn ThriftReader::read_i16(self : ThriftReader) -> Int32 raise ParquetError {
  zigzag_decode_i32(self.read_varint_u32())
}

///|
fn ThriftReader::read_i32(self : ThriftReader) -> Int32 raise ParquetError {
  zigzag_decode_i32(self.read_varint_u32())
}

///|
fn ThriftReader::read_i64(self : ThriftReader) -> Int64 raise ParquetError {
  zigzag_decode_i64(self.read_varint_u64())
}

///|
fn ThriftReader::read_double(self : ThriftReader) -> Double raise ParquetError {
  if self.pos + 8 > self.end {
    raise UnexpectedEof("unexpected EOF reading Thrift double")
  }
  let mut bits : UInt64 = 0UL
  for i in 0..<8 {
    bits = bits | (self.data[self.pos + i].to_int().to_uint64() << (i * 8))
  }
  self.pos += 8
  bits.reinterpret_as_double()
}

///|
fn ThriftReader::read_binary(self : ThriftReader) -> Bytes raise ParquetError {
  let len = self.read_varint_u32().reinterpret_as_int()
  self.read_bytes_slice(len)
}

///|
fn ThriftReader::read_string(self : ThriftReader) -> String raise ParquetError {
  let raw = self.read_binary()
  @utf8.decode_lossy(raw)
}

///|
/// Reads the next struct field header. Returns `(field_id, field_type)` or `None`
/// on `Stop` (0x00).
fn ThriftReader::read_field_header(
  self : ThriftReader,
  last_field_id : Int32,
) -> (Int32, ThriftType)? raise ParquetError {
  let header = self.read_u8()
  if header == 0 {
    return None
  }
  let type_code = header & 0x0F
  let delta = (header >> 4) & 0x0F
  let field_id = if delta == 0 {
    self.read_i16()
  } else {
    last_field_id + delta
  }
  let ftype = thrift_type_from_code(type_code)
  Some((field_id, ftype))
}

///|
/// Reads a list or set header, returning `(element_type, count)`.
fn ThriftReader::read_list_header(
  self : ThriftReader,
) -> (ThriftType, Int32) raise ParquetError {
  let header = self.read_u8()
  let elem_type = thrift_type_from_code(header & 0x0F)
  let size_nibble = (header >> 4) & 0x0F
  let count = if size_nibble == 15 {
    self.read_varint_u32().reinterpret_as_int()
  } else {
    size_nibble
  }
  (elem_type, count)
}

///|
/// Skips a Thrift Compact value of the given wire type for forward compatibility.
fn ThriftReader::skip_value(
  self : ThriftReader,
  ftype : ThriftType,
) -> Unit raise ParquetError {
  match ftype {
    Stop | BoolTrue | BoolFalse => ()
    Byte => ignore(self.read_u8())
    I16 | I32 => ignore(self.read_varint_u32())
    I64 => ignore(self.read_varint_u64())
    Double => ignore(self.read_double())
    Binary => ignore(self.read_binary())
    List | Set => {
      let (elem_type, count) = self.read_list_header()
      for _ in 0..<count {
        match elem_type {
          BoolTrue | BoolFalse => ignore(self.read_u8())
          _ => self.skip_value(elem_type)
        }
      }
    }
    Map => {
      let count = self.read_varint_u32().reinterpret_as_int()
      if count > 0 {
        let kv = self.read_u8()
        let key_type = thrift_type_from_code((kv >> 4) & 0x0F)
        let val_type = thrift_type_from_code(kv & 0x0F)
        for _ in 0..<count {
          match key_type {
            BoolTrue | BoolFalse => ignore(self.read_u8())
            _ => self.skip_value(key_type)
          }
          match val_type {
            BoolTrue | BoolFalse => ignore(self.read_u8())
            _ => self.skip_value(val_type)
          }
        }
      }
    }
    Struct => {
      let mut last_id = 0
      while true {
        match self.read_field_header(last_id) {
          None => break
          Some((fid, ft)) => {
            last_id = fid
            self.skip_value(ft)
          }
        }
      }
    }
  }
}

///|
priv struct ThriftWriter {
  buf : Buffer
}

///|
fn ThriftWriter::new() -> ThriftWriter {
  { buf: Buffer(), }
}

///|
fn ThriftWriter::to_bytes(self : ThriftWriter) -> Bytes {
  self.buf.to_bytes()
}

///|
fn ThriftWriter::write_u8(self : ThriftWriter, b : Int32) -> Unit {
  self.buf.write_byte((b & 0xFF).to_byte())
}

///|
fn ThriftWriter::write_varint_u64(self : ThriftWriter, value : UInt64) -> Unit {
  let mut v = value
  while true {
    if (v & 0xFFFFFFFFFFFFFF80UL) == 0UL {
      self.write_u8(v.to_int())
      break
    }
    self.write_u8((v & 0x7FUL).to_int() | 0x80)
    v = v >> 7
  }
}

///|
fn ThriftWriter::write_varint_u32(self : ThriftWriter, value : UInt32) -> Unit {
  self.write_varint_u64(value.to_uint64())
}

///|
fn ThriftWriter::write_i16(self : ThriftWriter, value : Int32) -> Unit {
  self.write_varint_u32(zigzag_encode_i32(value))
}

///|
fn ThriftWriter::write_i32(self : ThriftWriter, value : Int32) -> Unit {
  self.write_varint_u32(zigzag_encode_i32(value))
}

///|
fn ThriftWriter::write_i64(self : ThriftWriter, value : Int64) -> Unit {
  self.write_varint_u64(zigzag_encode_i64(value))
}

///|
fn ThriftWriter::write_binary(self : ThriftWriter, data : Bytes) -> Unit {
  self.write_varint_u32(data.length().reinterpret_as_uint())
  self.buf.write_bytesview(data)
}

///|
fn ThriftWriter::write_string(self : ThriftWriter, s : String) -> Unit {
  self.write_binary(@utf8.encode(s))
}

///|
fn ThriftWriter::write_field_header(
  self : ThriftWriter,
  last_field_id : Int32,
  field_id : Int32,
  ftype : ThriftType,
) -> Int32 {
  let delta = field_id - last_field_id
  let type_code = thrift_type_to_code(ftype)
  if delta > 0 && delta <= 15 {
    self.write_u8((delta << 4) | type_code)
  } else {
    self.write_u8(type_code)
    self.write_i16(field_id)
  }
  field_id
}

///|
fn ThriftWriter::write_i32_field(
  self : ThriftWriter,
  last_field_id : Int32,
  field_id : Int32,
  value : Int32,
) -> Int32 {
  let next = self.write_field_header(last_field_id, field_id, I32)
  self.write_i32(value)
  next
}

///|
fn ThriftWriter::write_i64_field(
  self : ThriftWriter,
  last_field_id : Int32,
  field_id : Int32,
  value : Int64,
) -> Int32 {
  let next = self.write_field_header(last_field_id, field_id, I64)
  self.write_i64(value)
  next
}

///|
fn ThriftWriter::write_string_field(
  self : ThriftWriter,
  last_field_id : Int32,
  field_id : Int32,
  value : String,
) -> Int32 {
  let next = self.write_field_header(last_field_id, field_id, Binary)
  self.write_string(value)
  next
}

///|
fn ThriftWriter::write_binary_field(
  self : ThriftWriter,
  last_field_id : Int32,
  field_id : Int32,
  value : Bytes,
) -> Int32 {
  let next = self.write_field_header(last_field_id, field_id, Binary)
  self.write_binary(value)
  next
}

///|
fn ThriftWriter::write_list_header(
  self : ThriftWriter,
  elem_type : ThriftType,
  count : Int32,
) -> Unit {
  let code = thrift_type_to_code(elem_type)
  if count < 15 {
    self.write_u8((count << 4) | code)
  } else {
    self.write_u8(0xF0 | code)
    self.write_varint_u32(count.reinterpret_as_uint())
  }
}

///|
fn ThriftWriter::write_struct_end(self : ThriftWriter) -> Unit {
  self.write_u8(0)
}

///|
fn ThriftWriter::write_bool_field(
  self : ThriftWriter,
  last_field_id : Int32,
  field_id : Int32,
  value : Bool,
) -> Int32 {
  let ftype : ThriftType = if value { BoolTrue } else { BoolFalse }
  self.write_field_header(last_field_id, field_id, ftype)
}

///|
fn ThriftWriter::write_i16_field(
  self : ThriftWriter,
  last_id : Int32,
  field_id : Int32,
  value : Int32,
) -> Int32 {
  let id = self.write_field_header(last_id, field_id, I16)
  self.write_i16(value)
  id
}
