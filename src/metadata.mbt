///|
/// Apache Parquet metadata structures and Thrift Compact Protocol codecs.

///|
#derive(Debug, Eq)
pub(all) enum PhysicalType {
  Boolean
  Int32
  Int64
  Int96
  Float
  Double
  ByteArray
  FixedLenByteArray
}

///|
fn physical_type_from_code(code : Int32) -> PhysicalType raise ParquetError {
  match code {
    0 => Boolean
    1 => Int32
    2 => Int64
    3 => Int96
    4 => Float
    5 => Double
    6 => ByteArray
    7 => FixedLenByteArray
    _ => raise InvalidFormat("unknown Parquet physical type code: \{code}")
  }
}

///|
fn physical_type_to_code(t : PhysicalType) -> Int32 {
  match t {
    Boolean => 0
    Int32 => 1
    Int64 => 2
    Int96 => 3
    Float => 4
    Double => 5
    ByteArray => 6
    FixedLenByteArray => 7
  }
}

///|
#derive(Debug, Eq)
pub(all) enum RepetitionType {
  Required
  Optional
  Repeated
}

///|
fn repetition_type_from_code(code : Int32) -> RepetitionType raise ParquetError {
  match code {
    0 => Required
    1 => Optional
    2 => Repeated
    _ => raise InvalidFormat("unknown Parquet repetition type code: \{code}")
  }
}

///|
fn repetition_type_to_code(r : RepetitionType) -> Int32 {
  match r {
    Required => 0
    Optional => 1
    Repeated => 2
  }
}

///|
#derive(Debug, Eq)
pub(all) enum ConvertedType {
  Utf8
  Map
  MapKeyValue
  List
  Enum
  Decimal
  Date
  TimeMillis
  TimeMicros
  TimestampMillis
  TimestampMicros
  Uint8
  Uint16
  Uint32
  Uint64
  Int8
  Int16
  Int32
  Int64
  Json
  Bson
  Interval
  Unknown(Int32)
}

///|
fn converted_type_from_code(code : Int32) -> ConvertedType {
  match code {
    0 => Utf8
    1 => Map
    2 => MapKeyValue
    3 => List
    4 => Enum
    5 => Decimal
    6 => Date
    7 => TimeMillis
    8 => TimeMicros
    9 => TimestampMillis
    10 => TimestampMicros
    11 => Uint8
    12 => Uint16
    13 => Uint32
    14 => Uint64
    15 => Int8
    16 => Int16
    17 => Int32
    18 => Int64
    19 => Json
    20 => Bson
    21 => Interval
    _ => Unknown(code)
  }
}

///|
fn converted_type_to_code(c : ConvertedType) -> Int32 {
  match c {
    Utf8 => 0
    Map => 1
    MapKeyValue => 2
    List => 3
    Enum => 4
    Decimal => 5
    Date => 6
    TimeMillis => 7
    TimeMicros => 8
    TimestampMillis => 9
    TimestampMicros => 10
    Uint8 => 11
    Uint16 => 12
    Uint32 => 13
    Uint64 => 14
    Int8 => 15
    Int16 => 16
    Int32 => 17
    Int64 => 18
    Json => 19
    Bson => 20
    Interval => 21
    Unknown(code) => code
  }
}

///|
#derive(Debug, Eq)
pub(all) enum Encoding {
  Plain
  PlainDictionary
  Rle
  BitPacked
  DeltaBinaryPacked
  DeltaLengthByteArray
  DeltaByteArray
  RleDictionary
  ByteStreamSplit
  Unknown(Int32)
}

///|
fn encoding_from_code(code : Int32) -> Encoding {
  match code {
    0 => Plain
    2 => PlainDictionary
    3 => Rle
    4 => BitPacked
    5 => DeltaBinaryPacked
    6 => DeltaLengthByteArray
    7 => DeltaByteArray
    8 => RleDictionary
    9 => ByteStreamSplit
    _ => Unknown(code)
  }
}

///|
fn encoding_to_code(e : Encoding) -> Int32 {
  match e {
    Plain => 0
    PlainDictionary => 2
    Rle => 3
    BitPacked => 4
    DeltaBinaryPacked => 5
    DeltaLengthByteArray => 6
    DeltaByteArray => 7
    RleDictionary => 8
    ByteStreamSplit => 9
    Unknown(code) => code
  }
}

///|
#derive(Debug, Eq)
pub(all) enum CompressionCodec {
  Uncompressed
  Snappy
  Gzip
  Lzo
  Brotli
  Lz4
  Zstd
  Lz4Raw
}

///|
fn compression_codec_from_code(
  code : Int32,
) -> CompressionCodec raise ParquetError {
  match code {
    0 => Uncompressed
    1 => Snappy
    2 => Gzip
    3 => Lzo
    4 => Brotli
    5 => Lz4
    6 => Zstd
    7 => Lz4Raw
    _ => raise InvalidFormat("unknown Parquet compression codec code: \{code}")
  }
}

///|
fn compression_codec_to_code(c : CompressionCodec) -> Int32 {
  match c {
    Uncompressed => 0
    Snappy => 1
    Gzip => 2
    Lzo => 3
    Brotli => 4
    Lz4 => 5
    Zstd => 6
    Lz4Raw => 7
  }
}

///|
#derive(Debug, Eq)
pub(all) enum PageType {
  DataPage
  IndexPage
  DictionaryPage
  DataPageV2
}

///|
fn page_type_from_code(code : Int32) -> PageType raise ParquetError {
  match code {
    0 => DataPage
    1 => IndexPage
    2 => DictionaryPage
    3 => DataPageV2
    _ => raise InvalidFormat("unknown Parquet page type code: \{code}")
  }
}

///|
fn page_type_to_code(p : PageType) -> Int32 {
  match p {
    DataPage => 0
    IndexPage => 1
    DictionaryPage => 2
    DataPageV2 => 3
  }
}

///|
#derive(Debug, Eq)
pub(all) struct KeyValue {
  key : String
  value : String?
}

///|
#derive(Debug, Eq)
pub(all) struct Statistics {
  null_count : Int64?
  distinct_count : Int64?
  min_value : Bytes?
  max_value : Bytes?
}

///|
#derive(Debug, Eq)
pub(all) struct SchemaElement {
  physical_type : PhysicalType?
  type_length : Int32?
  repetition_type : RepetitionType?
  name : String
  num_children : Int32?
  converted_type : ConvertedType?
  scale : Int32?
  precision : Int32?
  field_id : Int32?
  is_string_logical_type : Bool
}

///|
#derive(Debug, Eq)
pub(all) struct ColumnMetaData {
  physical_type : PhysicalType
  encodings : Array[Encoding]
  path_in_schema : Array[String]
  codec : CompressionCodec
  num_values : Int64
  total_uncompressed_size : Int64
  total_compressed_size : Int64
  data_page_offset : Int64
  index_page_offset : Int64?
  dictionary_page_offset : Int64?
  statistics : Statistics?
}

///|
#derive(Debug, Eq)
pub(all) struct AesGcmV1 {
  aad_prefix : Bytes?
  aad_file_unique : Bytes?
  supply_aad_prefix : Bool?
}

///|
#derive(Debug, Eq)
pub(all) enum EncryptionAlgorithm {
  AesGcmV1(AesGcmV1)
  AesGcmCtrV1(AesGcmV1)
}

///|
#derive(Debug, Eq)
pub(all) struct FileCryptoMetaData {
  encryption_algorithm : EncryptionAlgorithm
  key_metadata : Bytes?
}

///|
#derive(Debug, Eq)
pub(all) struct EncryptionWithColumnKey {
  path_in_schema : Array[String]
  key_metadata : Bytes?
}

///|
#derive(Debug, Eq)
pub(all) enum ColumnCryptoMetaData {
  EncryptionWithFooterKey
  EncryptionWithColumnKey(EncryptionWithColumnKey)
}

///|
#derive(Debug, Eq)
pub(all) struct ColumnChunk {
  file_path : String?
  file_offset : Int64
  meta_data : ColumnMetaData?
  crypto_metadata : ColumnCryptoMetaData?
  encrypted_column_metadata : Bytes?
}

///|
#derive(Debug, Eq)
pub(all) struct RowGroup {
  columns : Array[ColumnChunk]
  total_byte_size : Int64
  num_rows : Int64
  file_offset : Int64?
  total_compressed_size : Int64?
  ordinal : Int32?
}

///|
#derive(Debug, Eq)
pub(all) struct FileMetaData {
  version : Int32
  schema : Array[SchemaElement]
  num_rows : Int64
  row_groups : Array[RowGroup]
  key_value_metadata : Array[KeyValue]
  created_by : String?
  encryption_algorithm : EncryptionAlgorithm?
  footer_signing_key_metadata : Bytes?
}

///|
#derive(Debug, Eq)
pub(all) struct DataPageHeader {
  num_values : Int32
  encoding : Encoding
  definition_level_encoding : Encoding
  repetition_level_encoding : Encoding
  statistics : Statistics?
}

///|
#derive(Debug, Eq)
pub(all) struct DictionaryPageHeader {
  num_values : Int32
  encoding : Encoding
  is_sorted : Bool?
}

///|
#derive(Debug, Eq)
pub(all) struct DataPageHeaderV2 {
  num_values : Int32
  num_nulls : Int32
  num_rows : Int32
  encoding : Encoding
  definition_levels_byte_length : Int32
  repetition_levels_byte_length : Int32
  is_compressed : Bool
  statistics : Statistics?
}

///|
#derive(Debug, Eq)
pub(all) struct PageHeader {
  page_type : PageType
  uncompressed_page_size : Int32
  compressed_page_size : Int32
  crc : Int32?
  data_page_header : DataPageHeader?
  dictionary_page_header : DictionaryPageHeader?
  data_page_header_v2 : DataPageHeaderV2?
}

///|
fn decode_key_value(r : ThriftReader) -> KeyValue raise ParquetError {
  let mut last_id = 0
  let mut key = ""
  let mut value : String? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, Binary) => key = r.read_string()
          (2, Binary) => value = Some(r.read_string())
          _ => r.skip_value(ft)
        }
      }
    }
  }
  { key, value, }
}

///|
fn encode_key_value(w : ThriftWriter, kv : KeyValue) -> Unit {
  let mut last = w.write_string_field(0, 1, kv.key)
  match kv.value {
    Some(v) => last = w.write_string_field(last, 2, v)
    None => ()
  }
  w.write_struct_end()
}

///|
fn decode_statistics(r : ThriftReader) -> Statistics raise ParquetError {
  let mut last_id = 0
  let mut null_count : Int64? = None
  let mut distinct_count : Int64? = None
  let mut min_value : Bytes? = None
  let mut max_value : Bytes? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (3, I64) => null_count = Some(r.read_i64())
          (4, I64) => distinct_count = Some(r.read_i64())
          (5, Binary) => max_value = Some(r.read_binary())
          (6, Binary) => min_value = Some(r.read_binary())
          _ => r.skip_value(ft)
        }
      }
    }
  }
  { null_count, distinct_count, min_value, max_value, }
}

///|
fn encode_statistics(w : ThriftWriter, st : Statistics) -> Unit {
  let mut last = 0
  match st.null_count {
    Some(n) => last = w.write_i64_field(last, 3, n)
    None => ()
  }
  match st.distinct_count {
    Some(n) => last = w.write_i64_field(last, 4, n)
    None => ()
  }
  match st.max_value {
    Some(b) => last = w.write_binary_field(last, 5, b)
    None => ()
  }
  match st.min_value {
    Some(b) => last = w.write_binary_field(last, 6, b)
    None => ()
  }
  w.write_struct_end()
}

///|
/// Inspects Parquet `LogicalType` union (SchemaElement field 10) to detect
/// `STRING` (union field 1), skipping all subfields cleanly.
fn decode_logical_type_is_string(r : ThriftReader) -> Bool raise ParquetError {
  let mut last_id = 0
  let mut is_string = false
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        if fid == 1 && ft == Struct {
          is_string = true
        }
        r.skip_value(ft)
      }
    }
  }
  is_string
}

///|
fn decode_schema_element(r : ThriftReader) -> SchemaElement raise ParquetError {
  let mut last_id = 0
  let mut physical_type : PhysicalType? = None
  let mut type_length : Int32? = None
  let mut repetition_type : RepetitionType? = None
  let mut name = ""
  let mut num_children : Int32? = None
  let mut converted_type : ConvertedType? = None
  let mut scale : Int32? = None
  let mut precision : Int32? = None
  let mut field_id : Int32? = None
  let mut is_string_logical_type = false
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, I32) =>
            physical_type = Some(physical_type_from_code(r.read_i32()))
          (2, I32) => type_length = Some(r.read_i32())
          (3, I32) =>
            repetition_type = Some(repetition_type_from_code(r.read_i32()))
          (4, Binary) => name = r.read_string()
          (5, I32) => num_children = Some(r.read_i32())
          (6, I32) =>
            converted_type = Some(converted_type_from_code(r.read_i32()))
          (7, I32) => scale = Some(r.read_i32())
          (8, I32) => precision = Some(r.read_i32())
          (9, I32) => field_id = Some(r.read_i32())
          (10, Struct) =>
            is_string_logical_type = decode_logical_type_is_string(r)
          _ => r.skip_value(ft)
        }
      }
    }
  }
  {
    physical_type,
    type_length,
    repetition_type,
    name,
    num_children,
    converted_type,
    scale,
    precision,
    field_id,
    is_string_logical_type,
  }
}

///|
fn encode_schema_element(w : ThriftWriter, elem : SchemaElement) -> Unit {
  let mut last = 0
  match elem.physical_type {
    Some(pt) => last = w.write_i32_field(last, 1, physical_type_to_code(pt))
    None => ()
  }
  match elem.type_length {
    Some(tl) => last = w.write_i32_field(last, 2, tl)
    None => ()
  }
  match elem.repetition_type {
    Some(rt) => last = w.write_i32_field(last, 3, repetition_type_to_code(rt))
    None => ()
  }
  last = w.write_string_field(last, 4, elem.name)
  match elem.num_children {
    Some(nc) => last = w.write_i32_field(last, 5, nc)
    None => ()
  }
  match elem.converted_type {
    Some(ct) => last = w.write_i32_field(last, 6, converted_type_to_code(ct))
    None => ()
  }
  match elem.scale {
    Some(s) => last = w.write_i32_field(last, 7, s)
    None => ()
  }
  match elem.precision {
    Some(p) => last = w.write_i32_field(last, 8, p)
    None => ()
  }
  match elem.field_id {
    Some(id) => last = w.write_i32_field(last, 9, id)
    None => ()
  }
  if elem.is_string_logical_type {
    last = w.write_field_header(last, 10, Struct)
    let _ = w.write_field_header(0, 1, Struct)
    w.write_struct_end()
    w.write_struct_end()
  }
  w.write_struct_end()
}

///|
fn decode_column_metadata(
  r : ThriftReader,
) -> ColumnMetaData raise ParquetError {
  let mut last_id = 0
  let mut physical_type : PhysicalType = Int32
  let encodings : Array[Encoding] = []
  let path_in_schema : Array[String] = []
  let mut codec : CompressionCodec = Uncompressed
  let mut num_values : Int64 = 0L
  let mut total_uncompressed_size : Int64 = 0L
  let mut total_compressed_size : Int64 = 0L
  let mut data_page_offset : Int64 = 0L
  let mut index_page_offset : Int64? = None
  let mut dictionary_page_offset : Int64? = None
  let mut statistics : Statistics? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, I32) => physical_type = physical_type_from_code(r.read_i32())
          (2, List) => {
            let (_, count) = r.read_list_header()
            for _ in 0..<count {
              encodings.push(encoding_from_code(r.read_i32()))
            }
          }
          (3, List) => {
            let (_, count) = r.read_list_header()
            for _ in 0..<count {
              path_in_schema.push(r.read_string())
            }
          }
          (4, I32) => codec = compression_codec_from_code(r.read_i32())
          (5, I64) => num_values = r.read_i64()
          (6, I64) => total_uncompressed_size = r.read_i64()
          (7, I64) => total_compressed_size = r.read_i64()
          (9, I64) => data_page_offset = r.read_i64()
          (10, I64) => index_page_offset = Some(r.read_i64())
          (11, I64) => dictionary_page_offset = Some(r.read_i64())
          (12, Struct) => statistics = Some(decode_statistics(r))
          _ => r.skip_value(ft)
        }
      }
    }
  }
  {
    physical_type,
    encodings,
    path_in_schema,
    codec,
    num_values,
    total_uncompressed_size,
    total_compressed_size,
    data_page_offset,
    index_page_offset,
    dictionary_page_offset,
    statistics,
  }
}

///|
fn encode_column_metadata(w : ThriftWriter, cm : ColumnMetaData) -> Unit {
  let mut last = w.write_i32_field(
    0,
    1,
    physical_type_to_code(cm.physical_type),
  )
  last = w.write_field_header(last, 2, List)
  w.write_list_header(I32, cm.encodings.length())
  for enc in cm.encodings {
    w.write_i32(encoding_to_code(enc))
  }
  last = w.write_field_header(last, 3, List)
  w.write_list_header(Binary, cm.path_in_schema.length())
  for seg in cm.path_in_schema {
    w.write_string(seg)
  }
  last = w.write_i32_field(last, 4, compression_codec_to_code(cm.codec))
  last = w.write_i64_field(last, 5, cm.num_values)
  last = w.write_i64_field(last, 6, cm.total_uncompressed_size)
  last = w.write_i64_field(last, 7, cm.total_compressed_size)
  last = w.write_i64_field(last, 9, cm.data_page_offset)
  match cm.index_page_offset {
    Some(off) => last = w.write_i64_field(last, 10, off)
    None => ()
  }
  match cm.dictionary_page_offset {
    Some(off) => last = w.write_i64_field(last, 11, off)
    None => ()
  }
  match cm.statistics {
    Some(st) => {
      last = w.write_field_header(last, 12, Struct)
      encode_statistics(w, st)
    }
    None => ()
  }
  w.write_struct_end()
}

///|
fn decode_aes_gcm_v1(r : ThriftReader) -> AesGcmV1 raise ParquetError {
  let mut last_id = 0
  let mut aad_prefix : Bytes? = None
  let mut aad_file_unique : Bytes? = None
  let mut supply_aad_prefix : Bool? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, Binary) => aad_prefix = Some(r.read_binary())
          (2, Binary) => aad_file_unique = Some(r.read_binary())
          (3, BoolTrue) => supply_aad_prefix = Some(true)
          (3, BoolFalse) => supply_aad_prefix = Some(false)
          _ => r.skip_value(ft)
        }
      }
    }
  }
  { aad_prefix, aad_file_unique, supply_aad_prefix, }
}

///|
fn encode_aes_gcm_v1(w : ThriftWriter, gcm : AesGcmV1) -> Unit {
  let mut last = 0
  match gcm.aad_prefix {
    Some(p) => last = w.write_binary_field(last, 1, p)
    None => ()
  }
  match gcm.aad_file_unique {
    Some(u) => last = w.write_binary_field(last, 2, u)
    None => ()
  }
  match gcm.supply_aad_prefix {
    Some(s) => last = w.write_bool_field(last, 3, s)
    None => ()
  }
  w.write_struct_end()
}

///|
fn decode_encryption_algorithm(
  r : ThriftReader,
) -> EncryptionAlgorithm raise ParquetError {
  let mut last_id = 0
  let mut result : EncryptionAlgorithm? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, Struct) => result = Some(AesGcmV1(decode_aes_gcm_v1(r)))
          (2, Struct) => result = Some(AesGcmCtrV1(decode_aes_gcm_v1(r)))
          _ => r.skip_value(ft)
        }
      }
    }
  }
  match result {
    Some(alg) => alg
    None => raise InvalidFormat("EncryptionAlgorithm union is empty")
  }
}

///|
fn encode_encryption_algorithm(
  w : ThriftWriter,
  alg : EncryptionAlgorithm,
) -> Unit {
  match alg {
    AesGcmV1(gcm) => {
      let _ = w.write_field_header(0, 1, Struct)
      encode_aes_gcm_v1(w, gcm)
    }
    AesGcmCtrV1(gcm) => {
      let _ = w.write_field_header(0, 2, Struct)
      encode_aes_gcm_v1(w, gcm)
    }
  }
  w.write_struct_end()
}

///|
fn decode_file_crypto_metadata(
  r : ThriftReader,
) -> FileCryptoMetaData raise ParquetError {
  let mut last_id = 0
  let mut alg : EncryptionAlgorithm? = None
  let mut key_metadata : Bytes? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, Struct) => alg = Some(decode_encryption_algorithm(r))
          (2, Binary) => key_metadata = Some(r.read_binary())
          _ => r.skip_value(ft)
        }
      }
    }
  }
  let encryption_algorithm = match alg {
    Some(a) => a
    None =>
      raise InvalidFormat("FileCryptoMetaData missing encryption_algorithm")
  }
  { encryption_algorithm, key_metadata, }
}

///|
fn encode_file_crypto_metadata(
  w : ThriftWriter,
  fcm : FileCryptoMetaData,
) -> Unit {
  let mut last = w.write_field_header(0, 1, Struct)
  encode_encryption_algorithm(w, fcm.encryption_algorithm)
  match fcm.key_metadata {
    Some(km) => last = w.write_binary_field(last, 2, km)
    None => ()
  }
  w.write_struct_end()
}

///|
fn decode_encryption_with_column_key(
  r : ThriftReader,
) -> EncryptionWithColumnKey raise ParquetError {
  let mut last_id = 0
  let path_in_schema : Array[String] = []
  let mut key_metadata : Bytes? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, List) => {
            let (_, count) = r.read_list_header()
            for _ in 0..<count {
              path_in_schema.push(r.read_string())
            }
          }
          (2, Binary) => key_metadata = Some(r.read_binary())
          _ => r.skip_value(ft)
        }
      }
    }
  }
  { path_in_schema, key_metadata, }
}

///|
fn encode_encryption_with_column_key(
  w : ThriftWriter,
  eck : EncryptionWithColumnKey,
) -> Unit {
  let mut last = w.write_field_header(0, 1, List)
  w.write_list_header(Binary, eck.path_in_schema.length())
  for seg in eck.path_in_schema {
    w.write_string(seg)
  }
  match eck.key_metadata {
    Some(km) => last = w.write_binary_field(last, 2, km)
    None => ()
  }
  w.write_struct_end()
}

///|
fn decode_column_crypto_metadata(
  r : ThriftReader,
) -> ColumnCryptoMetaData raise ParquetError {
  let mut last_id = 0
  let mut result : ColumnCryptoMetaData? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, Struct) => {
            r.skip_value(Struct)
            result = Some(EncryptionWithFooterKey)
          }
          (2, Struct) =>
            result = Some(
              EncryptionWithColumnKey(decode_encryption_with_column_key(r)),
            )
          _ => r.skip_value(ft)
        }
      }
    }
  }
  match result {
    Some(c) => c
    None => raise InvalidFormat("ColumnCryptoMetaData union is empty")
  }
}

///|
fn encode_column_crypto_metadata(
  w : ThriftWriter,
  ccm : ColumnCryptoMetaData,
) -> Unit {
  match ccm {
    EncryptionWithFooterKey => {
      let _ = w.write_field_header(0, 1, Struct)
      w.write_struct_end()
    }
    EncryptionWithColumnKey(eck) => {
      let _ = w.write_field_header(0, 2, Struct)
      encode_encryption_with_column_key(w, eck)
    }
  }
  w.write_struct_end()
}

///|
fn decode_column_chunk(r : ThriftReader) -> ColumnChunk raise ParquetError {
  let mut last_id = 0
  let mut file_path : String? = None
  let mut file_offset : Int64 = 0L
  let mut meta_data : ColumnMetaData? = None
  let mut crypto_metadata : ColumnCryptoMetaData? = None
  let mut encrypted_column_metadata : Bytes? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, Binary) => file_path = Some(r.read_string())
          (2, I64) => file_offset = r.read_i64()
          (3, Struct) => meta_data = Some(decode_column_metadata(r))
          (8, Struct) =>
            crypto_metadata = Some(decode_column_crypto_metadata(r))
          (9, Binary) => encrypted_column_metadata = Some(r.read_binary())
          _ => r.skip_value(ft)
        }
      }
    }
  }
  {
    file_path,
    file_offset,
    meta_data,
    crypto_metadata,
    encrypted_column_metadata,
  }
}

///|
fn encode_column_chunk(w : ThriftWriter, cc : ColumnChunk) -> Unit {
  let mut last = 0
  match cc.file_path {
    Some(fp) => last = w.write_string_field(last, 1, fp)
    None => ()
  }
  last = w.write_i64_field(last, 2, cc.file_offset)
  match cc.meta_data {
    Some(md) => {
      last = w.write_field_header(last, 3, Struct)
      encode_column_metadata(w, md)
    }
    None => ()
  }
  match cc.crypto_metadata {
    Some(cm) => {
      last = w.write_field_header(last, 8, Struct)
      encode_column_crypto_metadata(w, cm)
    }
    None => ()
  }
  match cc.encrypted_column_metadata {
    Some(ecm) => last = w.write_binary_field(last, 9, ecm)
    None => ()
  }
  w.write_struct_end()
}

///|
fn decode_row_group(r : ThriftReader) -> RowGroup raise ParquetError {
  let mut last_id = 0
  let columns : Array[ColumnChunk] = []
  let mut total_byte_size : Int64 = 0L
  let mut num_rows : Int64 = 0L
  let mut file_offset : Int64? = None
  let mut total_compressed_size : Int64? = None
  let mut ordinal : Int32? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, List) => {
            let (_, count) = r.read_list_header()
            for _ in 0..<count {
              columns.push(decode_column_chunk(r))
            }
          }
          (2, I64) => total_byte_size = r.read_i64()
          (3, I64) => num_rows = r.read_i64()
          (5, I64) => file_offset = Some(r.read_i64())
          (6, I64) => total_compressed_size = Some(r.read_i64())
          (7, I16) => ordinal = Some(r.read_i16())
          _ => r.skip_value(ft)
        }
      }
    }
  }
  {
    columns,
    total_byte_size,
    num_rows,
    file_offset,
    total_compressed_size,
    ordinal,
  }
}

///|
fn encode_row_group(w : ThriftWriter, rg : RowGroup) -> Unit {
  let mut last = w.write_field_header(0, 1, List)
  w.write_list_header(Struct, rg.columns.length())
  for col in rg.columns {
    encode_column_chunk(w, col)
  }
  last = w.write_i64_field(last, 2, rg.total_byte_size)
  last = w.write_i64_field(last, 3, rg.num_rows)
  match rg.file_offset {
    Some(off) => last = w.write_i64_field(last, 5, off)
    None => ()
  }
  match rg.total_compressed_size {
    Some(sz) => last = w.write_i64_field(last, 6, sz)
    None => ()
  }
  match rg.ordinal {
    Some(ord) => last = w.write_i16_field(last, 7, ord)
    None => ()
  }
  w.write_struct_end()
}

///|
fn decode_file_metadata(r : ThriftReader) -> FileMetaData raise ParquetError {
  let mut last_id = 0
  let mut version = 1
  let schema : Array[SchemaElement] = []
  let mut num_rows : Int64 = 0L
  let row_groups : Array[RowGroup] = []
  let key_value_metadata : Array[KeyValue] = []
  let mut created_by : String? = None
  let mut encryption_algorithm : EncryptionAlgorithm? = None
  let mut footer_signing_key_metadata : Bytes? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, I32) => version = r.read_i32()
          (2, List) => {
            let (_, count) = r.read_list_header()
            for _ in 0..<count {
              schema.push(decode_schema_element(r))
            }
          }
          (3, I64) => num_rows = r.read_i64()
          (4, List) => {
            let (_, count) = r.read_list_header()
            for _ in 0..<count {
              row_groups.push(decode_row_group(r))
            }
          }
          (5, List) => {
            let (_, count) = r.read_list_header()
            for _ in 0..<count {
              key_value_metadata.push(decode_key_value(r))
            }
          }
          (6, Binary) => created_by = Some(r.read_string())
          (8, Struct) =>
            encryption_algorithm = Some(decode_encryption_algorithm(r))
          (9, Binary) => footer_signing_key_metadata = Some(r.read_binary())
          _ => r.skip_value(ft)
        }
      }
    }
  }
  {
    version,
    schema,
    num_rows,
    row_groups,
    key_value_metadata,
    created_by,
    encryption_algorithm,
    footer_signing_key_metadata,
  }
}

///|
fn encode_file_metadata(w : ThriftWriter, fm : FileMetaData) -> Unit {
  let mut last = w.write_i32_field(0, 1, fm.version)
  last = w.write_field_header(last, 2, List)
  w.write_list_header(Struct, fm.schema.length())
  for elem in fm.schema {
    encode_schema_element(w, elem)
  }
  last = w.write_i64_field(last, 3, fm.num_rows)
  last = w.write_field_header(last, 4, List)
  w.write_list_header(Struct, fm.row_groups.length())
  for rg in fm.row_groups {
    encode_row_group(w, rg)
  }
  if !fm.key_value_metadata.is_empty() {
    last = w.write_field_header(last, 5, List)
    w.write_list_header(Struct, fm.key_value_metadata.length())
    for kv in fm.key_value_metadata {
      encode_key_value(w, kv)
    }
  }
  match fm.created_by {
    Some(cb) => last = w.write_string_field(last, 6, cb)
    None => ()
  }
  match fm.encryption_algorithm {
    Some(alg) => {
      last = w.write_field_header(last, 8, Struct)
      encode_encryption_algorithm(w, alg)
    }
    None => ()
  }
  match fm.footer_signing_key_metadata {
    Some(km) => last = w.write_binary_field(last, 9, km)
    None => ()
  }
  w.write_struct_end()
}

///|
fn decode_data_page_header(
  r : ThriftReader,
) -> DataPageHeader raise ParquetError {
  let mut last_id = 0
  let mut num_values = 0
  let mut encoding : Encoding = Plain
  let mut definition_level_encoding : Encoding = Rle
  let mut repetition_level_encoding : Encoding = Rle
  let mut statistics : Statistics? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, I32) => num_values = r.read_i32()
          (2, I32) => encoding = encoding_from_code(r.read_i32())
          (3, I32) =>
            definition_level_encoding = encoding_from_code(r.read_i32())
          (4, I32) =>
            repetition_level_encoding = encoding_from_code(r.read_i32())
          (5, Struct) => statistics = Some(decode_statistics(r))
          _ => r.skip_value(ft)
        }
      }
    }
  }
  {
    num_values,
    encoding,
    definition_level_encoding,
    repetition_level_encoding,
    statistics,
  }
}

///|
fn encode_data_page_header(w : ThriftWriter, hdr : DataPageHeader) -> Unit {
  let mut last = w.write_i32_field(0, 1, hdr.num_values)
  last = w.write_i32_field(last, 2, encoding_to_code(hdr.encoding))
  last = w.write_i32_field(
    last,
    3,
    encoding_to_code(hdr.definition_level_encoding),
  )
  last = w.write_i32_field(
    last,
    4,
    encoding_to_code(hdr.repetition_level_encoding),
  )
  match hdr.statistics {
    Some(st) => {
      last = w.write_field_header(last, 5, Struct)
      encode_statistics(w, st)
    }
    None => ()
  }
  w.write_struct_end()
}

///|
fn decode_dictionary_page_header(
  r : ThriftReader,
) -> DictionaryPageHeader raise ParquetError {
  let mut last_id = 0
  let mut num_values = 0
  let mut encoding : Encoding = Plain
  let mut is_sorted : Bool? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, I32) => num_values = r.read_i32()
          (2, I32) => encoding = encoding_from_code(r.read_i32())
          (3, BoolTrue) => is_sorted = Some(true)
          (3, BoolFalse) => is_sorted = Some(false)
          _ => r.skip_value(ft)
        }
      }
    }
  }
  { num_values, encoding, is_sorted, }
}

///|
fn decode_data_page_header_v2(
  r : ThriftReader,
) -> DataPageHeaderV2 raise ParquetError {
  let mut last_id = 0
  let mut num_values = 0
  let mut num_nulls = 0
  let mut num_rows = 0
  let mut encoding : Encoding = Plain
  let mut definition_levels_byte_length = 0
  let mut repetition_levels_byte_length = 0
  let mut is_compressed = true
  let mut statistics : Statistics? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, I32) => num_values = r.read_i32()
          (2, I32) => num_nulls = r.read_i32()
          (3, I32) => num_rows = r.read_i32()
          (4, I32) => encoding = encoding_from_code(r.read_i32())
          (5, I32) => definition_levels_byte_length = r.read_i32()
          (6, I32) => repetition_levels_byte_length = r.read_i32()
          (7, BoolTrue) => is_compressed = true
          (7, BoolFalse) => is_compressed = false
          (8, Struct) => statistics = Some(decode_statistics(r))
          _ => r.skip_value(ft)
        }
      }
    }
  }
  {
    num_values,
    num_nulls,
    num_rows,
    encoding,
    definition_levels_byte_length,
    repetition_levels_byte_length,
    is_compressed,
    statistics,
  }
}

///|
fn decode_page_header(r : ThriftReader) -> PageHeader raise ParquetError {
  let mut last_id = 0
  let mut page_type : PageType = DataPage
  let mut uncompressed_page_size = 0
  let mut compressed_page_size = 0
  let mut crc : Int32? = None
  let mut data_page_header : DataPageHeader? = None
  let mut dictionary_page_header : DictionaryPageHeader? = None
  let mut data_page_header_v2 : DataPageHeaderV2? = None
  while true {
    match r.read_field_header(last_id) {
      None => break
      Some((fid, ft)) => {
        last_id = fid
        match (fid, ft) {
          (1, I32) => page_type = page_type_from_code(r.read_i32())
          (2, I32) => uncompressed_page_size = r.read_i32()
          (3, I32) => compressed_page_size = r.read_i32()
          (4, I32) => crc = Some(r.read_i32())
          (5, Struct) => data_page_header = Some(decode_data_page_header(r))
          (7, Struct) =>
            dictionary_page_header = Some(decode_dictionary_page_header(r))
          (8, Struct) =>
            data_page_header_v2 = Some(decode_data_page_header_v2(r))
          _ => r.skip_value(ft)
        }
      }
    }
  }
  {
    page_type,
    uncompressed_page_size,
    compressed_page_size,
    crc,
    data_page_header,
    dictionary_page_header,
    data_page_header_v2,
  }
}

///|
fn encode_page_header(w : ThriftWriter, hdr : PageHeader) -> Unit {
  let mut last = w.write_i32_field(0, 1, page_type_to_code(hdr.page_type))
  last = w.write_i32_field(last, 2, hdr.uncompressed_page_size)
  last = w.write_i32_field(last, 3, hdr.compressed_page_size)
  match hdr.crc {
    Some(c) => last = w.write_i32_field(last, 4, c)
    None => ()
  }
  match hdr.data_page_header {
    Some(dph) => {
      last = w.write_field_header(last, 5, Struct)
      encode_data_page_header(w, dph)
    }
    None => ()
  }
  w.write_struct_end()
}

///|
pub fn CompressionCodec::name(self : CompressionCodec) -> String {
  match self {
    Uncompressed => "UNCOMPRESSED"
    Snappy => "SNAPPY"
    Gzip => "GZIP"
    Lzo => "LZO"
    Brotli => "BROTLI"
    Lz4 => "LZ4"
    Zstd => "ZSTD"
    Lz4Raw => "LZ4_RAW"
  }
}

///|
pub fn Encoding::name(self : Encoding) -> String {
  match self {
    Plain => "PLAIN"
    PlainDictionary => "PLAIN_DICTIONARY"
    Rle => "RLE"
    BitPacked => "BIT_PACKED"
    DeltaBinaryPacked => "DELTA_BINARY_PACKED"
    DeltaLengthByteArray => "DELTA_LENGTH_BYTE_ARRAY"
    DeltaByteArray => "DELTA_BYTE_ARRAY"
    RleDictionary => "RLE_DICTIONARY"
    ByteStreamSplit => "BYTE_STREAM_SPLIT"
    Unknown(code) => "UNKNOWN(\{code})"
  }
}
