///|
/// Apache Parquet file reader supporting FileMetaData inspection, full table
/// decoding, and column projection across multiple row groups.

///|
fn check_magic(data : Bytes, offset : Int32) -> Bool {
  if offset < 0 || offset + 4 > data.length() {
    return false
  }
  data[offset] == b'P' &&
  data[offset + 1] == b'A' &&
  data[offset + 2] == b'R' &&
  data[offset + 3] == b'1'
}

///|
/// Parses only the Parquet footer (`FileMetaData`) without decoding any page
/// payloads.
pub fn read_metadata(data : Bytes) -> FileMetaData raise ParquetError {
  let len = data.length()
  if len < 12 {
    raise InvalidMagic("file too short to be a Parquet file (\{len} bytes)")
  }
  if !check_magic(data, 0) {
    raise InvalidMagic("missing leading PAR1 magic bytes")
  }
  if !check_magic(data, len - 4) {
    raise InvalidMagic("missing trailing PAR1 magic bytes")
  }
  let footer_len = read_le_i32(data, len - 8)
  if footer_len < 0 || 8 + footer_len + 4 > len {
    raise InvalidFormat("invalid Parquet footer length: \{footer_len}")
  }
  let footer_start = len - 8 - footer_len
  let reader = ThriftReader::new(data, footer_start, len - 8)
  decode_file_metadata(reader)
}

///|
fn decompress_page(
  codec : CompressionCodec,
  raw : Bytes,
  uncompressed_size : Int32,
) -> Bytes raise ParquetError {
  match codec {
    Uncompressed => raw
    Snappy => {
      let decoded = snappy_decompress(raw)
      if decoded.length() != uncompressed_size {
        raise CompressionError(
          "Snappy page size mismatch: got \{decoded.length()}, expected \{uncompressed_size}",
        )
      }
      decoded
    }
    _ =>
      raise UnsupportedFeature(
        "compression codec \{codec.name()} is not supported yet (supported: Uncompressed, Snappy)",
      )
  }
}

///|
priv enum DictValues {
  DictBool(Array[Bool])
  DictInt32(Array[Int32])
  DictInt64(Array[Int64])
  DictFloat(Array[Float])
  DictDouble(Array[Double])
  DictBytes(Array[Bytes])
}

///|
fn decode_dict_values(
  physical_type : PhysicalType,
  type_length : Int32?,
  data : Bytes,
  count : Int32,
) -> DictValues raise ParquetError {
  match physical_type {
    Boolean => DictBool(decode_plain_booleans(data, 0, data.length(), count))
    Int32 => DictInt32(decode_plain_int32(data, 0, data.length(), count))
    Int64 => DictInt64(decode_plain_int64(data, 0, data.length(), count))
    Float => DictFloat(decode_plain_float(data, 0, data.length(), count))
    Double => DictDouble(decode_plain_double(data, 0, data.length(), count))
    ByteArray =>
      DictBytes(decode_plain_byte_array(data, 0, data.length(), count))
    FixedLenByteArray => {
      let tl = match type_length {
        Some(n) => n
        None =>
          raise SchemaError(
            "FIXED_LEN_BYTE_ARRAY schema element missing type_length",
          )
      }
      DictBytes(
        decode_plain_fixed_len_byte_array(data, 0, data.length(), tl, count),
      )
    }
    Int96 => raise UnsupportedFeature("INT96 physical type is not supported")
  }
}

///|
priv enum ColumnBuilder {
  BoolBuilder(Array[Bool?])
  Int32Builder(Array[Int32?])
  Int64Builder(Array[Int64?])
  FloatBuilder(Array[Float?])
  DoubleBuilder(Array[Double?])
  StringBuilder(Array[String?])
  BytesBuilder(Array[Bytes?])
  FixedBytesBuilder(Int32, Array[Bytes?])
}

///|
fn make_column_builder(
  elem : SchemaElement,
) -> ColumnBuilder raise ParquetError {
  let pt = match elem.physical_type {
    Some(t) => t
    None =>
      raise SchemaError(
        "schema element '\{elem.name}' has no physical type (nested groups not supported)",
      )
  }
  match pt {
    Boolean => BoolBuilder([])
    Int32 => Int32Builder([])
    Int64 => Int64Builder([])
    Float => FloatBuilder([])
    Double => DoubleBuilder([])
    ByteArray => {
      let is_str = elem.is_string_logical_type ||
        elem.converted_type == Some(Utf8)
      if is_str {
        StringBuilder([])
      } else {
        BytesBuilder([])
      }
    }
    FixedLenByteArray => {
      let tl = match elem.type_length {
        Some(n) => n
        None =>
          raise SchemaError(
            "FIXED_LEN_BYTE_ARRAY column '\{elem.name}' missing type_length",
          )
      }
      FixedBytesBuilder(tl, [])
    }
    Int96 =>
      raise UnsupportedFeature(
        "INT96 physical type in column '\{elem.name}' is not supported",
      )
  }
}

///|
fn ColumnBuilder::finish(self : ColumnBuilder) -> ColumnValues {
  match self {
    BoolBuilder(a) => BoolCol(a)
    Int32Builder(a) => Int32Col(a)
    Int64Builder(a) => Int64Col(a)
    FloatBuilder(a) => FloatCol(a)
    DoubleBuilder(a) => DoubleCol(a)
    StringBuilder(a) => StringCol(a)
    BytesBuilder(a) => BytesCol(a)
    FixedBytesBuilder(tl, a) => FixedBytesCol(tl, a)
  }
}

///|
fn append_plain_values(
  builder : ColumnBuilder,
  data : Bytes,
  start : Int32,
  end : Int32,
  def_levels : Array[Int32]?,
  num_values : Int32,
) -> Unit raise ParquetError {
  let non_null_count = match def_levels {
    None => num_values
    Some(levels) => {
      let mut c = 0
      for l in levels {
        if l == 1 {
          c += 1
        }
      }
      c
    }
  }
  match builder {
    BoolBuilder(out) => {
      let vals = decode_plain_booleans(data, start, end, non_null_count)
      append_with_def_levels(out, vals, def_levels)
    }
    Int32Builder(out) => {
      let vals = decode_plain_int32(data, start, end, non_null_count)
      append_with_def_levels(out, vals, def_levels)
    }
    Int64Builder(out) => {
      let vals = decode_plain_int64(data, start, end, non_null_count)
      append_with_def_levels(out, vals, def_levels)
    }
    FloatBuilder(out) => {
      let vals = decode_plain_float(data, start, end, non_null_count)
      append_with_def_levels(out, vals, def_levels)
    }
    DoubleBuilder(out) => {
      let vals = decode_plain_double(data, start, end, non_null_count)
      append_with_def_levels(out, vals, def_levels)
    }
    StringBuilder(out) => {
      let raw_vals = decode_plain_byte_array(data, start, end, non_null_count)
      let strs : Array[String] = Array(capacity=non_null_count)
      for b in raw_vals {
        strs.push(@utf8.decode_lossy(b))
      }
      append_with_def_levels(out, strs, def_levels)
    }
    BytesBuilder(out) => {
      let vals = decode_plain_byte_array(data, start, end, non_null_count)
      append_with_def_levels(out, vals, def_levels)
    }
    FixedBytesBuilder(tl, out) => {
      let vals = decode_plain_fixed_len_byte_array(
        data, start, end, tl, non_null_count,
      )
      append_with_def_levels(out, vals, def_levels)
    }
  }
}

///|
fn append_dict_values(
  builder : ColumnBuilder,
  dict : DictValues,
  data : Bytes,
  start : Int32,
  end : Int32,
  def_levels : Array[Int32]?,
  num_values : Int32,
) -> Unit raise ParquetError {
  let non_null_count = match def_levels {
    None => num_values
    Some(levels) => {
      let mut c = 0
      for l in levels {
        if l == 1 {
          c += 1
        }
      }
      c
    }
  }
  let indices = decode_dictionary_indices(data, start, end, non_null_count)
  match (builder, dict) {
    (BoolBuilder(out), DictBool(d)) =>
      append_indexed_with_def_levels(out, d, indices, def_levels)
    (Int32Builder(out), DictInt32(d)) =>
      append_indexed_with_def_levels(out, d, indices, def_levels)
    (Int64Builder(out), DictInt64(d)) =>
      append_indexed_with_def_levels(out, d, indices, def_levels)
    (FloatBuilder(out), DictFloat(d)) =>
      append_indexed_with_def_levels(out, d, indices, def_levels)
    (DoubleBuilder(out), DictDouble(d)) =>
      append_indexed_with_def_levels(out, d, indices, def_levels)
    (StringBuilder(out), DictBytes(d)) => {
      let strs : Array[String] = Array(capacity=d.length())
      for b in d {
        strs.push(@utf8.decode_lossy(b))
      }
      append_indexed_with_def_levels(out, strs, indices, def_levels)
    }
    (BytesBuilder(out), DictBytes(d)) =>
      append_indexed_with_def_levels(out, d, indices, def_levels)
    (FixedBytesBuilder(_, out), DictBytes(d)) =>
      append_indexed_with_def_levels(out, d, indices, def_levels)
    _ => raise InvalidFormat("dictionary physical type mismatch")
  }
}

///|
fn[T] append_with_def_levels(
  out : Array[T?],
  vals : Array[T],
  def_levels : Array[Int32]?,
) -> Unit {
  match def_levels {
    None =>
      for v in vals {
        out.push(Some(v))
      }
    Some(levels) => {
      let mut vi = 0
      for l in levels {
        if l == 1 {
          out.push(Some(vals[vi]))
          vi += 1
        } else {
          out.push(None)
        }
      }
    }
  }
}

///|
fn[T] append_indexed_with_def_levels(
  out : Array[T?],
  dict : Array[T],
  indices : Array[Int32],
  def_levels : Array[Int32]?,
) -> Unit raise ParquetError {
  let dlen = dict.length()
  match def_levels {
    None =>
      for idx in indices {
        if idx < 0 || idx >= dlen {
          raise InvalidFormat(
            "dictionary index \{idx} out of bounds (dict size \{dlen})",
          )
        }
        out.push(Some(dict[idx]))
      }
    Some(levels) => {
      let mut ii = 0
      for l in levels {
        if l == 1 {
          let idx = indices[ii]
          ii += 1
          if idx < 0 || idx >= dlen {
            raise InvalidFormat(
              "dictionary index \{idx} out of bounds (dict size \{dlen})",
            )
          }
          out.push(Some(dict[idx]))
        } else {
          out.push(None)
        }
      }
    }
  }
}

///|
fn decode_column_chunk_pages(
  data : Bytes,
  elem : SchemaElement,
  chunk : ColumnChunk,
  builder : ColumnBuilder,
) -> Unit raise ParquetError {
  let meta = match chunk.meta_data {
    Some(m) => m
    None => raise InvalidFormat("column chunk missing ColumnMetaData")
  }
  let nullable = elem.repetition_type == Some(Optional)
  if elem.repetition_type == Some(Repeated) {
    raise UnsupportedFeature(
      "REPEATED columns ('\{elem.name}') are not supported yet",
    )
  }
  let start_offset = match meta.dictionary_page_offset {
    Some(dict_off) =>
      if dict_off > 0L && dict_off < meta.data_page_offset {
        dict_off.to_int()
      } else {
        meta.data_page_offset.to_int()
      }
    None => meta.data_page_offset.to_int()
  }
  let total_values = meta.num_values.to_int()
  let mut values_read = 0
  let mut pos = start_offset
  let mut dict : DictValues? = None
  let data_len = data.length()
  while values_read < total_values {
    if pos >= data_len {
      raise UnexpectedEof("unexpected EOF while reading column pages")
    }
    let hdr_reader = ThriftReader::new(data, pos, data_len)
    let page_hdr = decode_page_header(hdr_reader)
    pos = hdr_reader.pos
    let comp_size = page_hdr.compressed_page_size
    if comp_size < 0 || pos + comp_size > data_len {
      raise UnexpectedEof("unexpected EOF reading page payload")
    }
    let page_raw = Bytes::makei(comp_size, fn(i) { data[pos + i] })
    pos += comp_size
    match page_hdr.page_type {
      DictionaryPage => {
        let dph = match page_hdr.dictionary_page_header {
          Some(h) => h
          None =>
            raise InvalidFormat("DictionaryPage missing dictionary_page_header")
        }
        let uncompressed = decompress_page(
          meta.codec,
          page_raw,
          page_hdr.uncompressed_page_size,
        )
        dict = Some(
          decode_dict_values(
            meta.physical_type,
            elem.type_length,
            uncompressed,
            dph.num_values,
          ),
        )
      }
      DataPage => {
        let dph = match page_hdr.data_page_header {
          Some(h) => h
          None => raise InvalidFormat("DataPage missing data_page_header")
        }
        let uncompressed = decompress_page(
          meta.codec,
          page_raw,
          page_hdr.uncompressed_page_size,
        )
        let mut payload_pos = 0
        let payload_len = uncompressed.length()
        let def_levels : Array[Int32]? = if nullable {
          if dph.definition_level_encoding != Rle {
            raise UnsupportedFeature(
              "unsupported definition level encoding: \{dph.definition_level_encoding.name()}",
            )
          }
          if payload_pos + 4 > payload_len {
            raise UnexpectedEof(
              "unexpected EOF reading definition level length",
            )
          }
          let def_len = read_le_i32(uncompressed, payload_pos)
          payload_pos += 4
          if def_len < 0 || payload_pos + def_len > payload_len {
            raise UnexpectedEof("unexpected EOF reading definition levels")
          }
          let levels = rle_decode_hybrid(
            uncompressed,
            payload_pos,
            payload_pos + def_len,
            1,
            dph.num_values,
          )
          payload_pos += def_len
          Some(levels)
        } else {
          None
        }
        match dph.encoding {
          Plain =>
            append_plain_values(
              builder,
              uncompressed,
              payload_pos,
              payload_len,
              def_levels,
              dph.num_values,
            )
          RleDictionary | PlainDictionary =>
            match dict {
              Some(d) =>
                append_dict_values(
                  builder,
                  d,
                  uncompressed,
                  payload_pos,
                  payload_len,
                  def_levels,
                  dph.num_values,
                )
              None =>
                raise InvalidFormat(
                  "dictionary-encoded data page without preceding dictionary page",
                )
            }
          other =>
            raise UnsupportedFeature(
              "data page encoding \{other.name()} is not supported yet",
            )
        }
        values_read += dph.num_values
      }
      DataPageV2 => {
        let dph2 = match page_hdr.data_page_header_v2 {
          Some(h) => h
          None => raise InvalidFormat("DataPageV2 missing data_page_header_v2")
        }
        let rep_len = dph2.repetition_levels_byte_length
        let def_len = dph2.definition_levels_byte_length
        if rep_len < 0 || def_len < 0 || rep_len + def_len > page_raw.length() {
          raise InvalidFormat("invalid DataPageV2 level lengths")
        }
        let def_levels : Array[Int32]? = if nullable {
          Some(
            rle_decode_hybrid(
              page_raw,
              rep_len,
              rep_len + def_len,
              1,
              dph2.num_values,
            ),
          )
        } else {
          None
        }
        let val_raw_start = rep_len + def_len
        let val_raw = Bytes::makei(page_raw.length() - val_raw_start, fn(i) {
          page_raw[val_raw_start + i]
        })
        let val_bytes = if dph2.is_compressed {
          decompress_page(
            meta.codec,
            val_raw,
            page_hdr.uncompressed_page_size - rep_len - def_len,
          )
        } else {
          val_raw
        }
        match dph2.encoding {
          Plain =>
            append_plain_values(
              builder,
              val_bytes,
              0,
              val_bytes.length(),
              def_levels,
              dph2.num_values,
            )
          RleDictionary | PlainDictionary =>
            match dict {
              Some(d) =>
                append_dict_values(
                  builder,
                  d,
                  val_bytes,
                  0,
                  val_bytes.length(),
                  def_levels,
                  dph2.num_values,
                )
              None =>
                raise InvalidFormat(
                  "dictionary-encoded DataPageV2 without preceding dictionary page",
                )
            }
          other =>
            raise UnsupportedFeature(
              "DataPageV2 encoding \{other.name()} is not supported yet",
            )
        }
        values_read += dph2.num_values
      }
      IndexPage => ()
    }
  }
}

///|
fn extract_leaf_schema(
  meta : FileMetaData,
) -> Array[SchemaElement] raise ParquetError {
  if meta.schema.is_empty() {
    raise SchemaError("Parquet schema is empty")
  }
  let root = meta.schema[0]
  let expected_children = match root.num_children {
    Some(n) => n
    None => meta.schema.length() - 1
  }
  if meta.schema.length() - 1 != expected_children {
    raise UnsupportedFeature(
      "nested group schemas are not supported yet (expected \{expected_children} flat columns, found \{meta.schema.length() - 1} schema elements)",
    )
  }
  let leaves : Array[SchemaElement] = []
  for i in 1..<meta.schema.length() {
    leaves.push(meta.schema[i])
  }
  leaves
}

///|
/// Reads all columns from a Parquet file into a `Table`.
pub fn read_table(data : Bytes) -> Table raise ParquetError {
  let meta = read_metadata(data)
  let leaves = extract_leaf_schema(meta)
  let names : Array[String] = []
  for leaf in leaves {
    names.push(leaf.name)
  }
  read_columns_with_meta(data, meta, leaves, names)
}

///|
/// Reads only the specified columns (column projection) from a Parquet file.
pub fn read_columns(
  data : Bytes,
  column_names : Array[String],
) -> Table raise ParquetError {
  let meta = read_metadata(data)
  let leaves = extract_leaf_schema(meta)
  read_columns_with_meta(data, meta, leaves, column_names)
}

///|
fn read_columns_with_meta(
  data : Bytes,
  meta : FileMetaData,
  leaves : Array[SchemaElement],
  requested_names : Array[String],
) -> Table raise ParquetError {
  let selected_indices : Array[Int32] = []
  for req in requested_names {
    let mut found = -1
    for i in 0..<leaves.length() {
      if leaves[i].name == req {
        found = i
        break
      }
    }
    if found < 0 {
      raise SchemaError("requested column '\{req}' not found in Parquet schema")
    }
    selected_indices.push(found)
  }
  let builders : Array[ColumnBuilder] = []
  for col_idx in selected_indices {
    builders.push(make_column_builder(leaves[col_idx]))
  }
  for rg in meta.row_groups {
    for bi in 0..<selected_indices.length() {
      let col_idx = selected_indices[bi]
      if col_idx >= rg.columns.length() {
        raise InvalidFormat(
          "row group has \{rg.columns.length()} column chunks, expected index \{col_idx}",
        )
      }
      decode_column_chunk_pages(
        data,
        leaves[col_idx],
        rg.columns[col_idx],
        builders[bi],
      )
    }
  }
  let columns : Array[Column] = []
  for bi in 0..<selected_indices.length() {
    let elem = leaves[selected_indices[bi]]
    let nullable = elem.repetition_type == Some(Optional)
    columns.push({ name: elem.name, nullable, values: builders[bi].finish(), })
  }
  let kv : Array[(String, String)] = []
  for item in meta.key_value_metadata {
    match item.value {
      Some(v) => kv.push((item.key, v))
      None => kv.push((item.key, ""))
    }
  }
  { columns, num_rows: meta.num_rows.to_int(), key_value_metadata: kv, }
}
