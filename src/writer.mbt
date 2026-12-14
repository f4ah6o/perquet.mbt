///|
/// Apache Parquet file writer producing spec-compliant Parquet files with
/// UNCOMPRESSED or SNAPPY compression and configurable row groups.

///|
fn compress_page(
  codec : CompressionCodec,
  raw : Bytes,
) -> Bytes raise ParquetError {
  match codec {
    Uncompressed => raw
    Snappy => snappy_compress(raw)
    _ =>
      raise UnsupportedFeature(
        "writing with compression codec \{codec.name()} is not supported (supported: Uncompressed, Snappy)",
      )
  }
}

///|
fn column_schema_element(col : Column) -> SchemaElement {
  let rep = if col.nullable { Optional } else { Required }
  match col.values {
    BoolCol(_) =>
      {
        physical_type: Some(Boolean),
        type_length: None,
        repetition_type: Some(rep),
        name: col.name,
        num_children: None,
        converted_type: None,
        scale: None,
        precision: None,
        field_id: None,
        is_string_logical_type: false,
      }
    Int32Col(_) =>
      {
        physical_type: Some(Int32),
        type_length: None,
        repetition_type: Some(rep),
        name: col.name,
        num_children: None,
        converted_type: None,
        scale: None,
        precision: None,
        field_id: None,
        is_string_logical_type: false,
      }
    Int64Col(_) =>
      {
        physical_type: Some(Int64),
        type_length: None,
        repetition_type: Some(rep),
        name: col.name,
        num_children: None,
        converted_type: None,
        scale: None,
        precision: None,
        field_id: None,
        is_string_logical_type: false,
      }
    FloatCol(_) =>
      {
        physical_type: Some(Float),
        type_length: None,
        repetition_type: Some(rep),
        name: col.name,
        num_children: None,
        converted_type: None,
        scale: None,
        precision: None,
        field_id: None,
        is_string_logical_type: false,
      }
    DoubleCol(_) =>
      {
        physical_type: Some(Double),
        type_length: None,
        repetition_type: Some(rep),
        name: col.name,
        num_children: None,
        converted_type: None,
        scale: None,
        precision: None,
        field_id: None,
        is_string_logical_type: false,
      }
    StringCol(_) =>
      {
        physical_type: Some(ByteArray),
        type_length: None,
        repetition_type: Some(rep),
        name: col.name,
        num_children: None,
        converted_type: Some(Utf8),
        scale: None,
        precision: None,
        field_id: None,
        is_string_logical_type: true,
      }
    BytesCol(_) =>
      {
        physical_type: Some(ByteArray),
        type_length: None,
        repetition_type: Some(rep),
        name: col.name,
        num_children: None,
        converted_type: None,
        scale: None,
        precision: None,
        field_id: None,
        is_string_logical_type: false,
      }
    FixedBytesCol(tl, _) =>
      {
        physical_type: Some(FixedLenByteArray),
        type_length: Some(tl),
        repetition_type: Some(rep),
        name: col.name,
        num_children: None,
        converted_type: None,
        scale: None,
        precision: None,
        field_id: None,
        is_string_logical_type: false,
      }
  }
}

///|
fn column_physical_type(values : ColumnValues) -> PhysicalType {
  match values {
    BoolCol(_) => Boolean
    Int32Col(_) => Int32
    Int64Col(_) => Int64
    FloatCol(_) => Float
    DoubleCol(_) => Double
    StringCol(_) | BytesCol(_) => ByteArray
    FixedBytesCol(_, _) => FixedLenByteArray
  }
}

///|
fn encode_column_slice(
  col : Column,
  row_start : Int32,
  row_end : Int32,
) -> (Bytes, Int64) raise ParquetError {
  let count = row_end - row_start
  let def_levels : Array[Int32] = if col.nullable {
    Array(capacity=count)
  } else {
    []
  }
  let mut null_count : Int64 = 0L
  let encoded_values : Bytes = match col.values {
    BoolCol(arr) => {
      let vals : Array[Bool] = []
      for i in row_start..<row_end {
        match arr[i] {
          Some(v) => {
            if col.nullable {
              def_levels.push(1)
            }
            vals.push(v)
          }
          None => {
            if !col.nullable {
              raise SchemaError(
                "null value in non-nullable column '\{col.name}' at row \{i}",
              )
            }
            def_levels.push(0)
            null_count += 1L
          }
        }
      }
      encode_plain_booleans(vals)
    }
    Int32Col(arr) => {
      let vals : Array[Int32] = []
      for i in row_start..<row_end {
        match arr[i] {
          Some(v) => {
            if col.nullable {
              def_levels.push(1)
            }
            vals.push(v)
          }
          None => {
            if !col.nullable {
              raise SchemaError(
                "null value in non-nullable column '\{col.name}' at row \{i}",
              )
            }
            def_levels.push(0)
            null_count += 1L
          }
        }
      }
      encode_plain_int32(vals)
    }
    Int64Col(arr) => {
      let vals : Array[Int64] = []
      for i in row_start..<row_end {
        match arr[i] {
          Some(v) => {
            if col.nullable {
              def_levels.push(1)
            }
            vals.push(v)
          }
          None => {
            if !col.nullable {
              raise SchemaError(
                "null value in non-nullable column '\{col.name}' at row \{i}",
              )
            }
            def_levels.push(0)
            null_count += 1L
          }
        }
      }
      encode_plain_int64(vals)
    }
    FloatCol(arr) => {
      let vals : Array[Float] = []
      for i in row_start..<row_end {
        match arr[i] {
          Some(v) => {
            if col.nullable {
              def_levels.push(1)
            }
            vals.push(v)
          }
          None => {
            if !col.nullable {
              raise SchemaError(
                "null value in non-nullable column '\{col.name}' at row \{i}",
              )
            }
            def_levels.push(0)
            null_count += 1L
          }
        }
      }
      encode_plain_float(vals)
    }
    DoubleCol(arr) => {
      let vals : Array[Double] = []
      for i in row_start..<row_end {
        match arr[i] {
          Some(v) => {
            if col.nullable {
              def_levels.push(1)
            }
            vals.push(v)
          }
          None => {
            if !col.nullable {
              raise SchemaError(
                "null value in non-nullable column '\{col.name}' at row \{i}",
              )
            }
            def_levels.push(0)
            null_count += 1L
          }
        }
      }
      encode_plain_double(vals)
    }
    StringCol(arr) => {
      let vals : Array[Bytes] = []
      for i in row_start..<row_end {
        match arr[i] {
          Some(s) => {
            if col.nullable {
              def_levels.push(1)
            }
            vals.push(@utf8.encode(s))
          }
          None => {
            if !col.nullable {
              raise SchemaError(
                "null value in non-nullable column '\{col.name}' at row \{i}",
              )
            }
            def_levels.push(0)
            null_count += 1L
          }
        }
      }
      encode_plain_byte_array(vals)
    }
    BytesCol(arr) => {
      let vals : Array[Bytes] = []
      for i in row_start..<row_end {
        match arr[i] {
          Some(b) => {
            if col.nullable {
              def_levels.push(1)
            }
            vals.push(b)
          }
          None => {
            if !col.nullable {
              raise SchemaError(
                "null value in non-nullable column '\{col.name}' at row \{i}",
              )
            }
            def_levels.push(0)
            null_count += 1L
          }
        }
      }
      encode_plain_byte_array(vals)
    }
    FixedBytesCol(tl, arr) => {
      let vals : Array[Bytes] = []
      for i in row_start..<row_end {
        match arr[i] {
          Some(b) => {
            if col.nullable {
              def_levels.push(1)
            }
            vals.push(b)
          }
          None => {
            if !col.nullable {
              raise SchemaError(
                "null value in non-nullable column '\{col.name}' at row \{i}",
              )
            }
            def_levels.push(0)
            null_count += 1L
          }
        }
      }
      encode_plain_fixed_len_byte_array(vals, tl)
    }
  }
  let page_buf = Buffer()
  if col.nullable {
    page_buf.write_bytesview(rle_encode_levels_v1(def_levels, 1))
  }
  page_buf.write_bytesview(encoded_values)
  (page_buf.to_bytes(), null_count)
}

///|
/// Serializes a `Table` into a complete Apache Parquet binary file.
pub fn write_table(
  table : Table,
  options~ : WriterOptions = WriterOptions::default(),
) -> Bytes raise ParquetError {
  if options.row_group_size <= 0 {
    raise InvalidFormat("row_group_size must be positive")
  }
  // Validate column lengths.
  for col in table.columns {
    if col.values.length() != table.num_rows {
      raise SchemaError(
        "column '\{col.name}' has length \{col.values.length()}, expected \{table.num_rows}",
      )
    }
  }
  let out = Buffer()
  // Leading PAR1 magic.
  out.write_bytesview(b"PAR1")
  let mut offset : Int64 = 4L

  // Build schema elements: root message + leaf columns.
  let schema : Array[SchemaElement] = [
    {
      physical_type: None,
      type_length: None,
      repetition_type: None,
      name: "schema",
      num_children: Some(table.columns.length()),
      converted_type: None,
      scale: None,
      precision: None,
      field_id: None,
      is_string_logical_type: false,
    },
  ]
  for col in table.columns {
    schema.push(column_schema_element(col))
  }

  // Write row groups.
  let row_groups : Array[RowGroup] = []
  let mut row_start = 0
  while row_start < table.num_rows {
    let row_end = if row_start + options.row_group_size < table.num_rows {
      row_start + options.row_group_size
    } else {
      table.num_rows
    }
    let rg_rows = row_end - row_start
    let rg_start_offset = offset
    let chunks : Array[ColumnChunk] = []
    let mut rg_uncompressed : Int64 = 0L
    let mut rg_compressed : Int64 = 0L

    for col in table.columns {
      let chunk_offset = offset
      let (uncompressed_payload, null_count) = encode_column_slice(
        col, row_start, row_end,
      )
      let compressed_payload = compress_page(
        options.compression,
        uncompressed_payload,
      )
      let stats : Statistics = {
        null_count: Some(null_count),
        distinct_count: None,
        min_value: None,
        max_value: None,
      }
      let page_hdr : PageHeader = {
        page_type: DataPage,
        uncompressed_page_size: uncompressed_payload.length(),
        compressed_page_size: compressed_payload.length(),
        crc: None,
        data_page_header: Some({
          num_values: rg_rows,
          encoding: Plain,
          definition_level_encoding: Rle,
          repetition_level_encoding: Rle,
          statistics: Some(stats),
        }),
        dictionary_page_header: None,
        data_page_header_v2: None,
      }
      let hdr_writer = ThriftWriter::new()
      encode_page_header(hdr_writer, page_hdr)
      let hdr_bytes = hdr_writer.to_bytes()
      out.write_bytesview(hdr_bytes)
      out.write_bytesview(compressed_payload)
      let total_uncompressed = (hdr_bytes.length() +
      uncompressed_payload.length()).to_int64()
      let total_compressed = (hdr_bytes.length() + compressed_payload.length()).to_int64()
      offset += total_compressed
      rg_uncompressed += total_uncompressed
      rg_compressed += total_compressed

      let encodings : Array[Encoding] = if col.nullable {
        [Plain, Rle]
      } else {
        [Plain]
      }
      chunks.push({
        file_path: None,
        file_offset: chunk_offset,
        meta_data: Some({
          physical_type: column_physical_type(col.values),
          encodings,
          path_in_schema: [col.name],
          codec: options.compression,
          num_values: rg_rows.to_int64(),
          total_uncompressed_size: total_uncompressed,
          total_compressed_size: total_compressed,
          data_page_offset: chunk_offset,
          index_page_offset: None,
          dictionary_page_offset: None,
          statistics: Some(stats),
        }),
      })
    }

    row_groups.push({
      columns: chunks,
      total_byte_size: rg_uncompressed,
      num_rows: rg_rows.to_int64(),
      file_offset: Some(rg_start_offset),
      total_compressed_size: Some(rg_compressed),
    })
    row_start = row_end
  }

  let kv : Array[KeyValue] = []
  for pair in table.key_value_metadata {
    kv.push({ key: pair.0, value: Some(pair.1), })
  }
  let file_meta : FileMetaData = {
    version: 1,
    schema,
    num_rows: table.num_rows.to_int64(),
    row_groups,
    key_value_metadata: kv,
    created_by: Some(options.created_by),
  }
  let meta_writer = ThriftWriter::new()
  encode_file_metadata(meta_writer, file_meta)
  let footer_bytes = meta_writer.to_bytes()
  out.write_bytesview(footer_bytes)
  write_le_i32(out, footer_bytes.length())
  out.write_bytesview(b"PAR1")
  out.to_bytes()
}
