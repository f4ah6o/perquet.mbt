///|
/// Apache Parquet file writer producing spec-compliant Parquet files with
/// UNCOMPRESSED or SNAPPY compression, configurable row groups, and optional
/// Apache Parquet Modular Encryption (`AES_GCM_V1`).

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
fn validate_aes_key_len(key : Bytes, label : String) -> Unit raise ParquetError {
  let n = key.length()
  if n != 16 && n != 24 && n != 32 {
    raise EncryptionError(
      "invalid AES key length for \{label}: \{n} bytes (must be 16, 24, or 32)",
    )
  }
}

///|
/// Serializes a `Table` into a complete Apache Parquet binary file. When
/// `options.encryption` is set, writes a Parquet Modular Encryption
/// (`AES_GCM_V1`) file (`PARE` encrypted footer or `PAR1` signed plaintext
/// footer).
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

  // Initialize optional encryption context.
  let enc_ctx : (EncryptionConfig, AesGcmV1, Bytes, NonceGenerator)? = match
    options.encryption {
    None => None
    Some(enc) => {
      validate_aes_key_len(enc.footer_key, "footer_key")
      for ck in enc.column_keys {
        validate_aes_key_len(ck.key, "column '\{ck.column_name}'")
      }
      let file_unique : Bytes = match enc.aad_file_unique {
        Some(u) => u
        None => {
          let h = hmac_sha256(enc.nonce_seed, b"perquet.mbt/aad_file_unique")
          Bytes::makei(8, fn(i) { h[i] })
        }
      }
      let gcm : AesGcmV1 = {
        aad_prefix: if enc.store_aad_prefix {
          enc.aad_prefix
        } else {
          None
        },
        aad_file_unique: Some(file_unique),
        supply_aad_prefix: match enc.aad_prefix {
          Some(_) => Some(!enc.store_aad_prefix)
          None => Some(false)
        },
      }
      let file_aad = build_file_aad(gcm, enc.aad_prefix)
      let nonce_gen = NonceGenerator::new(enc.nonce_seed, file_unique)
      Some((enc, gcm, file_aad, nonce_gen))
    }
  }

  let out = Buffer()
  // Leading magic: PARE for encrypted footer, PAR1 otherwise.
  let use_pare = match enc_ctx {
    Some((enc, _, _, _)) => !enc.plaintext_footer
    None => false
  }
  out.write_bytesview(if use_pare { b"PARE" } else { b"PAR1" })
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
  let mut rg_ord = 0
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

    for col_ord in 0..<table.columns.length() {
      let col = table.columns[col_ord]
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

      // Resolve column encryption settings if encryption is enabled.
      let col_enc : (Bytes, ColumnCryptoMetaData, Bool, Bytes, NonceGenerator)? = match
        enc_ctx {
        None => None
        Some((enc, _, file_aad, nonce_gen)) =>
          match enc.find_column_key(col.name) {
            Some(ck) =>
              Some(
                (
                  ck.key,
                  EncryptionWithColumnKey({
                    path_in_schema: [col.name],
                    key_metadata: ck.key_metadata,
                  }),
                  true,
                  file_aad,
                  nonce_gen,
                ),
              )
            None =>
              if enc.uniform_encryption {
                Some(
                  (
                    enc.footer_key,
                    EncryptionWithFooterKey,
                    false,
                    file_aad,
                    nonce_gen,
                  ),
                )
              } else {
                None
              }
          }
      }

      let (wire_hdr, wire_payload, crypto_meta_opt, enc_cm_opt, col_key_opt) : (
        Bytes,
        Bytes,
        ColumnCryptoMetaData?,
        Bytes?,
        (Bytes, Bytes, NonceGenerator)?,
      ) = match col_enc {
        None => {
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
          (hdr_writer.to_bytes(), compressed_payload, None, None, None)
        }
        Some((key, ccm, is_col_key, file_aad, nonce_gen)) => {
          let payload_aad = build_module_aad(
            file_aad,
            MODULE_DATA_PAGE,
            row_group_ordinal=rg_ord,
            column_ordinal=col_ord,
            page_ordinal=0,
          )
          let enc_payload = parquet_gcm_encrypt(
            key,
            nonce_gen.next_nonce(),
            payload_aad,
            compressed_payload,
          )
          let page_hdr : PageHeader = {
            page_type: DataPage,
            uncompressed_page_size: uncompressed_payload.length(),
            compressed_page_size: enc_payload.length(),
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
          let hdr_plain = hdr_writer.to_bytes()
          let hdr_aad = build_module_aad(
            file_aad,
            MODULE_DATA_PAGE_HEADER,
            row_group_ordinal=rg_ord,
            column_ordinal=col_ord,
            page_ordinal=0,
          )
          let enc_hdr = parquet_gcm_encrypt(
            key,
            nonce_gen.next_nonce(),
            hdr_aad,
            hdr_plain,
          )
          let cm_enc_info = if is_col_key {
            Some((key, file_aad, nonce_gen))
          } else {
            None
          }
          (enc_hdr, enc_payload, Some(ccm), None, cm_enc_info)
        }
      }

      out.write_bytesview(wire_hdr)
      out.write_bytesview(wire_payload)
      let total_uncompressed = (wire_hdr.length() +
      uncompressed_payload.length()).to_int64()
      let total_compressed = (wire_hdr.length() + wire_payload.length()).to_int64()
      offset += total_compressed
      rg_uncompressed += total_uncompressed
      rg_compressed += total_compressed

      let encodings : Array[Encoding] = if col.nullable {
        [Plain, Rle]
      } else {
        [Plain]
      }
      let cm : ColumnMetaData = {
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
      }
      let (plain_cm_opt, final_enc_cm_opt) : (ColumnMetaData?, Bytes?) = match
        col_key_opt {
        None => (Some(cm), enc_cm_opt)
        Some((key, file_aad, nonce_gen)) => {
          let cm_writer = ThriftWriter::new()
          encode_column_metadata(cm_writer, cm)
          let cm_aad = build_module_aad(
            file_aad,
            MODULE_COLUMN_METADATA,
            row_group_ordinal=rg_ord,
            column_ordinal=col_ord,
          )
          let enc_cm = parquet_gcm_encrypt(
            key,
            nonce_gen.next_nonce(),
            cm_aad,
            cm_writer.to_bytes(),
          )
          (None, Some(enc_cm))
        }
      }
      chunks.push({
        file_path: None,
        file_offset: chunk_offset,
        meta_data: plain_cm_opt,
        crypto_metadata: crypto_meta_opt,
        encrypted_column_metadata: final_enc_cm_opt,
      })
    }

    row_groups.push({
      columns: chunks,
      total_byte_size: rg_uncompressed,
      num_rows: rg_rows.to_int64(),
      file_offset: Some(rg_start_offset),
      total_compressed_size: Some(rg_compressed),
      ordinal: Some(rg_ord),
    })
    row_start = row_end
    rg_ord += 1
  }

  let kv : Array[KeyValue] = []
  for pair in table.key_value_metadata {
    kv.push({ key: pair.0, value: Some(pair.1), })
  }

  match enc_ctx {
    None => {
      let file_meta : FileMetaData = {
        version: 1,
        schema,
        num_rows: table.num_rows.to_int64(),
        row_groups,
        key_value_metadata: kv,
        created_by: Some(options.created_by),
        encryption_algorithm: None,
        footer_signing_key_metadata: None,
      }
      let meta_writer = ThriftWriter::new()
      encode_file_metadata(meta_writer, file_meta)
      let footer_bytes = meta_writer.to_bytes()
      out.write_bytesview(footer_bytes)
      write_le_i32(out, footer_bytes.length())
      out.write_bytesview(b"PAR1")
    }
    Some((enc, gcm, file_aad, nonce_gen)) =>
      if enc.plaintext_footer {
        let file_meta : FileMetaData = {
          version: 1,
          schema,
          num_rows: table.num_rows.to_int64(),
          row_groups,
          key_value_metadata: kv,
          created_by: Some(options.created_by),
          encryption_algorithm: Some(AesGcmV1(gcm)),
          footer_signing_key_metadata: enc.footer_key_metadata,
        }
        let meta_writer = ThriftWriter::new()
        encode_file_metadata(meta_writer, file_meta)
        let footer_bytes = meta_writer.to_bytes()
        let footer_aad = build_module_aad(file_aad, MODULE_FOOTER)
        let nonce = nonce_gen.next_nonce()
        let (_, tag) = aes_gcm_encrypt(
          enc.footer_key,
          nonce,
          footer_aad,
          footer_bytes,
        )
        out.write_bytesview(footer_bytes)
        out.write_bytesview(nonce)
        out.write_bytesview(tag)
        write_le_i32(out, footer_bytes.length() + 28)
        out.write_bytesview(b"PAR1")
      } else {
        let file_meta : FileMetaData = {
          version: 1,
          schema,
          num_rows: table.num_rows.to_int64(),
          row_groups,
          key_value_metadata: kv,
          created_by: Some(options.created_by),
          encryption_algorithm: None,
          footer_signing_key_metadata: None,
        }
        let meta_writer = ThriftWriter::new()
        encode_file_metadata(meta_writer, file_meta)
        let footer_plain = meta_writer.to_bytes()
        let footer_aad = build_module_aad(file_aad, MODULE_FOOTER)
        let enc_footer = parquet_gcm_encrypt(
          enc.footer_key,
          nonce_gen.next_nonce(),
          footer_aad,
          footer_plain,
        )
        let fcm : FileCryptoMetaData = {
          encryption_algorithm: AesGcmV1(gcm),
          key_metadata: enc.footer_key_metadata,
        }
        let fcm_writer = ThriftWriter::new()
        encode_file_crypto_metadata(fcm_writer, fcm)
        let fcm_bytes = fcm_writer.to_bytes()
        out.write_bytesview(fcm_bytes)
        out.write_bytesview(enc_footer)
        write_le_i32(out, fcm_bytes.length() + enc_footer.length())
        out.write_bytesview(b"PARE")
      }
  }
  out.to_bytes()
}
