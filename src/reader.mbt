///|
/// Apache Parquet file reader supporting FileMetaData inspection, full table
/// decoding, column projection across multiple row groups, and Apache Parquet
/// Modular Encryption (`AES_GCM_V1`).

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
fn read_metadata_internal(
  data : Bytes,
  decryption : DecryptionConfig?,
) -> (FileMetaData, Bytes?) raise ParquetError {
  let len = data.length()
  if len < 12 {
    raise InvalidMagic("file too short to be a Parquet file (\{len} bytes)")
  }
  if check_pare_magic(data, 0) && check_pare_magic(data, len - 4) {
    let dec = match decryption {
      Some(d) => d
      None =>
        raise EncryptionError(
          "encrypted Parquet file (PARE) requires DecryptionConfig",
        )
    }
    let footer_key = match dec.footer_key {
      Some(k) => k
      None =>
        raise EncryptionError(
          "encrypted Parquet footer (PARE) requires DecryptionConfig.footer_key",
        )
    }
    let footer_total_len = read_le_i32(data, len - 8)
    if footer_total_len < 0 || footer_total_len > len - 12 {
      raise InvalidFormat("invalid PARE footer length: \{footer_total_len}")
    }
    let crypto_start = len - 8 - footer_total_len
    let crypto_reader = ThriftReader::new(data, crypto_start, len - 8)
    let fcm = decode_file_crypto_metadata(crypto_reader)
    let gcm = match fcm.encryption_algorithm {
      AesGcmV1(g) => g
      AesGcmCtrV1(_) =>
        raise UnsupportedFeature(
          "AES_GCM_CTR_V1 encryption is not supported yet",
        )
    }
    let file_aad = build_file_aad(gcm, dec.aad_prefix)
    let footer_aad = build_module_aad(file_aad, MODULE_FOOTER)
    let (footer_plain, _) = parquet_gcm_decrypt_at(
      footer_key,
      footer_aad,
      data,
      crypto_reader.pos,
      len - 8,
    )
    let meta_reader = ThriftReader::new(footer_plain, 0, footer_plain.length())
    return (decode_file_metadata(meta_reader), Some(file_aad))
  }
  if !check_magic(data, 0) {
    raise InvalidMagic("missing leading PAR1 or PARE magic bytes")
  }
  if !check_magic(data, len - 4) {
    raise InvalidMagic("missing trailing PAR1 or PARE magic bytes")
  }
  let footer_len = read_le_i32(data, len - 8)
  if footer_len < 0 || footer_len > len - 12 {
    raise InvalidFormat("invalid Parquet footer length: \{footer_len}")
  }
  let footer_start = len - 8 - footer_len
  let reader = ThriftReader::new(data, footer_start, len - 8)
  let meta = decode_file_metadata(reader)
  match meta.encryption_algorithm {
    None => (meta, None)
    Some(AesGcmCtrV1(_)) =>
      raise UnsupportedFeature("AES_GCM_CTR_V1 encryption is not supported yet")
    Some(AesGcmV1(gcm)) => {
      let ext_prefix = match decryption {
        Some(d) => d.aad_prefix
        None => None
      }
      let file_aad : Bytes? = match (gcm.supply_aad_prefix, ext_prefix) {
        (Some(true), None) => None
        _ => Some(build_file_aad(gcm, ext_prefix))
      }
      match (decryption, file_aad) {
        (Some(dec), Some(faad)) =>
          if dec.check_plaintext_footer_integrity {
            match dec.footer_key {
              Some(fk) => {
                let sig_start = reader.pos
                if sig_start < footer_start || sig_start + 28 != len - 8 {
                  raise EncryptionError(
                    "plaintext encrypted Parquet footer missing 28-byte AES-GCM signature",
                  )
                }
                let footer_plain = Bytes::makei(sig_start - footer_start, fn(
                  i,
                ) {
                  data[footer_start + i]
                })
                let nonce = Bytes::makei(12, fn(i) { data[sig_start + i] })
                let tag = Bytes::makei(16, fn(i) { data[sig_start + 12 + i] })
                let footer_aad = build_module_aad(faad, MODULE_FOOTER)
                let (_, expected_tag) = aes_gcm_encrypt(
                  fk, nonce, footer_aad, footer_plain,
                )
                let mut diff = 0
                for i in 0..<16 {
                  diff = diff | (expected_tag[i].to_int() ^ tag[i].to_int())
                }
                if diff != 0 {
                  raise EncryptionError(
                    "plaintext footer AES-GCM signature verification failed",
                  )
                }
              }
              None => ()
            }
          }
        _ => ()
      }
      (meta, file_aad)
    }
  }
}

///|
/// Parses only the Parquet footer (`FileMetaData`) without decoding any page
/// payloads. Pass `decryption` for `PARE` encrypted-footer files or to verify
/// plaintext-footer signatures.
pub fn read_metadata(
  data : Bytes,
  decryption~ : DecryptionConfig? = None,
) -> FileMetaData raise ParquetError {
  let (meta, _) = read_metadata_internal(data, decryption)
  meta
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
fn resolve_column_key(
  elem : SchemaElement,
  chunk : ColumnChunk,
  decryption : DecryptionConfig?,
) -> Bytes? raise ParquetError {
  match chunk.crypto_metadata {
    None => None
    Some(EncryptionWithFooterKey) =>
      match decryption {
        Some(d) =>
          match d.footer_key {
            Some(k) => Some(k)
            None =>
              raise EncryptionError(
                "column '\{elem.name}' is encrypted with footer key, but footer_key was not provided",
              )
          }
        None =>
          raise EncryptionError(
            "column '\{elem.name}' is encrypted; provide DecryptionConfig",
          )
      }
    Some(EncryptionWithColumnKey(_)) =>
      match decryption {
        Some(d) =>
          match d.find_column_key(elem.name) {
            Some(k) => Some(k)
            None =>
              raise EncryptionError(
                "column '\{elem.name}' requires a dedicated column decryption key",
              )
          }
        None =>
          raise EncryptionError(
            "column '\{elem.name}' is encrypted; provide DecryptionConfig",
          )
      }
  }
}

///|
fn decode_column_chunk_pages(
  data : Bytes,
  elem : SchemaElement,
  chunk : ColumnChunk,
  builder : ColumnBuilder,
  rg_ordinal : Int32,
  col_ordinal : Int32,
  file_aad : Bytes?,
  decryption : DecryptionConfig?,
) -> Unit raise ParquetError {
  let col_key = resolve_column_key(elem, chunk, decryption)
  let meta : ColumnMetaData = match chunk.meta_data {
    Some(m) => m
    None =>
      match (chunk.encrypted_column_metadata, col_key, file_aad) {
        (Some(enc_cm), Some(key), Some(faad)) => {
          let cm_aad = build_module_aad(
            faad,
            MODULE_COLUMN_METADATA,
            row_group_ordinal=rg_ordinal,
            column_ordinal=col_ordinal,
          )
          let (cm_plain, _) = parquet_gcm_decrypt_at(
            key,
            cm_aad,
            enc_cm,
            0,
            enc_cm.length(),
          )
          decode_column_metadata(
            ThriftReader::new(cm_plain, 0, cm_plain.length()),
          )
        }
        (Some(_), _, _) =>
          raise EncryptionError(
            "encrypted ColumnMetaData for '\{elem.name}' requires key and file AAD",
          )
        (None, _, _) =>
          raise InvalidFormat("column chunk missing ColumnMetaData")
      }
  }
  let nullable = elem.repetition_type == Some(Optional)
  if elem.repetition_type == Some(Repeated) {
    raise UnsupportedFeature(
      "REPEATED columns ('\{elem.name}') are not supported yet",
    )
  }
  let has_dict_at_start = match meta.dictionary_page_offset {
    Some(dict_off) => dict_off > 0L && dict_off < meta.data_page_offset
    None => false
  }
  let start_offset = if has_dict_at_start {
    meta.dictionary_page_offset.unwrap().to_int()
  } else {
    meta.data_page_offset.to_int()
  }
  let total_values = meta.num_values.to_int()
  let mut values_read = 0
  let mut pos = start_offset
  let mut dict : DictValues? = None
  let mut data_page_ordinal = 0
  let data_len = data.length()
  while values_read < total_values {
    if pos < 0 || pos >= data_len {
      raise UnexpectedEof("unexpected EOF while reading column pages")
    }
    let is_dict_page_pos = has_dict_at_start &&
      dict is None &&
      pos == meta.dictionary_page_offset.unwrap().to_int()
    let page_hdr : PageHeader = match (col_key, file_aad) {
      (Some(key), Some(faad)) => {
        let hdr_aad = if is_dict_page_pos {
          build_module_aad(
            faad,
            MODULE_DICTIONARY_PAGE_HEADER,
            row_group_ordinal=rg_ordinal,
            column_ordinal=col_ordinal,
          )
        } else {
          build_module_aad(
            faad,
            MODULE_DATA_PAGE_HEADER,
            row_group_ordinal=rg_ordinal,
            column_ordinal=col_ordinal,
            page_ordinal=data_page_ordinal,
          )
        }
        let (hdr_plain, next_pos) = parquet_gcm_decrypt_at(
          key, hdr_aad, data, pos, data_len,
        )
        pos = next_pos
        decode_page_header(ThriftReader::new(hdr_plain, 0, hdr_plain.length()))
      }
      (Some(_), None) =>
        raise EncryptionError("encrypted column missing file AAD")
      (None, _) => {
        let hdr_reader = ThriftReader::new(data, pos, data_len)
        let h = decode_page_header(hdr_reader)
        pos = hdr_reader.pos
        h
      }
    }
    let comp_size = page_hdr.compressed_page_size
    if comp_size < 0 || comp_size > data_len - pos {
      raise UnexpectedEof("unexpected EOF reading page payload")
    }
    let page_raw_slice = Bytes::makei(comp_size, fn(i) { data[pos + i] })
    pos += comp_size
    let page_raw : Bytes = match (col_key, file_aad) {
      (Some(key), Some(faad)) => {
        let payload_aad = match page_hdr.page_type {
          DictionaryPage =>
            build_module_aad(
              faad,
              MODULE_DICTIONARY_PAGE,
              row_group_ordinal=rg_ordinal,
              column_ordinal=col_ordinal,
            )
          _ =>
            build_module_aad(
              faad,
              MODULE_DATA_PAGE,
              row_group_ordinal=rg_ordinal,
              column_ordinal=col_ordinal,
              page_ordinal=data_page_ordinal,
            )
        }
        let (plain_payload, _) = parquet_gcm_decrypt_at(
          key,
          payload_aad,
          page_raw_slice,
          0,
          page_raw_slice.length(),
        )
        plain_payload
      }
      _ => page_raw_slice
    }
    match page_hdr.page_type {
      DictionaryPage => {
        let dph = match page_hdr.dictionary_page_header {
          Some(h) => h
          None =>
            raise InvalidFormat("DictionaryPage missing dictionary_page_header")
        }
        if dph.num_values < 0 {
          raise InvalidFormat("DictionaryPage negative num_values")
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
        if dph.num_values < 0 {
          raise InvalidFormat("DataPage negative num_values")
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
          if def_len < 0 || def_len > payload_len - payload_pos {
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
        data_page_ordinal += 1
      }
      DataPageV2 => {
        let dph2 = match page_hdr.data_page_header_v2 {
          Some(h) => h
          None => raise InvalidFormat("DataPageV2 missing data_page_header_v2")
        }
        if dph2.num_values < 0 {
          raise InvalidFormat("DataPageV2 negative num_values")
        }
        let rep_len = dph2.repetition_levels_byte_length
        let def_len = dph2.definition_levels_byte_length
        if rep_len < 0 || def_len < 0 || rep_len > page_raw.length() - def_len {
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
        data_page_ordinal += 1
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
/// Reads all columns from a Parquet file into a `Table`. Pass `decryption` for
/// encrypted Parquet files.
pub fn read_table(
  data : Bytes,
  decryption~ : DecryptionConfig? = None,
) -> Table raise ParquetError {
  let (meta, file_aad) = read_metadata_internal(data, decryption)
  let leaves = extract_leaf_schema(meta)
  let names : Array[String] = []
  for leaf in leaves {
    names.push(leaf.name)
  }
  read_columns_with_meta(data, meta, leaves, names, file_aad, decryption)
}

///|
/// Reads only the specified columns (column projection) from a Parquet file.
/// Pass `decryption` when projecting encrypted columns or reading `PARE` files.
pub fn read_columns(
  data : Bytes,
  column_names : Array[String],
  decryption~ : DecryptionConfig? = None,
) -> Table raise ParquetError {
  let (meta, file_aad) = read_metadata_internal(data, decryption)
  let leaves = extract_leaf_schema(meta)
  read_columns_with_meta(data, meta, leaves, column_names, file_aad, decryption)
}

///|
fn read_columns_with_meta(
  data : Bytes,
  meta : FileMetaData,
  leaves : Array[SchemaElement],
  requested_names : Array[String],
  file_aad : Bytes?,
  decryption : DecryptionConfig?,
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
  for rg_ord in 0..<meta.row_groups.length() {
    let rg = meta.row_groups[rg_ord]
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
        rg_ord,
        col_idx,
        file_aad,
        decryption,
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
