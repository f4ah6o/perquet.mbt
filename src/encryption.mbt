///|
/// Apache Parquet Modular Encryption (AES_GCM_V1) configuration, AAD
/// construction, and FileCryptoMetaData inspection.

///|
const MODULE_FOOTER : Int32 = 0

///|
const MODULE_COLUMN_METADATA : Int32 = 1

///|
const MODULE_DATA_PAGE : Int32 = 2

///|
const MODULE_DICTIONARY_PAGE : Int32 = 3

///|
const MODULE_DATA_PAGE_HEADER : Int32 = 4

///|
const MODULE_DICTIONARY_PAGE_HEADER : Int32 = 5

///|
/// Per-column encryption key specification.
#derive(Debug, Eq)
pub(all) struct ColumnEncryptionKey {
  column_name : String
  key : Bytes
  key_metadata : Bytes?
}

///|
pub fn ColumnEncryptionKey::new(
  column_name : String,
  key : Bytes,
  key_metadata~ : Bytes? = None,
) -> ColumnEncryptionKey {
  { column_name, key, key_metadata, }
}

///|
/// Configuration for writing an encrypted Parquet file using `AES_GCM_V1`.
#derive(Debug, Eq)
pub(all) struct EncryptionConfig {
  /// 16, 24, or 32-byte AES key used for the footer (and uniform columns).
  footer_key : Bytes
  /// Optional metadata stored in `FileCryptoMetaData.key_metadata` (or
  /// `FileMetaData.footer_signing_key_metadata` in plaintext footer mode).
  /// When integrating with `simple-webauthn.mbt`, this carries the serialized
  /// `WebAuthnKeyMetadata` JSON envelope.
  footer_key_metadata : Bytes?
  /// Optional per-column encryption keys. When `uniform_encryption` is true,
  /// all columns not listed here are encrypted with `footer_key`. When false,
  /// only columns listed here are encrypted.
  column_keys : Array[ColumnEncryptionKey]
  /// If true (default), encrypt all columns without a dedicated column key
  /// using `footer_key`.
  uniform_encryption : Bool
  /// If false (default), writes a `PARE` file with an encrypted footer.
  /// If true, writes a `PAR1` file with a plaintext footer signed by AES-GCM.
  plaintext_footer : Bool
  /// Optional application-supplied AAD prefix bound into every module's AAD.
  aad_prefix : Bytes?
  /// Whether to embed `aad_prefix` inside the file's `AesGcmV1` metadata.
  store_aad_prefix : Bool
  /// Optional 8+ byte unique file identifier for AAD construction. If omitted,
  /// derived deterministically from `nonce_seed` and the file schema.
  aad_file_unique : Bytes?
  /// Caller-supplied entropy seed (recommended: 32 random bytes, e.g. from
  /// `simple-webauthn`'s `@crypto.random_bytes(32)`). Used to derive unique
  /// 12-byte AES-GCM nonces per encrypted module.
  nonce_seed : Bytes
}

///|
pub fn EncryptionConfig::new(
  footer_key : Bytes,
  footer_key_metadata~ : Bytes? = None,
  column_keys~ : Array[ColumnEncryptionKey] = [],
  uniform_encryption~ : Bool = true,
  plaintext_footer~ : Bool = false,
  aad_prefix~ : Bytes? = None,
  store_aad_prefix~ : Bool = true,
  aad_file_unique~ : Bytes? = None,
  nonce_seed~ : Bytes = b"perquet.mbt-default-nonce-seed!!",
) -> EncryptionConfig {
  {
    footer_key,
    footer_key_metadata,
    column_keys,
    uniform_encryption,
    plaintext_footer,
    aad_prefix,
    store_aad_prefix,
    aad_file_unique,
    nonce_seed,
  }
}

///|
/// Configuration for decrypting an encrypted Parquet file.
#derive(Debug, Eq)
pub(all) struct DecryptionConfig {
  /// Optional footer key (required for `PARE` encrypted-footer files, and for
  /// columns encrypted with the footer key or plaintext footer verification).
  footer_key : Bytes?
  /// Per-column decryption keys as `(column_name, key_bytes)` pairs.
  column_keys : Array[(String, Bytes)]
  /// External AAD prefix when `supply_aad_prefix == true` in the file metadata.
  aad_prefix : Bytes?
  /// Whether to verify the 28-byte AES-GCM signature on plaintext footers when
  /// `footer_key` is provided (default: `true`).
  check_plaintext_footer_integrity : Bool
}

///|
pub fn DecryptionConfig::new(
  footer_key~ : Bytes? = None,
  column_keys~ : Array[(String, Bytes)] = [],
  aad_prefix~ : Bytes? = None,
  check_plaintext_footer_integrity~ : Bool = true,
) -> DecryptionConfig {
  { footer_key, column_keys, aad_prefix, check_plaintext_footer_integrity, }
}

///|
fn DecryptionConfig::find_column_key(
  self : DecryptionConfig,
  column_name : String,
) -> Bytes? {
  for pair in self.column_keys {
    if pair.0 == column_name {
      return Some(pair.1)
    }
  }
  None
}

///|
fn EncryptionConfig::find_column_key(
  self : EncryptionConfig,
  column_name : String,
) -> ColumnEncryptionKey? {
  for entry in self.column_keys {
    if entry.column_name == column_name {
      return Some(entry)
    }
  }
  None
}

///|
priv struct NonceGenerator {
  key : Bytes
  mut counter : UInt64
}

///|
fn NonceGenerator::new(seed : Bytes, file_unique : Bytes) -> NonceGenerator {
  let prk = hmac_sha256(seed, file_unique)
  { key: prk, counter: 0UL, }
}

///|
fn NonceGenerator::next_nonce(self : NonceGenerator) -> Bytes {
  let c = self.counter
  self.counter += 1UL
  let msg = Buffer(capacity=16)
  msg.write_bytesview(b"pq-nonce")
  write_le_u64(msg, c)
  let digest = hmac_sha256(self.key, msg.to_bytes())
  Bytes::makei(12, fn(i) { digest[i] })
}

///|
fn write_le_i16(buf : Buffer, v : Int32) -> Unit {
  buf.write_byte((v & 0xFF).to_byte())
  buf.write_byte(((v >> 8) & 0xFF).to_byte())
}

///|
/// Builds the Parquet file AAD (`aad_prefix || aad_file_unique`).
fn build_file_aad(
  alg : AesGcmV1,
  external_aad_prefix : Bytes?,
) -> Bytes raise ParquetError {
  let prefix : Bytes = match alg.supply_aad_prefix {
    Some(true) =>
      match external_aad_prefix {
        Some(p) => p
        None =>
          raise EncryptionError(
            "Parquet file requires an external aad_prefix (supply_aad_prefix=true)",
          )
      }
    _ =>
      match alg.aad_prefix {
        Some(p) => p
        None =>
          match external_aad_prefix {
            Some(p) => p
            None => Bytes::make(0, b'\x00')
          }
      }
  }
  let unique = match alg.aad_file_unique {
    Some(u) => u
    None => Bytes::make(0, b'\x00')
  }
  let buf = Buffer(capacity=prefix.length() + unique.length())
  buf.write_bytesview(prefix)
  buf.write_bytesview(unique)
  buf.to_bytes()
}

///|
/// Builds a Parquet module AAD according to the Apache Parquet Modular
/// Encryption specification.
fn build_module_aad(
  file_aad : Bytes,
  module_type : Int32,
  row_group_ordinal~ : Int32 = -1,
  column_ordinal~ : Int32 = -1,
  page_ordinal~ : Int32 = -1,
) -> Bytes {
  let buf = Buffer(capacity=file_aad.length() + 7)
  buf.write_bytesview(file_aad)
  buf.write_byte((module_type & 0xFF).to_byte())
  if module_type == MODULE_FOOTER {
    return buf.to_bytes()
  }
  write_le_i16(buf, row_group_ordinal)
  write_le_i16(buf, column_ordinal)
  if module_type == MODULE_DATA_PAGE || module_type == MODULE_DATA_PAGE_HEADER {
    write_le_i16(buf, page_ordinal)
  }
  buf.to_bytes()
}

///|
fn check_pare_magic(data : Bytes, offset : Int32) -> Bool {
  if offset < 0 || offset + 4 > data.length() {
    return false
  }
  data[offset] == b'P' &&
  data[offset + 1] == b'A' &&
  data[offset + 2] == b'R' &&
  data[offset + 3] == b'E'
}

///|
/// Returns `true` if `data` has the `PARE` encrypted-footer Parquet magic.
pub fn is_encrypted_footer_parquet(data : Bytes) -> Bool {
  let len = data.length()
  len >= 12 && check_pare_magic(data, 0) && check_pare_magic(data, len - 4)
}

///|
/// Reads `FileCryptoMetaData` from an encrypted-footer (`PARE`) Parquet file
/// without requiring any decryption key. Returns `None` for standard `PAR1`
/// files.
pub fn read_crypto_metadata(
  data : Bytes,
) -> FileCryptoMetaData? raise ParquetError {
  let len = data.length()
  if len < 12 {
    raise InvalidMagic("file too short to be a Parquet file (\{len} bytes)")
  }
  if check_magic(data, 0) && check_magic(data, len - 4) {
    return None
  }
  if !check_pare_magic(data, 0) || !check_pare_magic(data, len - 4) {
    raise InvalidMagic("missing PAR1 or PARE magic bytes")
  }
  let footer_total_len = read_le_i32(data, len - 8)
  if footer_total_len < 0 || 8 + footer_total_len + 4 > len {
    raise InvalidFormat("invalid PARE footer length: \{footer_total_len}")
  }
  let crypto_start = len - 8 - footer_total_len
  let reader = ThriftReader::new(data, crypto_start, len - 8)
  Some(decode_file_crypto_metadata(reader))
}
