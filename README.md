# perquet.mbt

Pure MoonBit Apache Parquet reader and writer with zero external dependencies, targeting `native`, `js`, `wasm`, and `wasm-gc`.

## Features

- **Thrift Compact Protocol** (`src/thrift.mbt`): Complete binary reader/writer with unknown-field skipping for forward compatibility.
- **Metadata Inspection** (`read_metadata`, `read_crypto_metadata`): Parse `FileMetaData`, `FileCryptoMetaData`, schema elements, row groups, column chunks, statistics, and key-value metadata without decoding page payloads.
- **Reader** (`read_table`, `read_columns`):
  - Physical types: `BOOLEAN`, `INT32`, `INT64`, `FLOAT`, `DOUBLE`, `BYTE_ARRAY` (raw bytes & UTF-8 `STRING`), `FIXED_LEN_BYTE_ARRAY`
  - Required and nullable (`OPTIONAL`) columns via RLE/Bit-Packing hybrid definition levels
  - Page versions: `DATA_PAGE` (v1), `DATA_PAGE_V2`, and `DICTIONARY_PAGE`
  - Encodings: `PLAIN`, `RLE_DICTIONARY`, `PLAIN_DICTIONARY`
  - Compression codecs: `UNCOMPRESSED`, `SNAPPY` (pure MoonBit)
  - Column projection (`read_columns`) and multi-row-group reading
- **Writer** (`write_table`):
  - Spec-compliant Parquet v1 `DATA_PAGE` output interoperable with Apache Arrow / PyArrow
  - `UNCOMPRESSED` and `SNAPPY` compression
  - Configurable `row_group_size`, `created_by`, and custom key-value metadata
- **Parquet Modular Encryption (`AES_GCM_V1`)** (`src/crypto.mbt`, `src/encryption.mbt`):
  - Pure MoonBit AES-128/192/256-GCM, SHA-256, HMAC-SHA256, HKDF-SHA256, and Base64URL
  - Encrypted-footer (`PARE`) and signed plaintext-footer (`PAR1`) modes
  - Uniform encryption, per-column keys (`ColumnEncryptionKey`), partial column encryption, and external `aad_prefix`
  - Bidirectional interoperability verified against PyArrow `pyarrow.parquet.encryption`
- **WebAuthn PRF Integration (`simple-webauthn.mbt`)** (`src/webauthn.mbt`):
  - Zero-dependency JSON + Base64URL helpers compatible with [`f4ah6o/simple-webauthn.mbt`](https://github.com/f4ah6o/simple-webauthn.mbt) (`extensions : Json?`, `client_extension_results : Json`, `id : Base64URLString`)
  - Single-passkey direct HKDF derivation (`PrfHkdf`) and multi-passkey envelope wrapping (`PrfWrap`) with self-describing `WebAuthnKeyMetadata` stored in Parquet `footer_key_metadata`

## Usage

```moonbit
let table = @perquet.Table::new(
  [
    @perquet.Column::new("id", @perquet.Int32Col([Some(1), Some(2), Some(3)]), nullable=false),
    @perquet.Column::new("name", @perquet.StringCol([Some("alice"), None, Some("carol")])),
    @perquet.Column::new("score", @perquet.DoubleCol([Some(98.5), Some(87.0), None])),
  ],
  key_value_metadata=[("producer", "perquet.mbt")],
)

// Write Snappy-compressed Parquet bytes
let parquet_bytes = @perquet.write_table(table)

// Inspect footer metadata without decoding pages
let meta = @perquet.read_metadata(parquet_bytes)

// Read all columns or project a subset
let decoded = @perquet.read_table(parquet_bytes)
let projected = @perquet.read_columns(parquet_bytes, ["id", "name"])
```

### Parquet Modular Encryption (`AES_GCM_V1`)

```moonbit
let enc_cfg = @perquet.EncryptionConfig::new(
  footer_key, // 16, 24, or 32 bytes
  column_keys=[@perquet.ColumnEncryptionKey::new("secret", col_key)],
  nonce_seed=random_32_bytes,
)
let encrypted = @perquet.write_table(
  table,
  options={ ..@perquet.WriterOptions::default(), encryption: Some(enc_cfg) },
)

let dec_cfg = @perquet.DecryptionConfig::new(
  footer_key=Some(footer_key),
  column_keys=[("secret", col_key)],
)
let decrypted = @perquet.read_table(encrypted, decryption=Some(dec_cfg))
```

### Passkey Encryption with `simple-webauthn.mbt` (WebAuthn PRF)

```moonbit
// 1. Registration: pass `webauthn_prf_registration_extension()` in
//    `PublicKeyCredentialCreationOptionsJSON.extensions`, then check
//    `webauthn_prf_is_enabled(reg_resp.client_extension_results)`.

// 2. Encrypt with PRF output from `start_authentication()`:
let prf_out = @perquet.extract_webauthn_prf_output(auth_resp.client_extension_results)
let enc_cfg = @perquet.webauthn_prf_encryption_config(
  prf_out,
  salt~,
  credential_id=auth_resp.id,
  rp_id=Some("example.com"),
  nonce_seed=random_32_bytes,
)
let pare_bytes = @perquet.write_table(
  table,
  options={ ..@perquet.WriterOptions::default(), encryption: Some(enc_cfg) },
)

// 3. Decrypt: inspect `WebAuthnKeyMetadata` from the PARE file, build PRF
//    request extensions for `simple-webauthn`, then unlock with the assertion:
let key_meta = @perquet.read_webauthn_key_metadata(pare_bytes).unwrap()
let request_extensions = key_meta.to_prf_request_extensions()
// -> pass `Some(request_extensions)` to `PublicKeyCredentialRequestOptionsJSON.extensions`
let dec_cfg = @perquet.webauthn_prf_decryption_config(
  pare_bytes,
  auth_resp.client_extension_results,
  credential_id=Some(auth_resp.id),
)
let decoded = @perquet.read_table(pare_bytes, decryption=Some(dec_cfg))
```

For multi-passkey access to a single encrypted Parquet file, wrap a shared DEK per passkey with `webauthn_wrap_key` and pass the recipients to `webauthn_envelope_encryption_config`.

## Development

```bash
moon check --deny-warn
moon fmt --check
moon test --target wasm-gc
moon test --target wasm
moon test --target js
moon test --target native
```

### Fuzzing (`moon-fuzz`)

Deterministic byte-mutation, coverage-guided feedback, and structured roundtrip fuzzing harnesses live in `fuzz/` using [`f4ah6o/moon-fuzz`](https://github.com/f4ah6o/moon-fuzz). With `moon-fuzz` cloned alongside `perquet.mbt`:

```bash
# In the parent directory containing perquet.mbt/ and moon-fuzz/
cat << 'EOF' > moon.work
members = ["perquet.mbt", "perquet.mbt/fuzz", "moon-fuzz"]
EOF
moon test -p f4ah6o/perquet_fuzz --target wasm-gc
moon test -p f4ah6o/perquet_fuzz --target wasm
moon test -p f4ah6o/perquet_fuzz --target js
moon test -p f4ah6o/perquet_fuzz --target native
```

### Mutation Testing (`turtles.mbt`)

Mutation testing is configured via `turtles.toml` using [`gpui-mbt/turtles.mbt`](https://github.com/gpui-mbt/turtles.mbt):

```bash
moon install f4ah6o/turtles/cmd/turtles@0.5.1
turtles --dir . --list
turtles --dir . --file src/table.mbt --target native --jobs 2 --fail-under 95
turtles --dir . --file src/encryption.mbt --target native --jobs 2 --fail-under 85
```

## License

MIT
