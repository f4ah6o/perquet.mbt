# perquet.mbt

Pure MoonBit Apache Parquet reader and writer with zero external dependencies, targeting `native`, `js`, `wasm`, and `wasm-gc`.

## Features

- **Thrift Compact Protocol** (`src/thrift.mbt`): Complete binary reader/writer with unknown-field skipping for forward compatibility.
- **Metadata Inspection** (`read_metadata`): Parse `FileMetaData`, schema elements, row groups, column chunks, statistics, and key-value metadata without decoding page payloads.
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

## Development

```bash
moon check
moon test --target wasm-gc
moon test --target wasm
moon test --target js
moon test --target native
```

## License

MIT
