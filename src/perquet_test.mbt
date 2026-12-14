///|
test "snappy roundtrip empty, small, repetitive, and multi-block" {
  // Empty
  let empty = Bytes::make(0, b'\x00')
  let comp_empty = @perquet.snappy_compress(empty)
  assert_eq(@perquet.snappy_decompress(comp_empty), empty)

  // Small literal
  let small = b"hello parquet!"
  let comp_small = @perquet.snappy_compress(small)
  assert_eq(@perquet.snappy_decompress(comp_small), small)

  // Repetitive pattern (triggers 1-byte and 2-byte copies)
  let rep_buf = Buffer()
  for i in 0..<200 {
    rep_buf.write_bytesview(b"Apache Parquet columnar storage format! ")
    rep_buf.write_byte((i & 0xFF).to_byte())
  }
  let rep = rep_buf.to_bytes()
  let comp_rep = @perquet.snappy_compress(rep)
  assert_true(comp_rep.length() < rep.length() / 4)
  assert_eq(@perquet.snappy_decompress(comp_rep), rep)

  // Multi-block (> 64 KiB)
  let big_buf = Buffer(capacity=70000)
  for i in 0..<70000 {
    big_buf.write_byte(((i * 7 + i / 256) & 0xFF).to_byte())
  }
  let big = big_buf.to_bytes()
  let comp_big = @perquet.snappy_compress(big)
  assert_eq(@perquet.snappy_decompress(comp_big), big)
}

///|
test "rle hybrid roundtrip across bit widths and mixed runs" {
  // Bit width 0
  let zeros = [0, 0, 0, 0, 0]
  let enc0 = @perquet.rle_encode_hybrid(zeros, 0)
  assert_eq(@perquet.rle_decode_hybrid(enc0, 0, enc0.length(), 0, 5), zeros)

  // Bit width 1 (definition levels with runs and alternating bits)
  let defs = [
    1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1,
  ]
  let enc1 = @perquet.rle_encode_hybrid(defs, 1)
  assert_eq(
    @perquet.rle_decode_hybrid(enc1, 0, enc1.length(), 1, defs.length()),
    defs,
  )

  // Bit width 5 (dictionary-style mixed runs)
  let vals : Array[Int32] = []
  for i in 0..<20 {
    vals.push(i % 19)
  }
  for _ in 0..<15 {
    vals.push(7)
  }
  for i in 0..<11 {
    vals.push(i * 3 % 31)
  }
  let bw = @perquet.bit_width_for_max(31)
  assert_eq(bw, 5)
  let enc5 = @perquet.rle_encode_hybrid(vals, bw)
  assert_eq(
    @perquet.rle_decode_hybrid(enc5, 0, enc5.length(), bw, vals.length()),
    vals,
  )
}

///|
test "parquet write and read roundtrip all physical types (Snappy & Uncompressed)" {
  let table = @perquet.Table::new(
    [
      @perquet.Column::new(
        "b_req",
        @perquet.BoolCol([
          Some(true),
          Some(false),
          Some(true),
          Some(false),
          Some(true),
        ]),
        nullable=false,
      ),
      @perquet.Column::new(
        "b_opt",
        @perquet.BoolCol([Some(true), None, Some(false), None, Some(true)]),
      ),
      @perquet.Column::new(
        "i32",
        @perquet.Int32Col([Some(-1), Some(0), None, Some(42), Some(2147483647)]),
      ),
      @perquet.Column::new(
        "i64",
        @perquet.Int64Col([
          Some(-9000000000L),
          None,
          Some(0L),
          Some(1234567890123L),
          None,
        ]),
      ),
      @perquet.Column::new(
        "f32",
        @perquet.FloatCol([Some(1.5), Some(-0.25), None, Some(0.0), Some(3.25)]),
      ),
      @perquet.Column::new(
        "f64",
        @perquet.DoubleCol([
          Some(3.141592653589793),
          None,
          Some(-2.5),
          Some(0.0),
          Some(1.0e10),
        ]),
      ),
      @perquet.Column::new(
        "utf8",
        @perquet.StringCol([
          Some("hello"),
          Some("こんにちは"),
          None,
          Some(""),
          Some("parquet"),
        ]),
      ),
      @perquet.Column::new(
        "bin",
        @perquet.BytesCol([
          Some(b"\x00\x01"),
          None,
          Some(b""),
          Some(b"\xff\xfe"),
          Some(b"abc"),
        ]),
      ),
      @perquet.Column::new(
        "fix3",
        @perquet.FixedBytesCol(3, [
          Some(b"ABC"),
          None,
          Some(b"123"),
          Some(b"\x00\x01\x02"),
          None,
        ]),
      ),
    ],
    key_value_metadata=[("author", "perquet.mbt"), ("dataset", "roundtrip")],
  )

  // Snappy with multiple row groups (row_group_size=2 -> 3 row groups)
  let snappy_opts : @perquet.WriterOptions = {
    compression: @perquet.Snappy,
    row_group_size: 2,
    created_by: "perquet.mbt test",
    encryption: None,
  }
  let snappy_bytes = @perquet.write_table(table, options=snappy_opts)
  let meta = @perquet.read_metadata(snappy_bytes)
  assert_eq(meta.num_rows, 5L)
  assert_eq(meta.row_groups.length(), 3)
  assert_eq(meta.created_by, Some("perquet.mbt test"))
  let decoded_snappy = @perquet.read_table(snappy_bytes)
  assert_eq(decoded_snappy, table)

  // Uncompressed single row group
  let plain_opts : @perquet.WriterOptions = {
    compression: @perquet.Uncompressed,
    row_group_size: 100,
    created_by: "perquet.mbt test",
    encryption: None,
  }
  let plain_bytes = @perquet.write_table(table, options=plain_opts)
  let decoded_plain = @perquet.read_table(plain_bytes)
  assert_eq(decoded_plain, table)

  // Column projection
  let projected = @perquet.read_columns(snappy_bytes, ["utf8", "i32"])
  assert_eq(projected.columns.length(), 2)
  assert_eq(projected.columns[0].name, "utf8")
  assert_eq(projected.columns[1].name, "i32")
  assert_eq(projected.columns[0], table.column("utf8").unwrap())
  assert_eq(projected.columns[1], table.column("i32").unwrap())
}

///|
test "parquet empty table and all-null column" {
  let empty_table = @perquet.Table::new([
    @perquet.Column::new("id", @perquet.Int32Col([])),
    @perquet.Column::new("name", @perquet.StringCol([])),
  ])
  let raw = @perquet.write_table(empty_table)
  let meta = @perquet.read_metadata(raw)
  assert_eq(meta.num_rows, 0L)
  assert_eq(meta.row_groups.length(), 0)
  let decoded = @perquet.read_table(raw)
  assert_eq(decoded, empty_table)

  let all_null = @perquet.Table::new([
    @perquet.Column::new("x", @perquet.Int64Col([None, None, None])),
  ])
  let raw_null = @perquet.write_table(all_null)
  assert_eq(@perquet.read_table(raw_null), all_null)
}

///|
test "parquet error handling" {
  let mut got_invalid_magic = false
  ignore(@perquet.read_metadata(b"NOT_PARQUET_DATA")) catch {
    @perquet.InvalidMagic(_) => got_invalid_magic = true
    _ => ()
  }
  assert_true(got_invalid_magic)

  let bad_null_table = @perquet.Table::new([
    @perquet.Column::new(
      "req",
      @perquet.Int32Col([Some(1), None]),
      nullable=false,
    ),
  ])
  let mut got_schema_err = false
  ignore(@perquet.write_table(bad_null_table)) catch {
    @perquet.SchemaError(_) => got_schema_err = true
    _ => ()
  }
  assert_true(got_schema_err)
}
