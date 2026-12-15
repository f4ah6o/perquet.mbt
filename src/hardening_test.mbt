///|
test "hardening: table validation errors (turtles survivors)" {
  // Empty column list returns a 0-row, 0-column table
  let empty_tbl = @perquet.Table::new([])
  assert_eq(empty_tbl.num_rows, 0)
  assert_eq(empty_tbl.columns.length(), 0)

  // Mismatched column lengths must fail with SchemaError
  let mut got_mismatch_err = false
  try {
    let _ = @perquet.Table::new([
      @perquet.Column::new("a", @perquet.Int32Col([Some(1), Some(2)])),
      @perquet.Column::new("b", @perquet.Int32Col([Some(1)])),
    ])
  } catch {
    @perquet.SchemaError(_) => got_mismatch_err = true
    _ => ()
  }
  assert_true(got_mismatch_err)
}

///|
test "hardening: rle_decode_hybrid bounds, overflow, bit_width=32, and multi-byte varint" {
  // bit_width_for_max edge cases
  assert_eq(@perquet.bit_width_for_max(0), 0)
  assert_eq(@perquet.bit_width_for_max(-5), 0)
  assert_eq(@perquet.bit_width_for_max(1), 1)

  // Invalid bit_width (< 0 and > 32)
  let mut got_bw_neg = false
  try {
    let _ = @perquet.rle_decode_hybrid(b"\x02\x00", 0, 2, -1, 1)
  } catch {
    @perquet.InvalidFormat(_) => got_bw_neg = true
    _ => ()
  }
  assert_true(got_bw_neg)

  let mut got_bw_high = false
  try {
    let _ = @perquet.rle_decode_hybrid(b"\x02\x00", 0, 2, 33, 1)
  } catch {
    @perquet.InvalidFormat(_) => got_bw_high = true
    _ => ()
  }
  assert_true(got_bw_high)

  // Negative num_values (moon-fuzz panic regression)
  let mut got_neg_num = false
  try {
    let _ = @perquet.rle_decode_hybrid(b"\x02\x00", 0, 2, 1, -1)
  } catch {
    @perquet.InvalidFormat(_) => got_neg_num = true
    _ => ()
  }
  assert_true(got_neg_num)

  // Invalid slice bounds: start < 0, end < start, end > data.length()
  let mut got_bad_start = false
  try {
    let _ = @perquet.rle_decode_hybrid(b"\x02\x00", -1, 2, 1, 1)
  } catch {
    @perquet.InvalidFormat(_) => got_bad_start = true
    _ => ()
  }
  assert_true(got_bad_start)

  let mut got_bad_end_lt = false
  try {
    let _ = @perquet.rle_decode_hybrid(b"\x02\x00", 2, 1, 1, 1)
  } catch {
    @perquet.InvalidFormat(_) => got_bad_end_lt = true
    _ => ()
  }
  assert_true(got_bad_end_lt)

  let mut got_bad_end_gt = false
  try {
    let _ = @perquet.rle_decode_hybrid(b"\x02\x00", 0, 5, 1, 1)
  } catch {
    @perquet.InvalidFormat(_) => got_bad_end_gt = true
    _ => ()
  }
  assert_true(got_bad_end_gt)

  // num_values == 0 returns empty array even on empty input
  assert_eq(@perquet.rle_decode_hybrid(b"", 0, 0, 1, 0), [])

  // Empty values encode returns empty bytes
  assert_eq(@perquet.rle_encode_hybrid([], 4), b"")
  assert_eq(@perquet.rle_encode_hybrid([0, 0], 0), b"")

  // Truncated streams: empty, truncated varint, varint overflow, truncated RLE value, truncated bit-packed
  let mut got_eof_empty = false
  try {
    let _ = @perquet.rle_decode_hybrid(b"", 0, 0, 1, 1)
  } catch {
    @perquet.UnexpectedEof(_) => got_eof_empty = true
    _ => ()
  }
  assert_true(got_eof_empty)

  let mut got_eof_varint = false
  try {
    let _ = @perquet.rle_decode_hybrid(b"\x80", 0, 1, 1, 1)
  } catch {
    @perquet.UnexpectedEof(_) => got_eof_varint = true
    _ => ()
  }
  assert_true(got_eof_varint)

  let mut got_varint_overflow = false
  try {
    let _ = @perquet.rle_decode_hybrid(b"\x80\x80\x80\x80\x80\x01", 0, 6, 1, 1)
  } catch {
    @perquet.InvalidFormat(_) => got_varint_overflow = true
    _ => ()
  }
  assert_true(got_varint_overflow)

  let mut got_eof_rle_val = false
  try {
    // RLE run count=1 (header=0x02), bit_width=16 needs 2 bytes but only 1 present
    let _ = @perquet.rle_decode_hybrid(b"\x02\xaa", 0, 2, 16, 1)
  } catch {
    @perquet.UnexpectedEof(_) => got_eof_rle_val = true
    _ => ()
  }
  assert_true(got_eof_rle_val)

  let mut got_eof_bp = false
  try {
    // Bit-packed run num_groups=1 (header=0x03), bit_width=4 needs 4 bytes but only 2 present
    let _ = @perquet.rle_decode_hybrid(b"\x03\x00\x00", 0, 3, 4, 8)
  } catch {
    @perquet.UnexpectedEof(_) => got_eof_bp = true
    _ => ()
  }
  assert_true(got_eof_bp)

  // RLE run with count > num_values is clamped cleanly
  let clamped = @perquet.rle_decode_hybrid(b"\x14\x2a", 0, 2, 8, 3)
  assert_eq(clamped, [42, 42, 42])

  // bit_width = 16 multi-byte RLE value & bit_width = 32 roundtrip
  let vals16 = [
    0x1234, 0x1234, 0x1234, 0x1234, 0x1234, 0x1234, 0x1234, 0x1234, 0x1234,
  ]
  let enc16 = @perquet.rle_encode_hybrid(vals16, 16)
  assert_eq(
    @perquet.rle_decode_hybrid(enc16, 0, enc16.length(), 16, vals16.length()),
    vals16,
  )

  // bit_width = 32 with high bit set (tests bit_width == 32 mask path)
  let vals32 : Array[Int32] = [
    0x12345678, 0x12345678, 0x12345678, 0x12345678, 0x12345678, 0x12345678, 0x12345678,
    0x12345678,
  ]
  let enc32 = @perquet.rle_encode_hybrid(vals32, 32)
  assert_eq(
    @perquet.rle_decode_hybrid(enc32, 0, enc32.length(), 32, vals32.length()),
    vals32,
  )

  // Multi-byte varint run (>= 128 values -> header >= 256)
  let long_run : Array[Int32] = Array::make(140, 3)
  let enc_long = @perquet.rle_encode_hybrid(long_run, 3)
  assert_eq(
    @perquet.rle_decode_hybrid(enc_long, 0, enc_long.length(), 3, 140),
    long_run,
  )
}

///|
test "hardening: snappy varint bomb and malformed stream rejection" {
  // Varint claiming ~2 GiB uncompressed on a 5-byte input must return CompressionError (no OOM)
  let mut got_bomb_err = false
  try {
    let _ = @perquet.snappy_decompress(b"\xff\xff\xff\xff\x07")
  } catch {
    @perquet.CompressionError(_) => got_bomb_err = true
    _ => ()
  }
  assert_true(got_bomb_err)
}

///|
test "hardening: encryption magic, crypto metadata, and config edge cases (turtles survivors)" {
  // Short buffers (< 12 bytes)
  assert_false(@perquet.is_encrypted_footer_parquet(b"PARE"))
  assert_false(@perquet.is_encrypted_footer_parquet(b"PAREPAREPAR"))

  // Leading PARE without trailing PARE, and vice versa
  assert_false(@perquet.is_encrypted_footer_parquet(b"PARE0000PAR1"))
  assert_false(@perquet.is_encrypted_footer_parquet(b"PAR10000PARE"))
  assert_true(@perquet.is_encrypted_footer_parquet(b"PARE0000PARE"))

  // read_crypto_metadata: short buffer -> InvalidMagic
  let mut got_short = false
  try {
    let _ = @perquet.read_crypto_metadata(b"PARE")
  } catch {
    @perquet.InvalidMagic(_) => got_short = true
    _ => ()
  }
  assert_true(got_short)

  // read_crypto_metadata: valid PAR1 -> None
  let t = @perquet.Table::new([
    @perquet.Column::new("a", @perquet.Int32Col([Some(1)])),
    @perquet.Column::new("b", @perquet.Int32Col([Some(2)])),
  ])
  let plain_parquet = @perquet.write_table(t)
  assert_eq(@perquet.read_crypto_metadata(plain_parquet), None)

  // read_crypto_metadata: mismatched magic (PAR1..PARE and PARE..PAR1 and XXXX..XXXX)
  let bad_magics : Array[Bytes] = [
    b"PAR10000PARE", b"PARE0000PAR1", b"XXXX0000XXXX",
  ]
  for bm in bad_magics {
    let mut got_magic_err = false
    try {
      let _ = @perquet.read_crypto_metadata(bm)
    } catch {
      @perquet.InvalidMagic(_) => got_magic_err = true
      _ => ()
    }
    assert_true(got_magic_err)
  }

  // read_crypto_metadata: PARE with invalid footer length (negative and too large)
  let mut got_neg_len = false
  try {
    let _ = @perquet.read_crypto_metadata(b"PARE\xff\xff\xff\xffPARE")
  } catch {
    @perquet.InvalidFormat(_) => got_neg_len = true
    _ => ()
  }
  assert_true(got_neg_len)

  let mut got_big_len = false
  try {
    let _ = @perquet.read_crypto_metadata(b"PARE\x10\x00\x00\x00PARE")
  } catch {
    @perquet.InvalidFormat(_) => got_big_len = true
    _ => ()
  }
  assert_true(got_big_len)

  // Config defaults & multi-column key lookup (non-first match & missing match)
  let fk = b"0123456789abcdef"
  let ck1 = b"aaaaaaaaaaaaaaaa"
  let ck2 = b"bbbbbbbbbbbbbbbb"
  let default_enc = @perquet.EncryptionConfig::new(fk)
  assert_true(default_enc.uniform_encryption)
  assert_true(default_enc.store_aad_prefix)
  let default_dec = @perquet.DecryptionConfig::new(footer_key=Some(fk))
  assert_true(default_dec.check_plaintext_footer_integrity)

  let multi_enc = @perquet.EncryptionConfig::new(fk, uniform_encryption=false, column_keys=[
    @perquet.ColumnEncryptionKey::new("a", ck1),
    @perquet.ColumnEncryptionKey::new("b", ck2),
  ])
  let enc_bytes = @perquet.write_table(t, options={
    compression: @perquet.Uncompressed,
    row_group_size: 10,
    created_by: "hardening",
    encryption: Some(multi_enc),
  })
  let multi_dec = @perquet.DecryptionConfig::new(footer_key=Some(fk), column_keys=[
    ("a", ck1),
    ("b", ck2),
  ])
  assert_eq(@perquet.read_table(enc_bytes, decryption=Some(multi_dec)), t)
}
