///|
fn error_label(err : @perquet.ParquetError) -> String {
  match err {
    InvalidMagic(msg) => "InvalidMagic: " + msg
    UnexpectedEof(msg) => "UnexpectedEof: " + msg
    InvalidThrift(msg) => "InvalidThrift: " + msg
    InvalidFormat(msg) => "InvalidFormat: " + msg
    UnsupportedFeature(msg) => "UnsupportedFeature: " + msg
    CompressionError(msg) => "CompressionError: " + msg
    SchemaError(msg) => "SchemaError: " + msg
    EncryptionError(msg) => "EncryptionError: " + msg
  }
}

///|
fn error_feature_id(err : @perquet.ParquetError) -> Int32 {
  match err {
    InvalidMagic(_) => 1
    UnexpectedEof(_) => 2
    InvalidThrift(_) => 3
    InvalidFormat(_) => 4
    UnsupportedFeature(_) => 5
    CompressionError(_) => 6
    SchemaError(_) => 7
    EncryptionError(_) => 8
  }
}

///|
fn make_seed_tables() -> Array[Bytes] {
  let seeds : Array[Bytes] = [
    b"PAR1\x00\x00\x00\x00PAR1", b"PARE\x00\x00\x00\x00PARE",
  ]
  try {
    let table = @perquet.Table::new(
      [
        @perquet.Column::new(
          "b",
          @perquet.BoolCol([Some(true), None, Some(false)]),
        ),
        @perquet.Column::new(
          "i32",
          @perquet.Int32Col([Some(-1), Some(0), Some(42)]),
        ),
        @perquet.Column::new(
          "i64",
          @perquet.Int64Col([Some(100L), None, Some(-5L)]),
        ),
        @perquet.Column::new(
          "s",
          @perquet.StringCol([Some("a"), Some(""), None]),
        ),
      ],
      key_value_metadata=[("k", "v")],
    )
    let plain_opts : @perquet.WriterOptions = {
      compression: @perquet.Uncompressed,
      row_group_size: 2,
      created_by: "fuzz",
      encryption: None,
    }
    seeds.push(@perquet.write_table(table, options=plain_opts))
    let snappy_opts : @perquet.WriterOptions = {
      compression: @perquet.Snappy,
      row_group_size: 2,
      created_by: "fuzz",
      encryption: None,
    }
    seeds.push(@perquet.write_table(table, options=snappy_opts))
    let key = b"0123456789abcdef"
    let enc = @perquet.EncryptionConfig::new(key, uniform_encryption=true)
    let enc_opts : @perquet.WriterOptions = {
      compression: @perquet.Snappy,
      row_group_size: 2,
      created_by: "fuzz",
      encryption: Some(enc),
    }
    seeds.push(@perquet.write_table(table, options=enc_opts))
    let pt_enc = @perquet.EncryptionConfig::new(
      key,
      uniform_encryption=true,
      plaintext_footer=true,
    )
    let pt_opts : @perquet.WriterOptions = {
      compression: @perquet.Uncompressed,
      row_group_size: 2,
      created_by: "fuzz",
      encryption: Some(pt_enc),
    }
    seeds.push(@perquet.write_table(table, options=pt_opts))
  } catch {
    _ => ()
  }
  seeds
}

///|
test "fuzz: snappy decompress never panics on arbitrary bytes" {
  let seeds : Array[Bytes] = [
    @perquet.snappy_compress(b""),
    @perquet.snappy_compress(b"hello parquet"),
    @perquet.snappy_compress(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    b"\x00",
    b"\xff\xff\xff\xff\xff",
  ]
  let report = @fuzz.fuzz(
    fn(input : Bytes) -> @fuzz.FuzzVerdict {
      try {
        let _ = @perquet.snappy_decompress(input)
      } catch {
        _ => ()
      }
      Pass
    },
    seeds~,
    config=@fuzz.FuzzConfig::new(
      seed=0x5A170001UL,
      max_iterations=300,
      max_input_len=256,
    ),
  )
  assert_eq(report.finding, None)
}

///|
test "fuzz: snappy compress/decompress roundtrip" {
  let gen_bytes = @gen.bytes_of(max_len=256)
  let report = @fuzz.fuzz_typed(
    gen_bytes,
    fn(data : Bytes) -> @fuzz.FuzzVerdict {
      let compressed = @perquet.snappy_compress(data)
      try {
        let decompressed = @perquet.snappy_decompress(compressed)
        if decompressed == data {
          Pass
        } else {
          Fail("snappy roundtrip mismatch")
        }
      } catch {
        e => Fail("snappy decompress failed: \{error_label(e)}")
      }
    },
    config=@fuzz.FuzzConfig::new(seed=0x5A170002UL, max_iterations=200),
  )
  assert_eq(report.finding, None)
}

///|
test "fuzz: rle hybrid decode never panics and encode/decode roundtrips" {
  // Crash fuzzing on arbitrary bytes with varying bit widths and num_values
  let crash_report = @fuzz.fuzz(
    fn(input : Bytes) -> @fuzz.FuzzVerdict {
      if input.length() < 2 {
        return Reject
      }
      let bw = input[0].to_int() % 35 - 1 // includes -1..33 to test bounds
      let num_values = input[1].to_int() % 64
      try {
        let _ = @perquet.rle_decode_hybrid(
          input,
          2,
          input.length(),
          bw,
          num_values,
        )
      } catch {
        _ => ()
      }
      Pass
    },
    seeds=[
      b"\x01\x05\x0a\x01", b"\x00\x05", b"\x05\x10\x03\x00\x00\x00\x00\x00",
    ],
    config=@fuzz.FuzzConfig::new(
      seed=0x5A170003UL,
      max_iterations=300,
      max_input_len=128,
    ),
  )
  assert_eq(crash_report.finding, None)

  // Structured roundtrip fuzzing across bit widths 0..16
  let rle_gen = @gen.Gen::new(fn(
    u : @gen.Unstructured,
  ) -> (Int32, Array[Int32]) {
    let bw = u.int_in_range(0, 16)
    let len = u.int_in_range(0, 48)
    let max_val = if bw == 0 { 0 } else { (1 << bw) - 1 }
    let vals : Array[Int32] = []
    for _ in 0..<len {
      if max_val == 0 {
        vals.push(0)
      } else {
        vals.push(u.int_in_range(0, max_val))
      }
    }
    (bw, vals)
  })
  let rt_report = @fuzz.fuzz_typed(
    rle_gen,
    fn(case_ : (Int32, Array[Int32])) -> @fuzz.FuzzVerdict {
      let (bw, vals) = case_
      let encoded = @perquet.rle_encode_hybrid(vals, bw)
      try {
        let decoded = @perquet.rle_decode_hybrid(
          encoded,
          0,
          encoded.length(),
          bw,
          vals.length(),
        )
        if decoded == vals {
          Pass
        } else {
          Fail("rle roundtrip mismatch for bw=\{bw} len=\{vals.length()}")
        }
      } catch {
        e => Fail("rle decode failed: \{error_label(e)}")
      }
    },
    config=@fuzz.FuzzConfig::new(seed=0x5A170004UL, max_iterations=200),
  )
  assert_eq(rt_report.finding, None)
}

///|
test "fuzz: parquet reader coverage-guided mutation never panics" {
  let seeds = make_seed_tables()
  let dec = @perquet.DecryptionConfig::new(footer_key=Some(b"0123456789abcdef"))
  let report = @fuzz.fuzz_with_feedback(
    fn(input : Bytes) -> (@fuzz.FuzzVerdict, Array[Int32]) {
      let features : Array[Int32] = []
      if @perquet.is_encrypted_footer_parquet(input) {
        features.push(100)
      }
      try {
        let _ = @perquet.read_metadata(input)
        features.push(200)
      } catch {
        e => features.push(200 + error_feature_id(e))
      }
      try {
        let _ = @perquet.read_table(input)
        features.push(300)
      } catch {
        e => features.push(300 + error_feature_id(e))
      }
      try {
        let _ = @perquet.read_table(input, decryption=Some(dec))
        features.push(400)
      } catch {
        e => features.push(400 + error_feature_id(e))
      }
      try {
        let _ = @perquet.read_crypto_metadata(input)
        features.push(500)
      } catch {
        e => features.push(500 + error_feature_id(e))
      }
      try {
        let _ = @perquet.read_webauthn_key_metadata(input)
        features.push(600)
      } catch {
        e => features.push(600 + error_feature_id(e))
      }
      (Pass, features)
    },
    seeds~,
    config=@fuzz.FuzzConfig::new(
      seed=0x5A170005UL,
      max_iterations=250,
      max_input_len=4096,
    ),
  )
  assert_eq(report.finding, None)
  assert_true(report.unique_features >= 4)
}

///|
test "fuzz: crypto aes-gcm, base64url, and webauthn metadata" {
  // Base64url roundtrip
  let b64_report = @fuzz.fuzz_typed(
    @gen.bytes_of(max_len=128),
    fn(raw : Bytes) -> @fuzz.FuzzVerdict {
      let enc = @perquet.base64url_encode(raw)
      try {
        let dec = @perquet.base64url_decode(enc)
        if dec == raw {
          Pass
        } else {
          Fail("base64url roundtrip mismatch")
        }
      } catch {
        e => Fail("base64url decode failed: \{error_label(e)}")
      }
    },
    config=@fuzz.FuzzConfig::new(seed=0x5A170006UL, max_iterations=150),
  )
  assert_eq(b64_report.finding, None)

  // AES-GCM encrypt/decrypt roundtrip + tamper detection
  let gcm_gen = @gen.Gen::new(fn(
    u : @gen.Unstructured,
  ) -> (Bytes, Bytes, Bytes, Bytes) {
    let key_len = match u.int_in_range(0, 2) {
      0 => 16
      1 => 24
      _ => 32
    }
    let key_buf = FixedArray::make(key_len, b'\x00')
    for i in 0..<key_len {
      key_buf[i] = u.next_byte()
    }
    let nonce_buf = FixedArray::make(12, b'\x00')
    for i in 0..<12 {
      nonce_buf[i] = u.next_byte()
    }
    let aad = u.next_bytes(max_len=32)
    let pt = u.next_bytes(max_len=96)
    (Bytes::from_array(key_buf), Bytes::from_array(nonce_buf), aad, pt)
  })
  let gcm_report = @fuzz.fuzz_typed(
    gcm_gen,
    fn(case_ : (Bytes, Bytes, Bytes, Bytes)) -> @fuzz.FuzzVerdict {
      let (key, nonce, aad, pt) = case_
      try {
        let (ct, tag) = @perquet.aes_gcm_encrypt(key, nonce, aad, pt)
        let dec = @perquet.aes_gcm_decrypt(key, nonce, aad, ct, tag)
        if dec != pt {
          return Fail("aes-gcm roundtrip mismatch")
        }
        // Flip 1 bit in tag and verify authentication fails
        let bad_tag_arr = FixedArray::make(tag.length(), b'\x00')
        for i in 0..<tag.length() {
          bad_tag_arr[i] = tag[i]
        }
        bad_tag_arr[0] = (bad_tag_arr[0].to_int() ^ 0x01).to_byte()
        let bad_tag = Bytes::from_array(bad_tag_arr)
        let mut rejected = false
        try {
          let _ = @perquet.aes_gcm_decrypt(key, nonce, aad, ct, bad_tag)
        } catch {
          @perquet.EncryptionError(_) => rejected = true
          _ => ()
        }
        if rejected {
          Pass
        } else {
          Fail("tampered tag was accepted")
        }
      } catch {
        e => Fail("aes-gcm failed: \{error_label(e)}")
      }
    },
    config=@fuzz.FuzzConfig::new(seed=0x5A170007UL, max_iterations=100),
  )
  assert_eq(gcm_report.finding, None)

  // WebAuthnKeyMetadata::from_bytes crash fuzzing
  let wa_report = @fuzz.fuzz(
    fn(input : Bytes) -> @fuzz.FuzzVerdict {
      try {
        let _ = @perquet.WebAuthnKeyMetadata::from_bytes(input)
      } catch {
        _ => ()
      }
      Pass
    },
    seeds=[
      b"{\"v\":1,\"mode\":\"prf-hkdf\",\"key_bits\":128,\"recipients\":[{\"credential_id\":\"cid\",\"salt\":\"AAAA\"}]}",
      b"{}", b"invalid",
    ],
    config=@fuzz.FuzzConfig::new(
      seed=0x5A170008UL,
      max_iterations=200,
      max_input_len=256,
    ),
  )
  assert_eq(wa_report.finding, None)
}

///|
test "fuzz: structured parquet table write/read roundtrip" {
  let table_gen = @gen.Gen::new(fn(
    u : @gen.Unstructured,
  ) -> (@perquet.Table, @perquet.WriterOptions, @perquet.DecryptionConfig?) {
    let n = u.int_in_range(0, 12)
    let bools : Array[Bool?] = []
    let i32s : Array[Int32?] = []
    let i64s : Array[Int64?] = []
    let strs : Array[String?] = []
    let bins : Array[Bytes?] = []
    for _ in 0..<n {
      bools.push(if u.next_bool() { Some(u.next_bool()) } else { None })
      i32s.push(if u.next_bool() { Some(u.next_int()) } else { None })
      i64s.push(if u.next_bool() { Some(u.next_int64()) } else { None })
      strs.push(
        if u.next_bool() {
          Some(u.next_ascii_string(max_len=16))
        } else {
          None
        },
      )
      bins.push(
        if u.next_bool() {
          Some(u.next_bytes(max_len=16))
        } else {
          None
        },
      )
    }
    let table : @perquet.Table = {
      columns: [
        @perquet.Column::new("b", @perquet.BoolCol(bools)),
        @perquet.Column::new("i32", @perquet.Int32Col(i32s)),
        @perquet.Column::new("i64", @perquet.Int64Col(i64s)),
        @perquet.Column::new("s", @perquet.StringCol(strs)),
        @perquet.Column::new("bin", @perquet.BytesCol(bins)),
      ],
      num_rows: n,
      key_value_metadata: [],
    }
    let codec = if u.next_bool() {
      @perquet.Snappy
    } else {
      @perquet.Uncompressed
    }
    let rg_size = u.int_in_range(1, 6)
    let use_enc = u.next_bool()
    let (enc_opt, dec_opt) = if use_enc {
      let key = b"0123456789abcdef"
      let pt_footer = u.next_bool()
      let enc = @perquet.EncryptionConfig::new(
        key,
        uniform_encryption=true,
        plaintext_footer=pt_footer,
      )
      let dec = @perquet.DecryptionConfig::new(footer_key=Some(key))
      (Some(enc), Some(dec))
    } else {
      (None, None)
    }
    let opts : @perquet.WriterOptions = {
      compression: codec,
      row_group_size: rg_size,
      created_by: "moon-fuzz",
      encryption: enc_opt,
    }
    (table, opts, dec_opt)
  })
  let report = @fuzz.fuzz_typed(
    table_gen,
    fn(
      case_ : (
        @perquet.Table,
        @perquet.WriterOptions,
        @perquet.DecryptionConfig?,
      ),
    ) -> @fuzz.FuzzVerdict {
      let (table, opts, dec_opt) = case_
      try {
        let raw = @perquet.write_table(table, options=opts)
        let decoded = @perquet.read_table(raw, decryption=dec_opt)
        if decoded == table {
          Pass
        } else {
          Fail("table roundtrip mismatch (rows=\{table.num_rows})")
        }
      } catch {
        e => Fail("table roundtrip error: \{error_label(e)}")
      }
    },
    config=@fuzz.FuzzConfig::new(seed=0x5A170009UL, max_iterations=80),
  )
  assert_eq(report.finding, None)
}
