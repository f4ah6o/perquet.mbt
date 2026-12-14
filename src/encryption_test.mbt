///|
fn hex_nibble(c : Int32) -> Int32 {
  if c >= 48 && c <= 57 {
    c - 48
  } else if c >= 97 && c <= 102 {
    c - 87
  } else if c >= 65 && c <= 70 {
    c - 55
  } else {
    abort("invalid hex character")
  }
}

///|
fn from_hex(s : String) -> Bytes {
  let n = s.length() / 2
  Bytes::makei(n, fn(i) {
    let hi = hex_nibble(s[i * 2].to_int())
    let lo = hex_nibble(s[i * 2 + 1].to_int())
    ((hi << 4) | lo).to_byte()
  })
}

///|
fn to_hex(data : Bytes) -> String {
  let digits = "0123456789abcdef"
  let sb = StringBuilder()
  for i = 0; i < data.length(); i = i + 1 {
    let b = data[i].to_int()
    sb.write_char(digits[(b >> 4) & 0x0F].to_int().unsafe_to_char())
    sb.write_char(digits[b & 0x0F].to_int().unsafe_to_char())
  }
  sb.to_string()
}

///|
fn flip_byte(data : Bytes, idx : Int32) -> Bytes {
  Bytes::makei(data.length(), fn(i) {
    if i == idx {
      (data[i].to_int() ^ 0x01).to_byte()
    } else {
      data[i]
    }
  })
}

///|
test "crypto: SHA-256, HMAC-SHA256, HKDF-SHA256 RFC test vectors" {
  // FIPS 180-4 SHA-256
  assert_eq(
    to_hex(@perquet.sha256(b"")),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
  assert_eq(
    to_hex(@perquet.sha256(b"abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  )
  assert_eq(
    to_hex(
      @perquet.sha256(
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
      ),
    ),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
  )

  // RFC 4231 Test Case 2 (Jefe / what do ya want for nothing?)
  assert_eq(
    to_hex(@perquet.hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
  )

  // RFC 5869 Test Case 1 (HKDF-SHA256)
  let ikm = from_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
  let salt = from_hex("000102030405060708090a0b0c")
  let info = from_hex("f0f1f2f3f4f5f6f7f8f9")
  let okm = @perquet.hkdf_sha256(ikm, salt, info, 42)
  assert_eq(
    to_hex(okm),
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
  )
}

///|
test "crypto: AES-128-GCM and AES-256-GCM NIST SP 800-38D vectors" {
  // NIST Test Case 1: AES-128-GCM, empty PT, empty AAD
  let k128_0 = from_hex("00000000000000000000000000000000")
  let iv_0 = from_hex("000000000000000000000000")
  let (ct1, tag1) = @perquet.aes_gcm_encrypt(k128_0, iv_0, b"", b"")
  assert_eq(to_hex(ct1), "")
  assert_eq(to_hex(tag1), "58e2fccefa7e3061367f1d57a4e7455a")
  assert_eq(@perquet.aes_gcm_decrypt(k128_0, iv_0, ct1, b"", tag1), b"")

  // NIST Test Case 4: AES-128-GCM with AAD
  let k4 = from_hex("feffe9928665731c6d6a8f9467308308")
  let iv4 = from_hex("cafebabefacedbaddecaf888")
  let pt4 = from_hex(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
  )
  let aad4 = from_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
  let (ct4, tag4) = @perquet.aes_gcm_encrypt(k4, iv4, aad4, pt4)
  assert_eq(
    to_hex(ct4),
    "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
  )
  assert_eq(to_hex(tag4), "5bc94fbc3221a5db94fae95ae7121a47")
  assert_eq(@perquet.aes_gcm_decrypt(k4, iv4, aad4, ct4, tag4), pt4)

  // NIST Test Case 16: AES-256-GCM with AAD
  let k16 = from_hex(
    "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
  )
  let (ct16, tag16) = @perquet.aes_gcm_encrypt(k16, iv4, aad4, pt4)
  assert_eq(
    to_hex(ct16),
    "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
  )
  assert_eq(to_hex(tag16), "76fc6ece0f4e1768cddf8853bb2d551b")
  assert_eq(@perquet.aes_gcm_decrypt(k16, iv4, aad4, ct16, tag16), pt4)

  // Base64URL roundtrip
  let sample = b"\x00\x10\x83\x10\x51\x87\x20\x92\x8b\x30\xd3\x8f\xfb\xff"
  let b64u = @perquet.base64url_encode(sample)
  assert_eq(@perquet.base64url_decode(b64u), sample)
}

///|
test "encryption: PARE uniform + per-column keys + AAD prefix + tamper detection" {
  let table = @perquet.Table::new([
    @perquet.Column::new(
      "id",
      @perquet.Int32Col([Some(1), Some(2), Some(3), Some(4)]),
    ),
    @perquet.Column::new(
      "name",
      @perquet.StringCol([Some("alice"), None, Some("carol"), Some("dave")]),
    ),
    @perquet.Column::new(
      "secret",
      @perquet.Int64Col([Some(9001L), Some(9002L), None, Some(9004L)]),
    ),
  ])

  let fk = from_hex("000102030405060708090a0b0c0d0e0f")
  let ck = from_hex(
    "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
  )
  let enc_cfg = @perquet.EncryptionConfig::new(
    fk,
    footer_key_metadata=Some(b"fk-id-1"),
    column_keys=[
      @perquet.ColumnEncryptionKey::new(
        "secret",
        ck,
        key_metadata=Some(b"ck-secret"),
      ),
    ],
    aad_prefix=Some(b"tenant-42"),
    store_aad_prefix=false,
    nonce_seed=b"deterministic-test-seed-00000001",
  )
  let opts : @perquet.WriterOptions = {
    compression: @perquet.Snappy,
    row_group_size: 2,
    created_by: "perquet.mbt enc test",
    encryption: Some(enc_cfg),
  }
  let enc_bytes = @perquet.write_table(table, options=opts)
  assert_true(@perquet.is_encrypted_footer_parquet(enc_bytes))

  // Inspect FileCryptoMetaData before decrypting
  let fcm = @perquet.read_crypto_metadata(enc_bytes).unwrap()
  assert_eq(fcm.key_metadata, Some(b"fk-id-1"))

  // Reading without decryption config must fail
  let mut failed_no_key = false
  let _ = @perquet.read_table(enc_bytes) catch {
    _ => {
      failed_no_key = true
      table
    }
  }
  assert_true(failed_no_key)

  // Reading with missing aad_prefix must fail
  let dec_missing_aad = @perquet.DecryptionConfig::new(footer_key=Some(fk), column_keys=[
    ("secret", ck),
  ])
  let mut failed_bad_aad = false
  let _ = @perquet.read_table(enc_bytes, decryption=Some(dec_missing_aad)) catch {
    _ => {
      failed_bad_aad = true
      table
    }
  }
  assert_true(failed_bad_aad)

  // Reading with correct keys + aad_prefix succeeds (full & projected)
  let dec_ok = @perquet.DecryptionConfig::new(
    footer_key=Some(fk),
    column_keys=[("secret", ck)],
    aad_prefix=Some(b"tenant-42"),
  )
  let decoded = @perquet.read_table(enc_bytes, decryption=Some(dec_ok))
  assert_eq(decoded, table)
  let projected = @perquet.read_columns(
    enc_bytes,
    ["secret", "id"],
    decryption=Some(dec_ok),
  )
  assert_eq(projected.columns.length(), 2)
  assert_eq(projected.columns[0], table.column("secret").unwrap())
  assert_eq(projected.columns[1], table.column("id").unwrap())

  // Tampering with an encrypted byte must fail authentication
  let tampered = flip_byte(enc_bytes, 16)
  let mut failed_tamper = false
  let _ = @perquet.read_table(tampered, decryption=Some(dec_ok)) catch {
    _ => {
      failed_tamper = true
      table
    }
  }
  assert_true(failed_tamper)
}

///|
test "encryption: PAR1 signed plaintext footer + partial column encryption" {
  let table = @perquet.Table::new([
    @perquet.Column::new("public_id", @perquet.Int32Col([Some(10), Some(20)])),
    @perquet.Column::new(
      "private_note",
      @perquet.StringCol([Some("top"), Some("secret")]),
    ),
  ])
  let fk = from_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
  let ck = from_hex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
  let enc_cfg = @perquet.EncryptionConfig::new(
    fk,
    plaintext_footer=true,
    uniform_encryption=false,
    column_keys=[@perquet.ColumnEncryptionKey::new("private_note", ck)],
    nonce_seed=b"par1-signed-seed-000000000000001",
  )
  let opts : @perquet.WriterOptions = {
    compression: @perquet.Uncompressed,
    row_group_size: 100,
    created_by: "perquet.mbt",
    encryption: Some(enc_cfg),
  }
  let par1_bytes = @perquet.write_table(table, options=opts)
  assert_false(@perquet.is_encrypted_footer_parquet(par1_bytes))

  // Plaintext column can be read even without column key when skipping footer sig check
  let dec_pub = @perquet.DecryptionConfig::new(
    check_plaintext_footer_integrity=false,
  )
  let pub_only = @perquet.read_columns(
    par1_bytes,
    ["public_id"],
    decryption=Some(dec_pub),
  )
  assert_eq(pub_only.columns[0], table.column("public_id").unwrap())

  // Full table read with footer signature verification + column key succeeds
  let dec_full = @perquet.DecryptionConfig::new(
    footer_key=Some(fk),
    column_keys=[("private_note", ck)],
    check_plaintext_footer_integrity=true,
  )
  assert_eq(@perquet.read_table(par1_bytes, decryption=Some(dec_full)), table)

  // Tampering with footer signature (last 16 bytes before 4B len + 4B PAR1) fails
  let sig_idx = par1_bytes.length() - 12
  let bad_sig = flip_byte(par1_bytes, sig_idx)
  let mut sig_failed = false
  let _ = @perquet.read_metadata(bad_sig, decryption=Some(dec_full)) catch {
    _ => {
      sig_failed = true
      @perquet.read_metadata(par1_bytes, decryption=Some(dec_full))
    }
  }
  assert_true(sig_failed)
}

///|
test "webauthn: simple-webauthn.mbt PRF direct (PrfHkdf) & multi-passkey envelope (PrfWrap)" {
  // 1. Verify registration extension helper
  let reg_ext = @perquet.webauthn_prf_registration_extension()
  assert_true(reg_ext.stringify().contains("prf"))
  let reg_result_ok : Json = { "prf": { "enabled": true } }
  assert_true(@perquet.webauthn_prf_is_enabled(reg_result_ok))
  let reg_result_no : Json = { "prf": { "enabled": false } }
  assert_false(@perquet.webauthn_prf_is_enabled(reg_result_no))

  let table = @perquet.Table::new([
    @perquet.Column::new(
      "k",
      @perquet.StringCol([Some("passkey"), Some("protected")]),
    ),
    @perquet.Column::new("v", @perquet.Int32Col([Some(100), Some(200)])),
  ])

  // 2. Single-passkey PrfHkdf flow
  let salt = from_hex(
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
  )
  let prf_out_1 = from_hex(
    "f1f2f3f4f5f6f7f8f9fafbfcfdfeff00112233445566778899aabbccddeeff00",
  )
  let auth_ext_1 : Json = {
    "prf": {
      "results": { "first": Json::string(@perquet.base64url_encode(prf_out_1)) },
    },
  }
  let enc_hkdf = @perquet.webauthn_prf_encryption_config(
    @perquet.extract_webauthn_prf_output(auth_ext_1),
    salt~,
    credential_id="cred-yubikey-1",
    rp_id=Some("example.com"),
    nonce_seed=b"hkdf-nonce-seed-0000000000000001",
  )
  let enc_bytes_1 = @perquet.write_table(table, options={
    compression: @perquet.Snappy,
    row_group_size: 100,
    created_by: "perquet.mbt",
    encryption: Some(enc_hkdf),
  })

  // Reader inspects metadata from PARE file -> builds PRF request extensions -> decrypts
  let meta_1 = @perquet.read_webauthn_key_metadata(enc_bytes_1).unwrap()
  assert_eq(meta_1.credential_ids(), ["cred-yubikey-1"])
  let req_ext_1 = meta_1.to_prf_request_extensions()
  assert_true(req_ext_1.stringify().contains("eval"))
  assert_true(req_ext_1.stringify().contains("first"))

  let dec_hkdf = @perquet.webauthn_prf_decryption_config(
    enc_bytes_1,
    auth_ext_1,
    credential_id=Some("cred-yubikey-1"),
  )
  assert_eq(@perquet.read_table(enc_bytes_1, decryption=Some(dec_hkdf)), table)

  // 3. Multi-passkey PrfWrap envelope flow (2 passkeys sharing 1 DEK)
  let prf_out_2 = from_hex(
    "99887766554433221100ffeeddccbbaa00112233445566778899aabbccddeeff",
  )
  let auth_ext_2 : Json = {
    "prf": {
      "results": { "first": Json::string(@perquet.base64url_encode(prf_out_2)) },
    },
  }
  let dek = from_hex(
    "4242424242424242424242424242424242424242424242424242424242424242",
  )
  let r1 = @perquet.webauthn_wrap_key(
    dek,
    prf_out_1,
    salt~,
    credential_id="cred-yubikey-1",
    nonce=from_hex("111111111111111111111111"),
  )
  let r2 = @perquet.webauthn_wrap_key(
    dek,
    prf_out_2,
    salt~,
    credential_id="cred-touchid-2",
    nonce=from_hex("222222222222222222222222"),
  )
  let enc_env = @perquet.webauthn_envelope_encryption_config(
    dek,
    [r1, r2],
    rp_id=Some("example.com"),
    nonce_seed=b"envelope-nonce-seed-000000000001",
  )
  let enc_bytes_2 = @perquet.write_table(table, options={
    compression: @perquet.Snappy,
    row_group_size: 100,
    created_by: "perquet.mbt",
    encryption: Some(enc_env),
  })

  let meta_2 = @perquet.read_webauthn_key_metadata(enc_bytes_2).unwrap()
  assert_eq(meta_2.credential_ids(), ["cred-yubikey-1", "cred-touchid-2"])
  let req_ext_2 = meta_2.to_prf_request_extensions()
  assert_true(req_ext_2.stringify().contains("evalByCredential"))
  assert_true(req_ext_2.stringify().contains("cred-touchid-2"))

  // Both passkeys can decrypt the same file
  let dec_p1 = @perquet.webauthn_prf_decryption_config(
    enc_bytes_2,
    auth_ext_1,
    credential_id=Some("cred-yubikey-1"),
  )
  let dec_p2 = @perquet.webauthn_prf_decryption_config(
    enc_bytes_2,
    auth_ext_2,
    credential_id=Some("cred-touchid-2"),
  )
  assert_eq(@perquet.read_table(enc_bytes_2, decryption=Some(dec_p1)), table)
  assert_eq(@perquet.read_table(enc_bytes_2, decryption=Some(dec_p2)), table)

  // Unknown passkey credential must be rejected
  let mut unknown_rejected = false
  let _ = @perquet.webauthn_prf_decryption_config(
    enc_bytes_2,
    auth_ext_1,
    credential_id=Some("cred-unknown"),
  ) catch {
    _ => {
      unknown_rejected = true
      dec_p1
    }
  }
  assert_true(unknown_rejected)
}

///|
let pyarrow_pare_fixture_hex : String = "504152452a000000108d752921ad10a7c4f2fcea3e8a494bac8ad49c3e595b7fe6aa4521cd88221548376df9d24554d7b1cd2a00000010f46ae4424ea2a411df46b7b1b5f97a80e56c5261ae21b68e160e925ba969d99cd92d8d0ca6d01d3e074b00000074ddfca2a472a31b200338be5c4b4f35b17d43c957264df84bbb553e357eaa7eb7cbbd77148ae91238b13ad1c8065fba9f349c05814ae89235476366b6bc926c60d7ee561ce3ba7adfddab2800000063a33711f2acc8e7336d170b3ee11bd5acb3a44875ab7c87f2d9f7b40c84f8dbfd56e919f9416e4f2a0000009e84cfb615d44732fcae626d6e91df55e57f6d95b79026c07374b25531a518ba1a77f913ade72c65b58f2e000000e6269675a17e09ca60d091a8c90fce7a218ef9ff739e217df4be6c2191bb1bfeefe3eb9594ad62bfca3f0d514dd83f0000002bc21eb1105a824a6552f574e3071ece855c9ac074d8bfc81d938e1a80d930646fcbb222102a9ccca9f4d8fcc8234541f94322fecfeef3586dfa039a1194a827000000cd14348a2196774ccd6f0ca8d2d91337e17eed5a3d36138a9fdc07517a1270da5ea2fd49a030372a000000ee2a31d79e158bbd3246da3df8fd6886a6a8d898d1ca40b7a963f651cc68b86ab61f18d9a89b8bf9567634000000760f947700a694c41e77878de5815ce053fdb741228281ba8aa39e73939f5c19f442d1f167b3105908f5919dae70721fff627dd25b0000002e083cbc4e0feb23ef3aefb4e24c828d15f186ae8eec4def2c2a96c38b20bc7bd003e21d437223c4e5be0b0963be2a3cad7c2c8d20c22cc7915d3c3aed790c2c1d2d9ac8ce7aa6c481cc867e6ef16f34a9357988b4ed0c20e6624428000000f54ed065d00f1c975be635f180efe00db4a974bb29381a00c006e755f2ce1c1b067b7de856524ed61c1c2808b51ef3ea858a112612000018d5017b226b65794d6174657269616c54797065223a22504b4d5431222c22696e7465726e616c53746f72616765223a747275652c226973466f6f7465724b6579223a747275652c226b6d73496e7374616e63654944223a2244454641554c54222c226b6d73496e7374616e636555524c223a2244454641554c54222c226d61737465724b65794944223a22666b31222c227772617070656444454b223a223466343130653664333935343765363439623235393563663338643263313930222c22646f75626c655772617070696e67223a66616c73657d00fd0200006e753cc00f5f9d18b469be03da2ac673e1b2d37526e61b73336ae0775aba3786dd37cf3bf914a39b5c1001818a7907acc4e2aa6eceac0a3c242bbce491a1024d34c449763528ed237b4f44870b9099a90874ff0bb05e3b000619e08a0094d1485ff5d169d46f7a9549794c05f6de5e189f013f2cf1911e3225e479a0ba621bec35932513756e873d4c99b80347c39f980c0f6c7daaa3b34461f2ff4c316e19c6e91b2a45bb59136837d5dd00aa4cdfc9ac6a861e9ba62967ff11a131f6697b98cbc9740d38809ed259e330074720bea0a9298723434729147acb3d468df3b813068705504e72776d1283b184a67a33a215a2b9ea3ed1fd246fe7068d81ab12cdf354c0f8186f68debd3ea21630e9d006e90c96e8e2c0d7bab43012fddda20d3983fc4e8d6c5356102b229522f08f09892d8594e746bc0f6dd3389d5d24a5eb8e697629e68a8ed825942c3f7e3c91d4c43d845c84cfe3a0e84f9fc71229d78744671f5ac9282d4e7ac70e9bb7179e90f2df7709b3b7186ed22cb3a29576d34a4009d1b5b821f7fe4ceab35168379c93023c0c3d25c8d85b0b8a9c1481697b9256538b6170f1b63932864519dfdceacbb53199be8b740d7db898b5e9811886d96c2300b2523c02610a6f2459a9db4ec7d8ebf7b9d3b051faa68ba4f11b2e912f7eb1dd3fb329fd9d455e90d6f88be014b5e3dcd98581cf8e4cd46d43c6070cb50fca984d83866ff160c154375e112c5c4ea8a4af753708770bb265839d44cd0fc6a364cf3e086e85d1f63e19aad1f751965712f958936b63f2fac7eb8594ca0e546662908fdc0fab5c57d81ca6eb254b5cc77e40b0059abe205fc564d1c9dd12a11dcb35451e1ccd5f08dbd27c5fcc0565360cdda2627feed0d0fcd3b1bfaa6ef70c18c72b2733b5c09f2f8d3ce7df1bffaf38be69d59068a97232c34316f78292f65f41bafc14ed8d80bafa70fe012fd5cf7ce289156d3fb3f58c51bd1261feeb377309279e253e01e454c6ae0dd744bdae27763721bbc21d83ade361d393145371f96fe6223c36d6a7b6d6e987942213c7345849395b1b808af7fc4e7ae903000050415245"

///|
let pyarrow_par1_signed_fixture_hex : String = "504152311500152415242c15061500150615061c18041e00000018040a000000160028041e00000018040a00000011110000000200000006010a000000140000001e0000001500152c152c2c15061500150615061c36022803626f621805616c696365111100000002000000030305000000616c69636503000000626f625b00000025ffb47664bbc3983eeffb7a82444fbf2139aa5f44f2ccfe3cd271085932ff9b362940005b5c323e45ffa29c7459fce0d29fc79b45b80dfebd721ba3e28f037940f903215171d9be2fbb516f7b759a80566d277464f9b55ef192b83a00000052020c7a9e1f1b4857dd7d5b8d0dc76cc1a76f66b8e8d57ae1107e04b79f0fb893b15828515cedb36d85b2fafcbeccac13b1e9a2cdd18bf59ef31504194c35001806736368656d61150600150225021802696400150c250218046e616d6525004c1c000000150425021806736563726574001606191c193c26001c15021925060019180269641500160616820116820126083c18041e00000018040a000000160028041e00000018040a000000111100191c150015001502003c29061926000600000026001c150c192506001918046e616d651500160616721672268a013c36022803626f621805616c696365111100191c150015001502003c161019061926020400000026001c1504192506001918067365637265741500160616fa0116ba0226fc017c29061926000600005c2c19180673656372657418c7017b226b65794d6174657269616c54797065223a22504b4d5431222c22696e7465726e616c53746f72616765223a747275652c226973466f6f7465724b6579223a66616c73652c226d61737465724b65794944223a22636b5f736563726574222c227772617070656444454b223a2235366432646232353861376465363061346437356261326462316537616331373435313930343036666266313263656538396537363637306563373731383331222c22646f75626c655772617070696e67223a66616c73657d0000187c78000000d7b9e2db32a30eeaf4c4c4cc11fa2538ff74caef6045ed0721ffda3802ade997b348c5a5c7bad13f50ccfba624423f559155bab8821a79c025260a0edd0f87f0bee10c6f81ce53ffea4111e487205b0b3f83f71068a381b7dcd89c804e8a9c7397bbd899d906759c56fd17369b07b478221e27736244d5ab0016ee031606260816ae04140000191c180c4152524f573a736368656d6118b8022f2f2f2f2f2b414141414151414141414141414b41417741426741464141674143674141414141424241414d41414141434141494141414142414149414141414241414141414d4141414234414141414f414141414151414141436b2f2f2f2f41414142416841414141415941414141424141414141414141414147414141416332566a636d5630414143592f2f2f2f4141414141554141414144552f2f2f2f4141414242524141414141634141414142414141414141414141414541414141626d46745a5141414141414541415141424141414142414146414149414159414277414d414141414541415141414141414141424168414141414163414141414241414141414141414141434141414161575141414167414441414941416341434141414141414141414567414141414141414141413d3d001820706172717565742d6370702d6172726f772076657273696f6e2032362e302e31193c1c00001c00001c00001c1c2808fcb1f2a5e3a85dd312000018f5017b226b65794d6174657269616c54797065223a22504b4d5431222c22696e7465726e616c53746f72616765223a747275652c226973466f6f7465724b6579223a747275652c226b6d73496e7374616e63654944223a2244454641554c54222c226b6d73496e7374616e636555524c223a2244454641554c54222c226d61737465724b65794944223a22666b32222c227772617070656444454b223a2236333936356632366535333263393031326639363639393130303362386261346536353136313232666337353665646663333535383063636464336434376339222c22646f75626c655772617070696e67223a66616c73657d001c5ffb3bfb2aeedddb55b0af7363d326dd51a614fa2e0cac435fde5cf304000050415231"

///|
test "interop: decrypt real PyArrow 26.0.1 encrypted Parquet fixtures (PARE and PAR1)" {
  let expected = @perquet.Table::new([
    @perquet.Column::new(
      "id",
      @perquet.Int32Col([Some(10), Some(20), Some(30)]),
    ),
    @perquet.Column::new(
      "name",
      @perquet.StringCol([Some("alice"), Some("bob"), None]),
    ),
    @perquet.Column::new(
      "secret",
      @perquet.Int64Col([Some(1000L), Some(2000L), Some(3000L)]),
    ),
  ])

  // 1. PyArrow PARE uniform AES-128-GCM + Snappy + Dictionary
  let pare_bytes = from_hex(pyarrow_pare_fixture_hex)
  assert_true(@perquet.is_encrypted_footer_parquet(pare_bytes))
  let pare_fk = from_hex("4f410e6d39547e649b2595cf38d2c190")
  let pare_dec = @perquet.DecryptionConfig::new(footer_key=Some(pare_fk))
  let pare_table = @perquet.read_table(pare_bytes, decryption=Some(pare_dec))
  assert_eq(pare_table.num_rows, expected.num_rows)
  assert_eq(pare_table.columns, expected.columns)

  // 2. PyArrow PAR1 signed plaintext footer + per-column AES-256-GCM on "secret"
  let par1_bytes = from_hex(pyarrow_par1_signed_fixture_hex)
  assert_false(@perquet.is_encrypted_footer_parquet(par1_bytes))
  let par1_fk = from_hex(
    "63965f26e532c9012f966991003b8ba4e6516122fc756edfc35580ccdd3d47c9",
  )
  let par1_ck = from_hex(
    "56d2db258a7de60a4d75ba2db1e7ac1745190406fbf12cee89e76670ec771831",
  )
  let par1_dec = @perquet.DecryptionConfig::new(
    footer_key=Some(par1_fk),
    column_keys=[("secret", par1_ck)],
    check_plaintext_footer_integrity=true,
  )
  let par1_table = @perquet.read_table(par1_bytes, decryption=Some(par1_dec))
  assert_eq(par1_table.num_rows, expected.num_rows)
  assert_eq(par1_table.columns, expected.columns)
}
