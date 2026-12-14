///|
/// WebAuthn PRF extension integration designed for `f4ah6o/simple-webauthn.mbt`.
///
/// Enables passkey-backed Parquet Modular Encryption without external
/// dependencies:
/// 1. Build WebAuthn `extensions` JSON for `simple-webauthn`'s
///    `PublicKeyCredentialCreationOptionsJSON` /
///    `PublicKeyCredentialRequestOptionsJSON`.
/// 2. Extract the 32-byte PRF secret from `simple-webauthn`'s
///    `AuthenticationResponseJSON.client_extension_results`.
/// 3. Derive Parquet AES-128/256 keys via HKDF-SHA256 (`PrfHkdf` mode) or
///    wrap/unwrap a random DEK for one or more passkeys (`PrfWrap` multi-passkey
///    envelope mode) stored directly in Parquet `footer_key_metadata`.

///|
/// Key management mode stored inside Parquet `key_metadata`.
#derive(Debug, Eq)
pub(all) enum WebAuthnKeyMode {
  /// Derive the Parquet AES key directly from the WebAuthn PRF output via
  /// HKDF-SHA256 (`salt` + domain-separated `info`).
  PrfHkdf
  /// Encrypt the Parquet file with a random DEK and wrap that DEK for one or
  /// more passkeys using AES-256-GCM with an HKDF-SHA256 KEK derived from each
  /// passkey's PRF output.
  PrfWrap
}

///|
/// A single passkey recipient entry in a `WebAuthnKeyMetadata` envelope.
#derive(Debug, Eq)
pub(all) struct WebAuthnRecipient {
  /// Base64URL credential ID (matches `simple-webauthn`'s
  /// `AuthenticationResponseJSON.id`).
  credential_id : String
  /// Base64URL-encoded 32-byte PRF salt to pass in `prf.eval`.
  salt : String
  /// Base64URL-encoded 12-byte AES-GCM nonce (used in `PrfWrap` mode).
  nonce : String?
  /// Base64URL-encoded `ciphertext || tag_16` of the wrapped DEK (used in
  /// `PrfWrap` mode).
  wrapped_key : String?
}

///|
/// JSON-serializable metadata stored in Parquet's `FileCryptoMetaData.key_metadata`
/// (or `FileMetaData.footer_signing_key_metadata`) so any caller can inspect
/// an encrypted Parquet file before invoking `simple-webauthn` to determine
/// which credential IDs and PRF salts to request.
#derive(Debug, Eq)
pub(all) struct WebAuthnKeyMetadata {
  version : Int32
  mode : WebAuthnKeyMode
  key_bits : Int32
  rp_id : String?
  recipients : Array[WebAuthnRecipient]
}

// ---------------------------------------------------------------------------
// simple-webauthn.mbt PRF extension JSON helpers
// ---------------------------------------------------------------------------

///|
/// Returns `{"prf": {}}` for `simple-webauthn`'s
/// `PublicKeyCredentialCreationOptionsJSON.extensions` to check whether the
/// authenticator supports the WebAuthn PRF extension during registration.
pub fn webauthn_prf_registration_extension() -> Json {
  let prf_obj : Map[String, Json] = Map([])
  let root : Map[String, Json] = Map([])
  root["prf"] = Json::object(prf_obj)
  Json::object(root)
}

///|
/// Returns `true` if `client_extension_results` from `simple-webauthn`'s
/// `RegistrationResponseJSON` reports `prf.enabled == true`.
pub fn webauthn_prf_is_enabled(client_extension_results : Json) -> Bool {
  match client_extension_results {
    Object(root) =>
      match root.get("prf") {
        Some(Object(prf)) =>
          match prf.get("enabled") {
            Some(True) => true
            _ => false
          }
        _ => false
      }
    _ => false
  }
}

///|
/// Builds `{"prf": {"eval": {"first": "<base64url>", ...}}}` for
/// `simple-webauthn`'s `PublicKeyCredentialRequestOptionsJSON.extensions`.
pub fn webauthn_prf_eval_extension(
  first_salt : Bytes,
  second_salt~ : Bytes? = None,
) -> Json {
  let eval_obj : Map[String, Json] = Map([])
  eval_obj["first"] = Json::string(base64url_encode(first_salt))
  match second_salt {
    Some(s2) => eval_obj["second"] = Json::string(base64url_encode(s2))
    None => ()
  }
  let prf_obj : Map[String, Json] = Map([])
  prf_obj["eval"] = Json::object(eval_obj)
  let root : Map[String, Json] = Map([])
  root["prf"] = Json::object(prf_obj)
  Json::object(root)
}

///|
/// Builds `{"prf": {"evalByCredential": {"<cred_id>": {"first": "<salt>"}}}}`
/// for multi-passkey `PublicKeyCredentialRequestOptionsJSON.extensions`.
pub fn webauthn_prf_eval_by_credential_extension(
  credential_salts : Array[(String, Bytes)],
) -> Json {
  let by_cred : Map[String, Json] = Map([])
  for pair in credential_salts {
    let eval_obj : Map[String, Json] = Map([])
    eval_obj["first"] = Json::string(base64url_encode(pair.1))
    by_cred[pair.0] = Json::object(eval_obj)
  }
  let prf_obj : Map[String, Json] = Map([])
  prf_obj["evalByCredential"] = Json::object(by_cred)
  let root : Map[String, Json] = Map([])
  root["prf"] = Json::object(prf_obj)
  Json::object(root)
}

///|
/// Extracts the 32-byte PRF output from `simple-webauthn`'s
/// `AuthenticationResponseJSON.client_extension_results` (`prf.results.first`
/// or `prf.results.second`). Accepts both Base64URL string and JSON byte array
/// representations.
pub fn extract_webauthn_prf_output(
  client_extension_results : Json,
  use_second~ : Bool = false,
) -> Bytes raise ParquetError {
  let field_name = if use_second { "second" } else { "first" }
  guard client_extension_results is Object(root) else {
    raise EncryptionError("client_extension_results must be a JSON object")
  }
  guard root.get("prf") is Some(Object(prf)) else {
    raise EncryptionError("missing 'prf' in client_extension_results")
  }
  guard prf.get("results") is Some(Object(results)) else {
    raise EncryptionError(
      "missing 'prf.results' in client_extension_results (authenticator may not support PRF)",
    )
  }
  match results.get(field_name) {
    Some(String(b64)) => base64url_decode(b64)
    Some(Array(arr)) => {
      let out = FixedArray::make(arr.length(), b'\x00')
      for i in 0..<arr.length() {
        match arr[i] {
          Number(n, ..) => {
            let v = n.to_int()
            if v < 0 || v > 255 {
              raise EncryptionError("PRF byte value out of range: \{v}")
            }
            out[i] = v.to_byte()
          }
          _ => raise EncryptionError("invalid byte in PRF results array")
        }
      }
      Bytes::makei(out.length(), fn(i) { out[i] })
    }
    _ =>
      raise EncryptionError(
        "missing 'prf.results.\{field_name}' in client_extension_results",
      )
  }
}

// ---------------------------------------------------------------------------
// HKDF-SHA256 Key Derivation & Passkey Key Wrapping
// ---------------------------------------------------------------------------

///|
/// Derives a Parquet AES key (16, 24, or 32 bytes) from a WebAuthn PRF output
/// using HKDF-SHA256 with domain separation.
pub fn derive_parquet_key_from_prf(
  prf_output : Bytes,
  salt : Bytes,
  info~ : String = "perquet.mbt/webauthn-prf/v1/footer",
  key_length~ : Int32 = 32,
) -> Bytes raise ParquetError {
  if key_length != 16 && key_length != 24 && key_length != 32 {
    raise EncryptionError(
      "Parquet AES key_length must be 16, 24, or 32 bytes, got \{key_length}",
    )
  }
  if prf_output.length() == 0 {
    raise EncryptionError("WebAuthn PRF output must not be empty")
  }
  hkdf_sha256(prf_output, salt, @utf8.encode(info), key_length)
}

///|
/// Wraps a Parquet DEK (16, 24, or 32 bytes) for a single passkey using an
/// AES-256-GCM KEK derived from the passkey's WebAuthn PRF output.
pub fn webauthn_wrap_key(
  dek : Bytes,
  prf_output : Bytes,
  credential_id~ : String,
  salt~ : Bytes,
  nonce~ : Bytes,
) -> WebAuthnRecipient raise ParquetError {
  if dek.length() != 16 && dek.length() != 24 && dek.length() != 32 {
    raise EncryptionError("DEK must be 16, 24, or 32 bytes")
  }
  let kek = derive_parquet_key_from_prf(
    prf_output,
    salt,
    info="perquet.mbt/webauthn-prf/v1/kek",
    key_length=32,
  )
  let aad = @utf8.encode("perquet.mbt/wrap/v1:" + credential_id)
  let (ct, tag) = aes_gcm_encrypt(kek, nonce, aad, dek)
  let combined = Buffer(capacity=ct.length() + 16)
  combined.write_bytesview(ct)
  combined.write_bytesview(tag)
  {
    credential_id,
    salt: base64url_encode(salt),
    nonce: Some(base64url_encode(nonce)),
    wrapped_key: Some(base64url_encode(combined.to_bytes())),
  }
}

///|
/// Unwraps a Parquet DEK from a `WebAuthnRecipient` entry using the passkey's
/// WebAuthn PRF output.
pub fn webauthn_unwrap_key(
  recipient : WebAuthnRecipient,
  prf_output : Bytes,
) -> Bytes raise ParquetError {
  let salt = base64url_decode(recipient.salt)
  let nonce_b64 = match recipient.nonce {
    Some(n) => n
    None => raise EncryptionError("recipient missing wrap nonce")
  }
  let wrapped_b64 = match recipient.wrapped_key {
    Some(w) => w
    None => raise EncryptionError("recipient missing wrapped_key")
  }
  let nonce = base64url_decode(nonce_b64)
  let combined = base64url_decode(wrapped_b64)
  if combined.length() < 32 {
    raise EncryptionError("wrapped key payload too short")
  }
  let ct_len = combined.length() - 16
  let ct = Bytes::makei(ct_len, fn(i) { combined[i] })
  let tag = Bytes::makei(16, fn(i) { combined[ct_len + i] })
  let kek = derive_parquet_key_from_prf(
    prf_output,
    salt,
    info="perquet.mbt/webauthn-prf/v1/kek",
    key_length=32,
  )
  let aad = @utf8.encode("perquet.mbt/wrap/v1:" + recipient.credential_id)
  aes_gcm_decrypt(kek, nonce, aad, ct, tag)
}

// ---------------------------------------------------------------------------
// WebAuthnKeyMetadata JSON Serialization & Inspection
// ---------------------------------------------------------------------------

///|
pub fn WebAuthnKeyMetadata::to_json(self : WebAuthnKeyMetadata) -> Json {
  let obj : Map[String, Json] = Map([])
  obj["version"] = Json::number(self.version.to_double())
  obj["mode"] = Json::string(
    match self.mode {
      PrfHkdf => "prf-hkdf"
      PrfWrap => "prf-wrap"
    },
  )
  obj["kdf"] = Json::string("HKDF-SHA256")
  obj["key_bits"] = Json::number(self.key_bits.to_double())
  match self.rp_id {
    Some(rp) => obj["rp_id"] = Json::string(rp)
    None => ()
  }
  let recs : Array[Json] = []
  for r in self.recipients {
    let robj : Map[String, Json] = Map([])
    robj["credential_id"] = Json::string(r.credential_id)
    robj["salt"] = Json::string(r.salt)
    match r.nonce {
      Some(n) => robj["nonce"] = Json::string(n)
      None => ()
    }
    match r.wrapped_key {
      Some(w) => robj["wrapped_key"] = Json::string(w)
      None => ()
    }
    recs.push(Json::object(robj))
  }
  obj["recipients"] = Json::array(recs)
  Json::object(obj)
}

///|
pub fn WebAuthnKeyMetadata::from_json(
  json : Json,
) -> WebAuthnKeyMetadata raise ParquetError {
  guard json is Object(obj) else {
    raise EncryptionError("WebAuthnKeyMetadata must be a JSON object")
  }
  let version = match obj.get("version") {
    Some(Number(n, ..)) => n.to_int()
    _ => raise EncryptionError("WebAuthnKeyMetadata missing 'version'")
  }
  if version != 1 {
    raise UnsupportedFeature(
      "unsupported WebAuthnKeyMetadata version: \{version}",
    )
  }
  let mode : WebAuthnKeyMode = match obj.get("mode") {
    Some(String("prf-hkdf")) => PrfHkdf
    Some(String("prf-wrap")) => PrfWrap
    _ => raise EncryptionError("WebAuthnKeyMetadata invalid or missing 'mode'")
  }
  let key_bits = match obj.get("key_bits") {
    Some(Number(n, ..)) => n.to_int()
    _ => 256
  }
  let rp_id : String? = match obj.get("rp_id") {
    Some(String(s)) => Some(s)
    _ => None
  }
  let recipients : Array[WebAuthnRecipient] = []
  guard obj.get("recipients") is Some(Array(arr)) else {
    raise EncryptionError("WebAuthnKeyMetadata missing 'recipients' array")
  }
  for item in arr {
    guard item is Object(robj) else {
      raise EncryptionError("WebAuthnRecipient must be a JSON object")
    }
    let credential_id = match robj.get("credential_id") {
      Some(String(s)) => s
      _ => raise EncryptionError("WebAuthnRecipient missing 'credential_id'")
    }
    let salt = match robj.get("salt") {
      Some(String(s)) => s
      _ => raise EncryptionError("WebAuthnRecipient missing 'salt'")
    }
    let nonce : String? = match robj.get("nonce") {
      Some(String(s)) => Some(s)
      _ => None
    }
    let wrapped_key : String? = match robj.get("wrapped_key") {
      Some(String(s)) => Some(s)
      _ => None
    }
    recipients.push({ credential_id, salt, nonce, wrapped_key, })
  }
  { version, mode, key_bits, rp_id, recipients, }
}

///|
pub fn WebAuthnKeyMetadata::to_bytes(self : WebAuthnKeyMetadata) -> Bytes {
  @utf8.encode(self.to_json().stringify())
}

///|
pub fn WebAuthnKeyMetadata::from_bytes(
  raw : Bytes,
) -> WebAuthnKeyMetadata raise ParquetError {
  let text = @utf8.decode_lossy(raw)
  let parsed = @json.parse(text) catch {
    e => raise EncryptionError("invalid WebAuthnKeyMetadata JSON: \{e}")
  }
  WebAuthnKeyMetadata::from_json(parsed)
}

///|
/// Returns all authorized passkey credential IDs (Base64URL) listed in this
/// metadata envelope, suitable for populating `allow_credentials` in
/// `simple-webauthn`'s `PublicKeyCredentialRequestOptionsJSON`.
pub fn WebAuthnKeyMetadata::credential_ids(
  self : WebAuthnKeyMetadata,
) -> Array[String] {
  let ids : Array[String] = []
  for r in self.recipients {
    ids.push(r.credential_id)
  }
  ids
}

///|
/// Builds the WebAuthn `extensions` JSON (`prf.eval` or `prf.evalByCredential`)
/// ready to pass to `simple-webauthn`'s `PublicKeyCredentialRequestOptionsJSON`.
pub fn WebAuthnKeyMetadata::to_prf_request_extensions(
  self : WebAuthnKeyMetadata,
) -> Json raise ParquetError {
  if self.recipients.is_empty() {
    raise EncryptionError("WebAuthnKeyMetadata has no recipients")
  }
  if self.recipients.length() == 1 {
    let salt = base64url_decode(self.recipients[0].salt)
    return webauthn_prf_eval_extension(salt)
  }
  let pairs : Array[(String, Bytes)] = []
  for r in self.recipients {
    pairs.push((r.credential_id, base64url_decode(r.salt)))
  }
  webauthn_prf_eval_by_credential_extension(pairs)
}

// ---------------------------------------------------------------------------
// High-Level Parquet <-> simple-webauthn.mbt Helpers
// ---------------------------------------------------------------------------

///|
/// Builds an `EncryptionConfig` directly from a WebAuthn PRF output
/// (`PrfHkdf` mode), embedding `WebAuthnKeyMetadata` into Parquet's
/// `footer_key_metadata` so the file is self-describing for decryption.
pub fn webauthn_prf_encryption_config(
  prf_output : Bytes,
  salt~ : Bytes,
  credential_id~ : String,
  rp_id~ : String? = None,
  key_bits~ : Int32 = 256,
  plaintext_footer~ : Bool = false,
  aad_prefix~ : Bytes? = None,
  nonce_seed~ : Bytes = b"perquet.mbt-webauthn-prf-seed!!!",
) -> EncryptionConfig raise ParquetError {
  let key_len = key_bits / 8
  let footer_key = derive_parquet_key_from_prf(
    prf_output,
    salt,
    info="perquet.mbt/webauthn-prf/v1/footer",
    key_length=key_len,
  )
  let key_meta : WebAuthnKeyMetadata = {
    version: 1,
    mode: PrfHkdf,
    key_bits,
    rp_id,
    recipients: [
      {
        credential_id,
        salt: base64url_encode(salt),
        nonce: None,
        wrapped_key: None,
      },
    ],
  }
  EncryptionConfig::new(
    footer_key,
    footer_key_metadata=Some(key_meta.to_bytes()),
    uniform_encryption=true,
    plaintext_footer~,
    aad_prefix~,
    nonce_seed~,
  )
}

///|
/// Builds an `EncryptionConfig` backed by a multi-passkey `PrfWrap` envelope:
/// the Parquet file is encrypted with `dek`, and `recipients` (created via
/// `webauthn_wrap_key`) are embedded in `footer_key_metadata`.
pub fn webauthn_envelope_encryption_config(
  dek : Bytes,
  recipients : Array[WebAuthnRecipient],
  rp_id~ : String? = None,
  plaintext_footer~ : Bool = false,
  aad_prefix~ : Bytes? = None,
  nonce_seed~ : Bytes = b"perquet.mbt-webauthn-wrap-seed!!",
) -> EncryptionConfig raise ParquetError {
  let key_bits = dek.length() * 8
  if key_bits != 128 && key_bits != 192 && key_bits != 256 {
    raise EncryptionError("DEK must be 16, 24, or 32 bytes")
  }
  if recipients.is_empty() {
    raise EncryptionError("at least one WebAuthnRecipient is required")
  }
  let key_meta : WebAuthnKeyMetadata = {
    version: 1,
    mode: PrfWrap,
    key_bits,
    rp_id,
    recipients,
  }
  EncryptionConfig::new(
    dek,
    footer_key_metadata=Some(key_meta.to_bytes()),
    uniform_encryption=true,
    plaintext_footer~,
    aad_prefix~,
    nonce_seed~,
  )
}

///|
/// Extracts `WebAuthnKeyMetadata` from an encrypted Parquet file without
/// needing any decryption key (works for both `PARE` encrypted-footer files
/// and `PAR1` plaintext-footer encrypted files).
pub fn read_webauthn_key_metadata(
  data : Bytes,
) -> WebAuthnKeyMetadata? raise ParquetError {
  match read_crypto_metadata(data) {
    Some(fcm) =>
      match fcm.key_metadata {
        Some(raw) => Some(WebAuthnKeyMetadata::from_bytes(raw))
        None => None
      }
    None => {
      let meta = read_metadata(data)
      match meta.footer_signing_key_metadata {
        Some(raw) => Some(WebAuthnKeyMetadata::from_bytes(raw))
        None => None
      }
    }
  }
}

///|
/// Unlocks an encrypted Parquet file using `client_extension_results` returned
/// by `simple-webauthn`'s `start_authentication()` and produces a ready-to-use
/// `DecryptionConfig`.
pub fn webauthn_prf_decryption_config(
  data : Bytes,
  client_extension_results : Json,
  credential_id~ : String? = None,
  aad_prefix~ : Bytes? = None,
) -> DecryptionConfig raise ParquetError {
  let key_meta = match read_webauthn_key_metadata(data) {
    Some(m) => m
    None =>
      raise EncryptionError("Parquet file does not contain WebAuthnKeyMetadata")
  }
  let prf_output = extract_webauthn_prf_output(client_extension_results)
  let recipient : WebAuthnRecipient = match credential_id {
    Some(cid) => {
      let mut found : WebAuthnRecipient? = None
      for r in key_meta.recipients {
        if r.credential_id == cid {
          found = Some(r)
          break
        }
      }
      match found {
        Some(r) => r
        None =>
          raise EncryptionError(
            "credential_id '\{cid}' is not authorized for this Parquet file",
          )
      }
    }
    None =>
      if key_meta.recipients.length() == 1 {
        key_meta.recipients[0]
      } else {
        raise EncryptionError(
          "multiple passkey recipients present; pass credential_id from AuthenticationResponseJSON.id",
        )
      }
  }
  let footer_key = match key_meta.mode {
    PrfHkdf => {
      let salt = base64url_decode(recipient.salt)
      derive_parquet_key_from_prf(
        prf_output,
        salt,
        info="perquet.mbt/webauthn-prf/v1/footer",
        key_length=key_meta.key_bits / 8,
      )
    }
    PrfWrap => webauthn_unwrap_key(recipient, prf_output)
  }
  DecryptionConfig::new(footer_key=Some(footer_key), aad_prefix~)
}
