///|
/// Errors returned by Parquet reading, decoding, and writing operations.
#derive(Debug, Eq)
pub(all) suberror ParquetError {
  InvalidMagic(String)
  UnexpectedEof(String)
  InvalidThrift(String)
  InvalidFormat(String)
  UnsupportedFeature(String)
  CompressionError(String)
  SchemaError(String)
  EncryptionError(String)
}
