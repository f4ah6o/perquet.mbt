///|
/// High-level columnar table representation and writer configuration.

///|
#derive(Debug, Eq)
pub(all) enum ColumnValues {
  BoolCol(Array[Bool?])
  Int32Col(Array[Int32?])
  Int64Col(Array[Int64?])
  FloatCol(Array[Float?])
  DoubleCol(Array[Double?])
  StringCol(Array[String?])
  BytesCol(Array[Bytes?])
  FixedBytesCol(Int32, Array[Bytes?])
}

///|
pub fn ColumnValues::length(self : ColumnValues) -> Int32 {
  match self {
    BoolCol(a) => a.length()
    Int32Col(a) => a.length()
    Int64Col(a) => a.length()
    FloatCol(a) => a.length()
    DoubleCol(a) => a.length()
    StringCol(a) => a.length()
    BytesCol(a) => a.length()
    FixedBytesCol(_, a) => a.length()
  }
}

///|
#derive(Debug, Eq)
pub(all) struct Column {
  name : String
  nullable : Bool
  values : ColumnValues
}

///|
pub fn Column::new(
  name : String,
  values : ColumnValues,
  nullable~ : Bool = true,
) -> Column {
  { name, nullable, values, }
}

///|
#derive(Debug, Eq)
pub(all) struct Table {
  columns : Array[Column]
  num_rows : Int32
  key_value_metadata : Array[(String, String)]
}

///|
pub fn Table::new(
  columns : Array[Column],
  key_value_metadata~ : Array[(String, String)] = [],
) -> Table raise ParquetError {
  if columns.is_empty() {
    return { columns: [], num_rows: 0, key_value_metadata, }
  }
  let num_rows = columns[0].values.length()
  for col in columns {
    if col.values.length() != num_rows {
      raise SchemaError(
        "column '\{col.name}' has length \{col.values.length()}, expected \{num_rows}",
      )
    }
  }
  { columns, num_rows, key_value_metadata, }
}

///|
pub fn Table::column(self : Table, name : String) -> Column? {
  for col in self.columns {
    if col.name == name {
      return Some(col)
    }
  }
  None
}

///|
#derive(Debug, Eq)
pub(all) struct WriterOptions {
  compression : CompressionCodec
  row_group_size : Int32
  created_by : String
  encryption : EncryptionConfig?
}

///|
pub fn WriterOptions::default() -> WriterOptions {
  {
    compression: Snappy,
    row_group_size: 65536,
    created_by: "perquet.mbt version 0.1.0",
    encryption: None,
  }
}
