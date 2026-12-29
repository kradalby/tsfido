//! The CTAP2 canonical form of CBOR (CTAP 2.2, section 8), and nothing else.
//!
//! [`decode`] accepts exactly one encoding of a value. Duplicate keys, keys
//! out of order, padded integers, indefinite lengths, tags and trailing bytes
//! are errors, so two parsers cannot read different values from the bytes that
//! it accepts. CTAP2 requests use no floating-point numbers and no simple
//! values other than booleans and null, so those are errors too.

use std::cmp::Ordering;
use std::fmt;

/// Nesting limit of CTAP 2.2, section 8.
const MAX_DEPTH: usize = 4;

/// A CBOR value. Map entries keep the order in which they were decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

impl Value {
    /// The value of a key, if this is a map that has it.
    #[must_use]
    pub fn get(&self, key: impl Into<Value>) -> Option<&Value> {
        let Value::Map(entries) = self else {
            return None;
        };
        let key = key.into();
        entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Value::Int(value)
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Value::Bool(value)
    }
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Value::Text(value.to_owned())
    }
}

impl From<Vec<u8>> for Value {
    fn from(value: Vec<u8>) -> Self {
        Value::Bytes(value)
    }
}

/// Why bytes are not canonical CTAP2 CBOR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input ends inside a value.
    Truncated,
    /// Bytes follow the value.
    TrailingBytes,
    /// A longer form than needed, an indefinite length, or unsorted map keys.
    NotCanonical,
    DuplicateKey,
    /// Deeper than the four levels that CTAP2 allows.
    TooDeep,
    /// A type that CTAP2 messages do not use here, or an integer beyond `i64`.
    Unsupported,
    InvalidUtf8,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Truncated => "truncated CBOR",
            Error::TrailingBytes => "bytes after the CBOR value",
            Error::NotCanonical => "CBOR is not canonical",
            Error::DuplicateKey => "duplicate CBOR map key",
            Error::TooDeep => "CBOR is nested too deeply",
            Error::Unsupported => "unsupported CBOR type",
            Error::InvalidUtf8 => "CBOR text is not UTF-8",
        })
    }
}

impl std::error::Error for Error {}

/// Decodes one value that fills the whole input.
///
/// # Errors
///
/// Any deviation from the canonical form, see [`Error`].
pub fn decode(input: &[u8]) -> Result<Value, Error> {
    decode_with(input, false)
}

/// Like [`decode`], but replaces invalid UTF-8 in text.
///
/// For replies of a key only: keys cut user names at a byte limit, which can
/// fall inside a character.
///
/// # Errors
///
/// As for [`decode`], without [`Error::InvalidUtf8`].
pub fn decode_reply(input: &[u8]) -> Result<Value, Error> {
    decode_with(input, true)
}

fn decode_with(input: &[u8], lossy: bool) -> Result<Value, Error> {
    let mut decoder = Decoder { rest: input, lossy };
    let value = decoder.value(0)?;
    if decoder.rest.is_empty() {
        Ok(value)
    } else {
        Err(Error::TrailingBytes)
    }
}

struct Decoder<'a> {
    rest: &'a [u8],
    lossy: bool,
}

impl<'a> Decoder<'a> {
    fn take(&mut self, len: u64) -> Result<&'a [u8], Error> {
        let len = usize::try_from(len).map_err(|_| Error::Truncated)?;
        let (head, rest) = self.rest.split_at_checked(len).ok_or(Error::Truncated)?;
        self.rest = rest;
        Ok(head)
    }

    /// Reads an initial byte and its argument.
    fn head(&mut self) -> Result<(u8, u64), Error> {
        let initial = self.take(1)?[0];
        let (major, info) = (initial >> 5, initial & 0x1f);
        let (len, smallest) = match info {
            0..=23 => return Ok((major, u64::from(info))),
            // Major type 7 uses these for simple values and floats.
            _ if major == 7 => return Err(Error::Unsupported),
            24 => (1, 24),
            25 => (2, 1 << 8),
            26 => (4, 1 << 16),
            27 => (8, 1 << 32),
            _ => return Err(Error::NotCanonical),
        };
        let argument = self
            .take(len)?
            .iter()
            .fold(0, |acc, byte| acc << 8 | u64::from(*byte));
        if argument < smallest {
            return Err(Error::NotCanonical);
        }
        Ok((major, argument))
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        let (major, argument) = self.head()?;
        if matches!(major, 4 | 5) && depth == MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        let int = || i64::try_from(argument).map_err(|_| Error::Unsupported);
        Ok(match major {
            0 => Value::Int(int()?),
            1 => Value::Int(-1 - int()?),
            2 => Value::Bytes(self.take(argument)?.to_vec()),
            3 => {
                let bytes = self.take(argument)?;
                match str::from_utf8(bytes) {
                    Ok(text) => Value::Text(text.to_owned()),
                    Err(_) if self.lossy => {
                        Value::Text(String::from_utf8_lossy(bytes).into_owned())
                    }
                    Err(_) => return Err(Error::InvalidUtf8),
                }
            }
            // The count is not trusted for an allocation. A false one runs
            // into the end of the input.
            4 => {
                let mut items = Vec::new();
                for _ in 0..argument {
                    items.push(self.value(depth + 1)?);
                }
                Value::Array(items)
            }
            5 => self.map(argument, depth)?,
            7 => match argument {
                20 => Value::Bool(false),
                21 => Value::Bool(true),
                22 => Value::Null,
                _ => return Err(Error::Unsupported),
            },
            _ => return Err(Error::Unsupported),
        })
    }

    fn map(&mut self, count: u64, depth: usize) -> Result<Value, Error> {
        let mut entries = Vec::new();
        let mut previous: Option<&[u8]> = None;
        for _ in 0..count {
            let start = self.rest;
            let key = self.value(depth + 1)?;
            if !matches!(key, Value::Int(_) | Value::Bytes(_) | Value::Text(_)) {
                return Err(Error::Unsupported);
            }
            let encoded = &start[..start.len() - self.rest.len()];
            match previous.map(|previous| compare_keys(previous, encoded)) {
                Some(Ordering::Equal) => return Err(Error::DuplicateKey),
                Some(Ordering::Greater) => return Err(Error::NotCanonical),
                Some(Ordering::Less) | None => {}
            }
            previous = Some(encoded);
            entries.push((key, self.value(depth + 1)?));
        }
        Ok(Value::Map(entries))
    }
}

/// CTAP2 key order: major type, then length, then bytes.
fn compare_keys(a: &[u8], b: &[u8]) -> Ordering {
    let rank = |key: &[u8]| (key.first().map(|initial| initial >> 5), key.len());
    rank(a).cmp(&rank(b)).then_with(|| a.cmp(b))
}

/// Encodes a value in the canonical form. It sorts map keys. Unique keys and
/// the nesting limit are up to the caller.
#[must_use]
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

fn encode_into(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Int(int) if *int >= 0 => head(0, int.unsigned_abs(), out),
        // -1 - n, which is !n in two's complement.
        Value::Int(int) => head(1, (!int).unsigned_abs(), out),
        Value::Bytes(bytes) => {
            head(2, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            head(3, text.len() as u64, out);
            out.extend_from_slice(text.as_bytes());
        }
        Value::Array(items) => {
            head(4, items.len() as u64, out);
            for item in items {
                encode_into(item, out);
            }
        }
        Value::Map(entries) => {
            head(5, entries.len() as u64, out);
            let mut entries: Vec<_> = entries.iter().map(|(k, v)| (encode(k), v)).collect();
            entries.sort_by(|(a, _), (b, _)| compare_keys(a, b));
            for (key, value) in entries {
                out.extend_from_slice(&key);
                encode_into(value, out);
            }
        }
        Value::Bool(value) => out.push(if *value { 0xf5 } else { 0xf4 }),
        Value::Null => out.push(0xf6),
    }
}

fn head(major: u8, argument: u64, out: &mut Vec<u8>) {
    let major = major << 5;
    let bytes = argument.to_be_bytes();
    match argument {
        0..=23 => out.push(major | bytes[7]),
        24..=0xff => out.extend_from_slice(&[major | 0x18, bytes[7]]),
        0x100..=0xffff => {
            out.push(major | 0x19);
            out.extend_from_slice(&bytes[6..]);
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 0x1a);
            out.extend_from_slice(&bytes[4..]);
        }
        _ => {
            out.push(major | 0x1b);
            out.extend_from_slice(&bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn rejects_what_is_not_canonical() {
        let cases: &[(&str, &[u8], Error)] = &[
            ("empty", &[], Error::Truncated),
            ("padded integer", &[0x18, 0x17], Error::NotCanonical),
            ("padded u16", &[0x19, 0x00, 0xff], Error::NotCanonical),
            (
                "padded text length",
                &[0x78, 0x01, b'a'],
                Error::NotCanonical,
            ),
            ("indefinite map", &[0xbf, 0xff], Error::NotCanonical),
            (
                "indefinite text",
                &[0x7f, 0x61, b'a', 0xff],
                Error::NotCanonical,
            ),
            ("unsorted keys", &[0xa2, 2, 0, 1, 0], Error::NotCanonical),
            // Byte order would accept this one: 0x20 sorts after 0x18.
            (
                "longer key first",
                &[0xa2, 0x62, b'a', b'a', 0, 0x61, b'b', 0],
                Error::NotCanonical,
            ),
            ("duplicate key", &[0xa2, 1, 0, 1, 0], Error::DuplicateKey),
            (
                "nested duplicate key",
                &[0xa1, 1, 0xa2, 0x61, b'a', 0, 0x61, b'a', 0],
                Error::DuplicateKey,
            ),
            ("trailing byte", &[0xa0, 0x00], Error::TrailingBytes),
            ("truncated map", &[0xa1, 1], Error::Truncated),
            (
                "huge array",
                &[0x9b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                Error::Truncated,
            ),
            (
                "huge text",
                &[0x7b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                Error::Truncated,
            ),
            (
                "five levels",
                &[0x81, 0x81, 0x81, 0x81, 0x80],
                Error::TooDeep,
            ),
            ("tag", &[0xc0, 0x00], Error::Unsupported),
            ("float", &[0xf9, 0x3c, 0x00], Error::Unsupported),
            ("undefined", &[0xf7], Error::Unsupported),
            ("two-byte false", &[0xf8, 0x14], Error::Unsupported),
            ("map as key", &[0xa1, 0xa0, 0x00], Error::Unsupported),
            (
                "beyond i64",
                &[0x1b, 0x80, 0, 0, 0, 0, 0, 0, 0],
                Error::Unsupported,
            ),
            ("invalid UTF-8", &[0x61, 0xff], Error::InvalidUtf8),
        ];
        for (name, input, want) in cases {
            assert_eq!(decode(input), Err(*want), "{name}");
        }
    }

    #[test]
    fn four_levels_are_allowed() {
        assert!(decode(&[0x81, 0x81, 0x81, 0x80]).is_ok());
    }

    #[test]
    fn replies_may_have_truncated_text() {
        assert_eq!(decode_reply(&[0x61, 0xc3]), Ok("\u{fffd}".into()));
        assert_eq!(decode_reply(&[0xa2, 1, 0, 1, 0]), Err(Error::DuplicateKey));
    }

    #[test]
    fn encodes_a_cose_key_in_ctap2_order() {
        let key = Value::Map(vec![
            ((-3).into(), 0.into()),
            ((-1).into(), 1.into()),
            (3.into(), (-25).into()),
            (1.into(), 2.into()),
        ]);
        assert_eq!(encode(&key), [0xa4, 1, 2, 3, 0x38, 24, 0x20, 1, 0x22, 0]);
    }

    fn value() -> impl Strategy<Value = Value> {
        let key = prop_oneof![
            any::<i64>().prop_map(Value::Int),
            ".{0,30}".prop_map(Value::Text),
        ];
        let leaf = prop_oneof![
            any::<i64>().prop_map(Value::Int),
            any::<bool>().prop_map(Value::Bool),
            Just(Value::Null),
            proptest::collection::vec(any::<u8>(), 0..300).prop_map(Value::Bytes),
            ".{0,30}".prop_map(Value::Text),
        ];
        leaf.prop_recursive(3, 32, 6, move |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                proptest::collection::vec((key.clone(), inner), 0..6).prop_map(|mut entries| {
                    entries.sort_by(|(a, _), (b, _)| compare_keys(&encode(a), &encode(b)));
                    entries.dedup_by(|(a, _), (b, _)| a == b);
                    Value::Map(entries)
                }),
            ]
        })
    }

    proptest! {
        #[test]
        fn round_trip(value in value()) {
            prop_assert_eq!(decode(&encode(&value)), Ok(value));
        }

        /// One value has one encoding. This is what keeps the popup and the
        /// key from reading different sites.
        #[test]
        fn accepted_input_is_the_only_encoding(input in proptest::collection::vec(any::<u8>(), 0..64)) {
            if let Ok(value) = decode(&input) {
                prop_assert_eq!(&encode(&value), &input);
            }
            let _ = decode_reply(&input);
        }
    }
}
