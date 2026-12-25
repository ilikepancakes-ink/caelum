//! The field encoding: a logical message is one type byte, then
//! fields, each its length as two bytes big-endian and then that many
//! bytes. Text is UTF-8, numbers are decimal ASCII, flags are `1` or
//! `0`, and binary values such as public keys are raw bytes. The
//! encoding is deliberately plain, because the watch parses it with
//! no allocator and the iOS companion repeats it in Swift.

use crate::Error;

/// Writes fields into a buffer the caller owns, which on the watch is
/// a fixed array and on the phone may be a slice of a larger one. A
/// field that does not fit is refused whole, never cut short, because
/// half a field would parse as a different message.
pub struct FieldWriter<'a> {
    buffer: &'a mut [u8],
    len: usize,
}

impl<'a> FieldWriter<'a> {
    /// Starts a logical message: the type byte goes in first.
    pub fn begin(buffer: &'a mut [u8], kind: u8) -> Result<Self, Error> {
        if buffer.is_empty() {
            return Err(Error::BufferTooSmall);
        }
        buffer[0] = kind;
        Ok(FieldWriter { buffer, len: 1 })
    }

    /// Starts writing fields with no type byte, for a caller that has
    /// already put one somewhere else.
    pub fn fields(buffer: &'a mut [u8]) -> Self {
        FieldWriter { buffer, len: 0 }
    }

    pub fn field(&mut self, bytes: &[u8]) -> Result<&mut Self, Error> {
        let length = u16::try_from(bytes.len()).map_err(|_| Error::TooLarge)?;
        let end = self.len + 2 + bytes.len();
        if end > self.buffer.len() {
            return Err(Error::BufferTooSmall);
        }
        self.buffer[self.len..self.len + 2].copy_from_slice(&length.to_be_bytes());
        self.buffer[self.len + 2..end].copy_from_slice(bytes);
        self.len = end;
        Ok(self)
    }

    pub fn text(&mut self, text: &str) -> Result<&mut Self, Error> {
        self.field(text.as_bytes())
    }

    /// A number as decimal ASCII, the way handles and counts cross.
    pub fn number(&mut self, number: u64) -> Result<&mut Self, Error> {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        let mut rest = number;
        loop {
            at -= 1;
            digits[at] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        self.field(&digits[at..])
    }

    pub fn flag(&mut self, on: bool) -> Result<&mut Self, Error> {
        self.field(if on { b"1" } else { b"0" })
    }

    /// How many bytes have been written.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes written, ready to chunk or seal.
    pub fn as_slice(&self) -> &[u8] {
        &self.buffer[..self.len]
    }

    /// The bytes written, with the buffer given back.
    pub fn finish(self) -> &'a [u8] {
        &self.buffer[..self.len]
    }
}

/// The same writer over a `Vec`, for the phone, where a snapshot's
/// size is known only as it is built.
#[cfg(feature = "std")]
pub struct VecFieldWriter {
    buffer: std::vec::Vec<u8>,
}

#[cfg(feature = "std")]
impl VecFieldWriter {
    pub fn begin(kind: u8) -> Self {
        VecFieldWriter {
            buffer: std::vec![kind],
        }
    }

    pub fn fields() -> Self {
        VecFieldWriter {
            buffer: std::vec::Vec::new(),
        }
    }

    pub fn field(&mut self, bytes: &[u8]) -> Result<&mut Self, Error> {
        let length = u16::try_from(bytes.len()).map_err(|_| Error::TooLarge)?;
        self.buffer.extend_from_slice(&length.to_be_bytes());
        self.buffer.extend_from_slice(bytes);
        Ok(self)
    }

    pub fn text(&mut self, text: &str) -> Result<&mut Self, Error> {
        self.field(text.as_bytes())
    }

    pub fn number(&mut self, number: u64) -> Result<&mut Self, Error> {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        let mut rest = number;
        loop {
            at -= 1;
            digits[at] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        self.field(&digits[at..])
    }

    pub fn flag(&mut self, on: bool) -> Result<&mut Self, Error> {
        self.field(if on { b"1" } else { b"0" })
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buffer
    }

    pub fn finish(self) -> std::vec::Vec<u8> {
        self.buffer
    }
}

/// Reads fields back. It is an iterator of results rather than of
/// fields, because a message that ends early must be refused, not
/// read as a shorter one; after an error it yields nothing more. The
/// `next_text`, `next_number` and `next_flag` helpers say what a
/// field was meant to hold, and refuse it if it holds something else.
#[derive(Clone, Debug)]
pub struct Fields<'a> {
    rest: &'a [u8],
    failed: bool,
}

impl<'a> Fields<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Fields {
            rest: bytes,
            failed: false,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The bytes not yet read.
    pub fn remaining(&self) -> &'a [u8] {
        self.rest
    }

    fn take(&mut self) -> Result<Option<&'a [u8]>, Error> {
        if self.failed {
            return Ok(None);
        }
        if self.rest.is_empty() {
            return Ok(None);
        }
        let read = (|| {
            if self.rest.len() < 2 {
                return Err(Error::Truncated);
            }
            let length = usize::from(u16::from_be_bytes([self.rest[0], self.rest[1]]));
            if self.rest.len() < 2 + length {
                return Err(Error::Truncated);
            }
            let field = &self.rest[2..2 + length];
            self.rest = &self.rest[2 + length..];
            Ok(Some(field))
        })();
        if read.is_err() {
            self.failed = true;
        }
        read
    }

    pub fn next_text(&mut self) -> Result<Option<&'a str>, Error> {
        match self.take()? {
            None => Ok(None),
            Some(bytes) => core::str::from_utf8(bytes)
                .map(Some)
                .map_err(|_| Error::InvalidField),
        }
    }

    pub fn next_number(&mut self) -> Result<Option<u64>, Error> {
        match self.take()? {
            None => Ok(None),
            Some(bytes) => {
                if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
                    return Err(Error::InvalidField);
                }
                let mut number: u64 = 0;
                for byte in bytes {
                    number = number
                        .checked_mul(10)
                        .and_then(|n| n.checked_add(u64::from(byte - b'0')))
                        .ok_or(Error::InvalidField)?;
                }
                Ok(Some(number))
            }
        }
    }

    pub fn next_flag(&mut self) -> Result<Option<bool>, Error> {
        match self.take()? {
            None => Ok(None),
            Some(b"1") => Ok(Some(true)),
            Some(b"0") => Ok(Some(false)),
            Some(_) => Err(Error::InvalidField),
        }
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<&'a [u8], Error>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.take() {
            Ok(field) => field.map(Ok),
            Err(error) => Some(Err(error)),
        }
    }
}

/// Splits a logical message into its type byte and its fields. An
/// empty message has no type and is refused.
pub fn split_message(message: &[u8]) -> Result<(u8, Fields<'_>), Error> {
    match message.split_first() {
        Some((kind, fields)) => Ok((*kind, Fields::new(fields))),
        None => Err(Error::Truncated),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use std::vec::Vec;

    #[test]
    fn fields_round_trip() {
        let mut buffer = [0u8; 128];
        let mut writer = FieldWriter::begin(&mut buffer, b'T').unwrap();
        writer
            .number(12)
            .unwrap()
            .text("Ada")
            .unwrap()
            .flag(true)
            .unwrap()
            .field(&[1, 2, 3])
            .unwrap();
        let message = writer.finish().to_vec();

        let (kind, mut fields) = split_message(&message).unwrap();
        assert_eq!(kind, b'T');
        assert_eq!(fields.next_number().unwrap(), Some(12));
        assert_eq!(fields.next_text().unwrap(), Some("Ada"));
        assert_eq!(fields.next_flag().unwrap(), Some(true));
        assert_eq!(fields.next().unwrap().unwrap(), &[1, 2, 3]);
        assert_eq!(fields.next(), None);
        assert!(fields.is_empty());
    }

    #[test]
    fn empty_fields_and_zero_round_trip() {
        let mut buffer = [0u8; 32];
        let mut writer = FieldWriter::begin(&mut buffer, b'l').unwrap();
        writer
            .text("")
            .unwrap()
            .number(0)
            .unwrap()
            .flag(false)
            .unwrap();
        let message = writer.finish().to_vec();
        let (_, mut fields) = split_message(&message).unwrap();
        assert_eq!(fields.next_text().unwrap(), Some(""));
        assert_eq!(fields.next_number().unwrap(), Some(0));
        assert_eq!(fields.next_flag().unwrap(), Some(false));
    }

    #[test]
    fn a_field_that_does_not_fit_is_refused_whole() {
        let mut buffer = [0u8; 8];
        let mut writer = FieldWriter::begin(&mut buffer, b'N').unwrap();
        writer.text("Ada").unwrap();
        assert_eq!(writer.text("too long").err(), Some(Error::BufferTooSmall));
        // What was written before still parses as itself.
        let message = writer.finish().to_vec();
        let (_, mut fields) = split_message(&message).unwrap();
        assert_eq!(fields.next_text().unwrap(), Some("Ada"));
        assert_eq!(fields.next(), None);
    }

    #[test]
    fn truncation_is_an_error() {
        // A length with nothing after it, a length longer than the
        // message, and a single dangling byte.
        for message in [&b"T\x00\x05Ada"[..], b"T\x00", b"T\x00\x03Ad"] {
            let (_, mut fields) = split_message(message).unwrap();
            assert_eq!(fields.next(), Some(Err(Error::Truncated)));
            assert_eq!(fields.next(), None);
        }
        assert_eq!(split_message(b"").err(), Some(Error::Truncated));
    }

    #[test]
    fn fields_hold_what_they_say() {
        let mut buffer = [0u8; 64];
        let mut writer = FieldWriter::begin(&mut buffer, b'x').unwrap();
        writer
            .text("12a")
            .unwrap()
            .text("yes")
            .unwrap()
            .field(&[0xff])
            .unwrap();
        let message = writer.finish().to_vec();
        let (_, mut fields) = split_message(&message).unwrap();
        assert_eq!(fields.next_number().err(), Some(Error::InvalidField));
        assert_eq!(fields.next_flag().err(), Some(Error::InvalidField));
        assert_eq!(fields.next_text().err(), Some(Error::InvalidField));
    }

    #[cfg(feature = "std")]
    #[test]
    fn the_vec_writer_writes_the_same_bytes() {
        let mut writer = VecFieldWriter::begin(b'H');
        writer
            .text("anemo")
            .unwrap()
            .number(30)
            .unwrap()
            .flag(true)
            .unwrap();
        let mut buffer = [0u8; 64];
        let mut fixed = FieldWriter::begin(&mut buffer, b'H').unwrap();
        fixed
            .text("anemo")
            .unwrap()
            .number(30)
            .unwrap()
            .flag(true)
            .unwrap();
        assert_eq!(writer.finish(), fixed.finish());
    }

    /// The field-encoding vector the iOS companion repeats: a new
    /// message, handle 12, from Ada, saying hello.
    #[test]
    fn field_vector() {
        let mut buffer = [0u8; 64];
        let mut writer = FieldWriter::begin(&mut buffer, b'N').unwrap();
        writer
            .number(12)
            .unwrap()
            .text("Ada")
            .unwrap()
            .text("Hello!")
            .unwrap();
        let message: Vec<u8> = writer.finish().to_vec();
        assert_eq!(hex(&message), "4e000231320003416461000648656c6c6f21");

        // And its chunks, encrypted kind, id 7: one chunk, because it
        // is short. The sealed form of these bytes is a vector in the
        // session tests.
        let chunks: Vec<Vec<u8>> = crate::chunk(crate::Kind::Encrypted, 7, &message)
            .unwrap()
            .map(|c| c.as_slice().to_vec())
            .collect();
        assert_eq!(chunks.len(), 1);
        assert_eq!(
            hex(&chunks[0]),
            "4331450700014e000231320003416461000648656c6c6f21"
        );
    }
}
