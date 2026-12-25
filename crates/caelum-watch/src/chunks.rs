//! Chunking: logical messages to and from the 128-byte app messages
//! the watch's phone channel carries, four deep each way.

use crate::Error;

/// The most bytes one chunk may hold, header included. The channel
/// itself refuses more.
pub const MAX_CHUNK: usize = 128;

/// The header every chunk starts with: `'C' '1' kind id index total`.
const HEADER: usize = 6;

/// The most payload one chunk carries.
pub const MAX_CHUNK_PAYLOAD: usize = MAX_CHUNK - HEADER;

/// The longest logical message either side may send. The largest
/// snapshot the protocol defines is a thread of thirty messages with
/// bodies cut to 600 bytes, which with names and handles stays well
/// under this; the cap is what lets the watch reassemble into a fixed
/// buffer instead of allocating, and what stops a broken or hostile
/// phone from asking it to hold more. Sixty-eight chunks carry it,
/// which the one-byte total can say.
pub const MAX_LOGICAL: usize = 8192;

/// Whether a logical message crosses in the clear or sealed. Only the
/// hello and the pairing exchange are plain, and they carry no names
/// or message text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Plain,
    Encrypted,
}

impl Kind {
    pub fn byte(self) -> u8 {
        match self {
            Kind::Plain => b'P',
            Kind::Encrypted => b'E',
        }
    }

    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            b'P' => Some(Kind::Plain),
            b'E' => Some(Kind::Encrypted),
            _ => None,
        }
    }
}

/// One chunk, ready to hand to the channel. It owns its bytes because
/// the channel queues them; the length says how many of them count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    bytes: [u8; MAX_CHUNK],
    len: usize,
}

impl Chunk {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// The chunks of one logical message, in order.
pub struct Chunks<'a> {
    kind: Kind,
    id: u8,
    logical: &'a [u8],
    index: usize,
    total: usize,
}

impl Iterator for Chunks<'_> {
    type Item = Chunk;

    fn next(&mut self) -> Option<Chunk> {
        if self.index >= self.total {
            return None;
        }
        let start = self.index * MAX_CHUNK_PAYLOAD;
        let end = core::cmp::min(start + MAX_CHUNK_PAYLOAD, self.logical.len());
        let payload = &self.logical[start..end];
        let mut chunk = Chunk {
            bytes: [0; MAX_CHUNK],
            len: HEADER + payload.len(),
        };
        chunk.bytes[..HEADER].copy_from_slice(&[
            b'C',
            b'1',
            self.kind.byte(),
            self.id,
            self.index as u8,
            self.total as u8,
        ]);
        chunk.bytes[HEADER..HEADER + payload.len()].copy_from_slice(payload);
        self.index += 1;
        Some(chunk)
    }
}

impl ExactSizeIterator for Chunks<'_> {
    fn len(&self) -> usize {
        self.total - self.index
    }
}

/// Splits a logical message into its chunks. `id` counts logical
/// messages in this direction and wraps; the receiver tells a wrapped
/// id from a replay because ids arrive in order and only the last
/// finished one is refused. An empty logical message is one chunk
/// with no payload, so it still arrives.
pub fn chunk(kind: Kind, id: u8, logical: &[u8]) -> Result<Chunks<'_>, Error> {
    if logical.len() > MAX_LOGICAL {
        return Err(Error::TooLarge);
    }
    let total = core::cmp::max(1, logical.len().div_ceil(MAX_CHUNK_PAYLOAD));
    Ok(Chunks {
        kind,
        id,
        logical,
        index: 0,
        total,
    })
}

/// A logical message the reassembler has finished. It borrows the
/// reassembler's buffer, so the caller copies or handles it before
/// pushing the next chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Complete<'a> {
    pub kind: Kind,
    pub id: u8,
    pub data: &'a [u8],
}

/// Puts chunks back together, one logical message at a time, in a
/// fixed buffer. Chunks of one message arrive in order or the message
/// is dropped: a gap, a duplicate or a chunk of another message
/// abandons it, and the rest of its chunks are ignored when they turn
/// up late. An id that has already finished is ignored, which is what
/// makes a retransmitted hello harmless. A new session, or a sender
/// that has started its ids again, calls [`Reassembler::reset`]
/// first.
pub struct Reassembler {
    buffer: [u8; MAX_LOGICAL],
    len: usize,
    /// The message being put together: its kind, id, how many chunks
    /// it has in all, and which chunk comes next.
    current: Option<(Kind, u8, u8, u8)>,
    /// The last id that finished, whose chunks are now stale.
    finished: Option<u8>,
    /// The last id that was dropped, whose late chunks are ignored
    /// rather than allowed to start it again.
    dropped: Option<u8>,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl Reassembler {
    pub fn new() -> Self {
        Reassembler {
            buffer: [0; MAX_LOGICAL],
            len: 0,
            current: None,
            finished: None,
            dropped: None,
        }
    }

    /// Forgets everything, including which ids have finished. For a
    /// new connection, where the sender's ids start again.
    pub fn reset(&mut self) {
        self.len = 0;
        self.current = None;
        self.finished = None;
        self.dropped = None;
    }

    fn drop_current(&mut self) {
        if let Some((_, id, _, _)) = self.current.take() {
            self.dropped = Some(id);
        }
        self.len = 0;
    }

    /// Feeds one chunk in. It answers with the logical message when
    /// this chunk finishes one, and with nothing while a message is
    /// still arriving or has been dropped. A chunk that is not a C1
    /// chunk at all is an error and changes nothing; the channel also
    /// carries other apps' messages, and those are not ours to judge.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Option<Complete<'_>>, Error> {
        if chunk.len() < HEADER || chunk.len() > MAX_CHUNK || &chunk[..2] != b"C1" {
            return Err(Error::InvalidChunk);
        }
        let kind = Kind::from_byte(chunk[2]).ok_or(Error::InvalidChunk)?;
        let (id, index, total) = (chunk[3], chunk[4], chunk[5]);
        let payload = &chunk[HEADER..];
        if total == 0 || index >= total || usize::from(total) * MAX_CHUNK_PAYLOAD < payload.len() {
            return Err(Error::InvalidChunk);
        }
        // Every chunk but the last is full, or the sender is not
        // chunking the way the protocol says and the pieces cannot be
        // trusted to join up.
        if index + 1 < total && payload.len() != MAX_CHUNK_PAYLOAD {
            return Err(Error::InvalidChunk);
        }
        if usize::from(total) > MAX_LOGICAL.div_ceil(MAX_CHUNK_PAYLOAD) {
            return Err(Error::TooLarge);
        }

        if self.finished == Some(id) || self.dropped == Some(id) {
            // Stale, or the tail of a message already given up on. If
            // it was also the message in hand, that message is over.
            if matches!(self.current, Some((_, current, _, _)) if current == id) {
                self.current = None;
                self.len = 0;
            }
            return Ok(None);
        }

        match self.current {
            Some((current_kind, current_id, current_total, next)) => {
                if id != current_id || kind != current_kind || total != current_total {
                    // Another message has started, or this one has
                    // changed shape. The one in hand will never finish
                    // in order now, so it is dropped; a first chunk
                    // may start its own message below.
                    self.drop_current();
                    if index != 0 {
                        self.dropped = Some(id);
                        return Ok(None);
                    }
                } else if index != next {
                    // A gap or a duplicate. Either way the pieces no
                    // longer join up in order.
                    self.drop_current();
                    return Ok(None);
                }
            }
            None => {
                if index != 0 {
                    // The start was missed; the rest is of no use.
                    self.dropped = Some(id);
                    return Ok(None);
                }
            }
        }

        if self.len + payload.len() > MAX_LOGICAL {
            self.drop_current();
            self.dropped = Some(id);
            return Err(Error::TooLarge);
        }
        self.buffer[self.len..self.len + payload.len()].copy_from_slice(payload);
        self.len += payload.len();

        if index + 1 == total {
            self.current = None;
            self.finished = Some(id);
            let len = self.len;
            self.len = 0;
            return Ok(Some(Complete {
                kind,
                id,
                data: &self.buffer[..len],
            }));
        }
        self.current = Some((kind, id, total, index + 1));
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use std::vec::Vec;

    fn collect(kind: Kind, id: u8, logical: &[u8]) -> Vec<Vec<u8>> {
        chunk(kind, id, logical)
            .unwrap()
            .map(|c| c.as_slice().to_vec())
            .collect()
    }

    #[test]
    fn one_chunk_round_trips() {
        let chunks = collect(Kind::Plain, 7, b"hanemo");
        assert_eq!(chunks.len(), 1);
        let mut reassembler = Reassembler::new();
        let complete = reassembler.push(&chunks[0]).unwrap().unwrap();
        assert_eq!(complete.kind, Kind::Plain);
        assert_eq!(complete.id, 7);
        assert_eq!(complete.data, b"hanemo");
    }

    #[test]
    fn many_chunks_round_trip() {
        let logical: Vec<u8> = (0..3000u32).map(|n| (n % 251) as u8).collect();
        let chunks = collect(Kind::Encrypted, 42, &logical);
        assert_eq!(chunks.len(), 3000usize.div_ceil(MAX_CHUNK_PAYLOAD));
        assert!(chunks.iter().all(|c| c.len() <= MAX_CHUNK));
        let mut reassembler = Reassembler::new();
        let mut done = None;
        for chunk in &chunks {
            if let Some(complete) = reassembler.push(chunk).unwrap() {
                done = Some(complete.data.to_vec());
            }
        }
        assert_eq!(done.as_deref(), Some(logical.as_slice()));
    }

    #[test]
    fn an_empty_message_is_one_chunk() {
        let chunks = collect(Kind::Plain, 0, b"");
        assert_eq!(chunks.len(), 1);
        let mut reassembler = Reassembler::new();
        assert_eq!(reassembler.push(&chunks[0]).unwrap().unwrap().data, b"");
    }

    #[test]
    fn too_large_is_refused() {
        assert_eq!(
            chunk(Kind::Plain, 0, &[0u8; MAX_LOGICAL + 1]).err(),
            Some(Error::TooLarge)
        );
        assert!(chunk(Kind::Plain, 0, &[0u8; MAX_LOGICAL]).is_ok());
    }

    #[test]
    fn out_of_order_drops_the_message() {
        let logical = [b'x'; 300];
        let chunks = collect(Kind::Encrypted, 3, &logical);
        let mut reassembler = Reassembler::new();
        // The second chunk first: the start was missed.
        assert_eq!(reassembler.push(&chunks[1]).unwrap(), None);
        // The rest, in order now, is still ignored.
        assert_eq!(reassembler.push(&chunks[0]).unwrap(), None);
        assert_eq!(reassembler.push(&chunks[2]).unwrap(), None);
        // The next message is unaffected.
        let next = collect(Kind::Encrypted, 4, b"hello");
        assert_eq!(reassembler.push(&next[0]).unwrap().unwrap().data, b"hello");
    }

    #[test]
    fn a_gap_or_duplicate_drops_the_message() {
        let logical = [b'y'; 300];
        for order in [[0usize, 2, 1], [0, 0, 1]] {
            let chunks = collect(Kind::Plain, 9, &logical);
            let mut reassembler = Reassembler::new();
            for index in order {
                assert_eq!(reassembler.push(&chunks[index]).unwrap(), None);
            }
            // Even the missing piece, arriving late, does not revive it.
            assert_eq!(reassembler.push(&chunks[1]).unwrap(), None);
            assert_eq!(reassembler.push(&chunks[2]).unwrap(), None);
        }
    }

    #[test]
    fn a_finished_id_is_stale() {
        let chunks = collect(Kind::Plain, 5, b"hello");
        let mut reassembler = Reassembler::new();
        assert!(reassembler.push(&chunks[0]).unwrap().is_some());
        assert_eq!(reassembler.push(&chunks[0]).unwrap(), None);
        // After a reset the sender's ids may start again.
        reassembler.reset();
        assert!(reassembler.push(&chunks[0]).unwrap().is_some());
    }

    #[test]
    fn another_message_abandons_the_one_in_hand() {
        let first = collect(Kind::Encrypted, 1, &[b'a'; 300]);
        let second = collect(Kind::Encrypted, 2, b"newer");
        let mut reassembler = Reassembler::new();
        assert_eq!(reassembler.push(&first[0]).unwrap(), None);
        assert_eq!(
            reassembler.push(&second[0]).unwrap().unwrap().data,
            b"newer"
        );
        assert_eq!(reassembler.push(&first[1]).unwrap(), None);
    }

    #[test]
    fn rubbish_is_an_error_and_changes_nothing() {
        let mut reassembler = Reassembler::new();
        assert_eq!(reassembler.push(b"hello").err(), Some(Error::InvalidChunk));
        assert_eq!(
            reassembler.push(b"C1X\x00\x00\x01").err(),
            Some(Error::InvalidChunk)
        );
        assert_eq!(
            reassembler.push(b"C1P\x00\x01\x01").err(),
            Some(Error::InvalidChunk)
        );
        assert_eq!(
            reassembler.push(b"C1P\x00\x00\x00").err(),
            Some(Error::InvalidChunk)
        );
        let good = collect(Kind::Plain, 0, b"hi");
        assert_eq!(reassembler.push(&good[0]).unwrap().unwrap().data, b"hi");
    }

    /// The chunking vector the iOS companion repeats: a plain logical
    /// message of 130 bytes, id 7, so it takes two chunks.
    #[test]
    fn chunking_vector() {
        let logical: Vec<u8> = (0..130u8).collect();
        let chunks = collect(Kind::Plain, 7, &logical);
        assert_eq!(chunks.len(), 2);
        assert_eq!(
            hex(&chunks[0]),
            "433150070002000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f70717273747576777879"
        );
        assert_eq!(hex(&chunks[1]), "4331500701027a7b7c7d7e7f8081");
    }
}
