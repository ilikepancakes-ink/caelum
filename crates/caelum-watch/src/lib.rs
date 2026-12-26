//! The wire protocol between Caelum on the phone and the Messages app
//! on a CMF watch, as `docs/watch.md` describes it. The phone and the
//! watch build the same code, so this crate is `no_std` and needs no
//! allocator: buffers belong to the caller, and the few helpers that
//! hand back a `Vec` or a `String` sit behind the `std` feature for
//! the phone. The iOS companion repeats this protocol in Swift and is
//! pinned to the test vectors in this crate's tests, so the bytes here
//! are the contract, not an implementation detail.
//!
//! A logical message is one type byte and then length-prefixed
//! fields ([`Fields`], [`FieldWriter`]). It crosses the watch's phone
//! channel in chunks of at most 128 bytes ([`chunk`],
//! [`Reassembler`]). After pairing ([`pairing`]) every logical
//! message but the hello and the pairing exchange is sealed with
//! ChaCha20-Poly1305 ([`Session`]), because the channel's own
//! encryption can be read by any Bluetooth client in range. Text for
//! the watch goes through [`sanitize`] first, so it holds only what
//! the watch font can draw.

#![no_std]
#![cfg_attr(feature = "std", allow(unused_extern_crates))]
#[cfg(feature = "std")]
extern crate std;
#[cfg(all(test, not(feature = "std")))]
extern crate std;

mod chunks;
mod fields;
pub mod ladder;
pub mod pairing;
mod sanitize;
mod session;

pub use chunks::{
    Chunk, Chunks, Complete, Kind, MAX_CHUNK, MAX_CHUNK_PAYLOAD, MAX_LOGICAL, Reassembler, chunk,
};
#[cfg(feature = "std")]
pub use fields::VecFieldWriter;
pub use fields::{FieldWriter, Fields, split_message};
pub use ladder::Ladder;
pub use pairing::{Flavour, Pairing, key_id, long_term_key, sas};
#[cfg(feature = "std")]
pub use sanitize::sanitize;
pub use sanitize::{cut_to_budget, sanitize_into};
pub use session::{Role, Session};

/// What can go wrong with a message, a chunk or a session. The watch
/// shows none of this to the user; it is for logs and for deciding
/// whether to drop a message or ask for it again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A logical message is longer than [`MAX_LOGICAL`], or a field is
    /// longer than its two-byte length can say.
    TooLarge,
    /// The caller's buffer cannot hold what was asked for.
    BufferTooSmall,
    /// A field or a sealed message ends before it says it should.
    Truncated,
    /// A chunk is not a C1 chunk: the wrong magic, a kind that is
    /// neither `P` nor `E`, or an index and total that cannot be.
    InvalidChunk,
    /// A field that should hold a number, a flag or UTF-8 text does
    /// not.
    InvalidField,
    /// A sealed message's counter is not newer than the last one
    /// opened, so it is a replay or it arrived too late to matter.
    Replay,
    /// A sealed message did not authenticate: it was changed on the
    /// way, or it belongs to another session or pairing.
    Tampered,
    /// The session has sealed as many messages as its counter can
    /// number. Sealing more would repeat a nonce, so it refuses; a
    /// new hello, with a new salt, starts a new session.
    CounterExhausted,
    /// The other side's public key forces the shared secret to a
    /// value anyone could guess, so pairing refuses it.
    NonContributory,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::TooLarge => "the message is too large",
            Error::BufferTooSmall => "the buffer is too small",
            Error::Truncated => "the message ends early",
            Error::InvalidChunk => "not a C1 chunk",
            Error::InvalidField => "a field does not hold what it should",
            Error::Replay => "a replayed message",
            Error::Tampered => "a message that did not authenticate",
            Error::CounterExhausted => "the session counter is exhausted",
            Error::NonContributory => "a public key that contributes nothing",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

/// The replies the watch offers under a thread, for the common case
/// where typing on a watch would be worse than tapping. They are
/// plain ASCII, so they need no sanitising.
pub const QUICK_REPLIES: &[&str] = &[
    "OK",
    "Yes",
    "No",
    "Thanks!",
    "Sounds good",
    "On my way",
    "Call you later",
    "Haha",
];

/// A tapback: the name that crosses the wire, and the emoji the phone
/// sends as the reaction when the watch chooses it. The names are the
/// protocol's, so they do not change with the emoji a platform
/// prefers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tapback {
    pub name: &'static str,
    pub emoji: &'static str,
}

/// The tapbacks, in the order the watch shows them.
pub const TAPBACKS: &[Tapback] = &[
    Tapback {
        name: "love",
        emoji: "❤️",
    },
    Tapback {
        name: "like",
        emoji: "👍",
    },
    Tapback {
        name: "dislike",
        emoji: "👎",
    },
    Tapback {
        name: "laugh",
        emoji: "😂",
    },
    Tapback {
        name: "emphasise",
        emoji: "‼️",
    },
    Tapback {
        name: "question",
        emoji: "❓",
    },
];

/// The tapback a name stands for, if it is one of ours. A name the
/// phone does not know gets an error on the watch, not a guess.
pub fn tapback(name: &str) -> Option<&'static Tapback> {
    TAPBACKS.iter().find(|tapback| tapback.name == name)
}

#[cfg(test)]
pub(crate) fn hex(bytes: &[u8]) -> std::string::String {
    use std::fmt::Write as _;
    let mut out = std::string::String::new();
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tapbacks_are_found_by_name() {
        assert_eq!(tapback("love").map(|t| t.emoji), Some("❤️"));
        assert_eq!(tapback("emphasise").map(|t| t.emoji), Some("‼️"));
        assert_eq!(tapback("shrug"), None);
        for reply in QUICK_REPLIES {
            assert!(reply.is_ascii() && reply.len() <= 48);
        }
    }
}
