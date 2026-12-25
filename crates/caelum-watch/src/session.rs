//! The encrypted session: ChaCha20-Poly1305 under the pairing's
//! long-term key, once the phone's hello has brought a fresh salt.

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};

use crate::Error;

/// Which end of the link this is. It sets the direction byte in every
/// nonce, so a message sealed by the phone can never be opened as one
/// from the watch, and the two directions can count separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Phone,
    Watch,
}

impl Role {
    /// The byte this role seals with: `P` for the phone, `W` for the
    /// watch.
    pub fn direction(self) -> u8 {
        match self {
            Role::Phone => 0x50,
            Role::Watch => 0x57,
        }
    }

    fn peer(self) -> Role {
        match self {
            Role::Phone => Role::Watch,
            Role::Watch => Role::Phone,
        }
    }
}

/// The bytes a sealed message adds to its logical message: the
/// counter in front, and the authentication tag behind.
pub const SEALED_OVERHEAD: usize = 4 + 16;

/// One session with one pairing, from one hello. The phone chooses
/// the salt afresh in every hello answer, so counters may start again
/// each session without a nonce ever repeating under the long-term
/// key: the nonce is the direction byte, the counter as four bytes
/// big-endian, and the first seven bytes of the salt.
///
/// A sealed logical message is the counter (four bytes, big-endian),
/// then the ciphertext, then the sixteen-byte tag. The counter
/// travels with the message because the receiver cannot guess it
/// after a message is dropped on the way, and gaps are allowed for
/// the same reason; what is refused is a counter no newer than the
/// last one opened, which is a replay. Changing the counter in
/// transit changes the nonce, so the tag refuses it. There is no
/// associated data: the direction, counter and salt are already bound
/// by the nonce, and the flavour is bound by the key itself, which
/// was derived for one flavour and one pair of public keys.
///
/// Chunking sits outside this: a sealed message is chunked as
/// [`crate::Kind::Encrypted`], and a plain one is not sealed at all.
pub struct Session {
    key: [u8; 32],
    salt: [u8; 8],
    role: Role,
    /// The counter the next sealed message will carry.
    next: u32,
    /// The counter of the last message opened, if any has been.
    opened: Option<u32>,
}

impl Session {
    pub fn new(key: [u8; 32], salt: [u8; 8], role: Role) -> Self {
        Session {
            key,
            salt,
            role,
            next: 0,
            opened: None,
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    fn nonce(&self, direction: u8, counter: u32) -> Nonce {
        let mut nonce = [0u8; 12];
        nonce[0] = direction;
        nonce[1..5].copy_from_slice(&counter.to_be_bytes());
        nonce[5..12].copy_from_slice(&self.salt[..7]);
        Nonce::from(nonce)
    }

    /// Seals a logical message into `out`, answering how many bytes
    /// it wrote: the counter, the ciphertext and the tag, which is
    /// [`SEALED_OVERHEAD`] more than the message. The counter moves
    /// on only when a message has actually been sealed, so a buffer
    /// that was too small does not burn one.
    pub fn seal(&mut self, message: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if message.len() + SEALED_OVERHEAD > crate::MAX_LOGICAL {
            return Err(Error::TooLarge);
        }
        if out.len() < message.len() + SEALED_OVERHEAD {
            return Err(Error::BufferTooSmall);
        }
        let counter = self.next;
        self.next = counter.checked_add(1).ok_or(Error::CounterExhausted)?;
        out[..4].copy_from_slice(&counter.to_be_bytes());
        let body = &mut out[4..4 + message.len()];
        body.copy_from_slice(message);
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let nonce = self.nonce(self.role.direction(), counter);
        let tag = cipher
            .encrypt_inout_detached(&nonce, b"", body.into())
            .map_err(|_| Error::TooLarge)?;
        out[4 + message.len()..4 + message.len() + 16].copy_from_slice(&tag);
        Ok(message.len() + SEALED_OVERHEAD)
    }

    /// Opens a sealed message into `out`, answering how many bytes of
    /// logical message it wrote. A replay is refused before anything
    /// is decrypted, and a message that does not authenticate does
    /// not move the counter on, so the real message with that counter
    /// can still arrive afterwards.
    pub fn open(&mut self, sealed: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if sealed.len() < SEALED_OVERHEAD {
            return Err(Error::Truncated);
        }
        let counter = u32::from_be_bytes([sealed[0], sealed[1], sealed[2], sealed[3]]);
        if matches!(self.opened, Some(opened) if counter <= opened) {
            return Err(Error::Replay);
        }
        let message_len = sealed.len() - SEALED_OVERHEAD;
        if out.len() < message_len {
            return Err(Error::BufferTooSmall);
        }
        out[..message_len].copy_from_slice(&sealed[4..4 + message_len]);
        let tag = Tag::from(<[u8; 16]>::try_from(&sealed[4 + message_len..]).unwrap());
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let nonce = self.nonce(self.role.peer().direction(), counter);
        cipher
            .decrypt_inout_detached(&nonce, b"", (&mut out[..message_len]).into(), &tag)
            .map_err(|_| Error::Tampered)?;
        self.opened = Some(counter);
        Ok(message_len)
    }

    /// Seals into a fresh `Vec`, for the phone.
    #[cfg(feature = "std")]
    pub fn seal_vec(&mut self, message: &[u8]) -> Result<std::vec::Vec<u8>, Error> {
        let mut out = std::vec![0u8; message.len() + SEALED_OVERHEAD];
        let len = self.seal(message, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    /// Opens into a fresh `Vec`, for the phone.
    #[cfg(feature = "std")]
    pub fn open_vec(&mut self, sealed: &[u8]) -> Result<std::vec::Vec<u8>, Error> {
        let mut out = std::vec![0u8; sealed.len()];
        let len = self.open(sealed, &mut out)?;
        out.truncate(len);
        Ok(out)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // The key is the pairing's, kept elsewhere by both sides; this
        // copy should not linger in freed memory. The black box stops
        // the compiler deciding the writes are dead.
        self.key.fill(0);
        core::hint::black_box(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use std::vec::Vec;

    const KEY: [u8; 32] = [0x2a; 32];
    const SALT: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    fn pair() -> (Session, Session) {
        (
            Session::new(KEY, SALT, Role::Phone),
            Session::new(KEY, SALT, Role::Watch),
        )
    }

    #[test]
    fn both_roles_seal_and_open() {
        let (mut phone, mut watch) = pair();
        let mut sealed = [0u8; 128];
        let mut opened = [0u8; 128];

        let len = phone.seal(b"Nhello", &mut sealed).unwrap();
        assert_eq!(len, 6 + SEALED_OVERHEAD);
        let got = watch.open(&sealed[..len], &mut opened).unwrap();
        assert_eq!(&opened[..got], b"Nhello");

        let len = watch.seal(b"r12\x00\x03yes", &mut sealed).unwrap();
        let got = phone.open(&sealed[..len], &mut opened).unwrap();
        assert_eq!(&opened[..got], b"r12\x00\x03yes");
    }

    #[test]
    fn a_replay_is_refused_and_gaps_are_allowed() {
        let (mut phone, mut watch) = pair();
        let mut sealed = [0u8; 128];
        let mut opened = [0u8; 128];
        let mut messages = Vec::new();
        for n in 0..3 {
            let len = phone.seal(&[b'm', n], &mut sealed).unwrap();
            messages.push(sealed[..len].to_vec());
        }
        // The middle one is dropped on the way; the third still opens.
        assert!(watch.open(&messages[0], &mut opened).is_ok());
        assert!(watch.open(&messages[2], &mut opened).is_ok());
        // The first again, and the dropped one late, are replays now.
        assert_eq!(
            watch.open(&messages[0], &mut opened).err(),
            Some(Error::Replay)
        );
        assert_eq!(
            watch.open(&messages[1], &mut opened).err(),
            Some(Error::Replay)
        );
        assert_eq!(
            watch.open(&messages[2], &mut opened).err(),
            Some(Error::Replay)
        );
    }

    #[test]
    fn tampering_is_refused() {
        let (mut phone, mut watch) = pair();
        let mut sealed = [0u8; 128];
        let mut opened = [0u8; 128];
        let len = phone.seal(b"Ssent", &mut sealed).unwrap();
        let good = sealed[..len].to_vec();

        for at in [0, 3, 4, len - 1] {
            let mut bad = good.clone();
            bad[at] ^= 1;
            // A changed counter byte may also look like a replay; the
            // last counter byte is the one that stays newer.
            let error = watch.open(&bad, &mut opened).err();
            assert!(
                matches!(error, Some(Error::Tampered) | Some(Error::Replay)),
                "byte {at}"
            );
        }
        // None of that moved the counter on: the real message opens.
        assert!(watch.open(&good, &mut opened).is_ok());

        // Another pairing's key, and the wrong direction, refuse too.
        let mut other = Session::new([0x2b; 32], SALT, Role::Watch);
        assert_eq!(other.open(&good, &mut opened).err(), Some(Error::Tampered));
        let mut phone_again = Session::new(KEY, SALT, Role::Phone);
        assert_eq!(
            phone_again.open(&good, &mut opened).err(),
            Some(Error::Tampered)
        );
    }

    #[test]
    fn short_buffers_and_short_messages_are_refused() {
        let (mut phone, mut watch) = pair();
        let mut small = [0u8; 8];
        assert_eq!(
            phone.seal(b"hello", &mut small).err(),
            Some(Error::BufferTooSmall)
        );
        // The failed seal did not burn a counter.
        let mut sealed = [0u8; 64];
        let len = phone.seal(b"hello", &mut sealed).unwrap();
        assert_eq!(&sealed[..4], &[0, 0, 0, 0]);
        let mut tiny = [0u8; 4];
        assert_eq!(
            watch.open(&sealed[..len], &mut tiny).err(),
            Some(Error::BufferTooSmall)
        );
        assert_eq!(
            watch.open(&sealed[..10], &mut small).err(),
            Some(Error::Truncated)
        );
    }

    /// The sealed-message vector the iOS companion repeats: the field
    /// vector from the fields tests, sealed by the phone as the first
    /// message of a session with this key and salt. The nonce is
    /// therefore 50 00000000 01020304050607.
    #[test]
    fn sealed_vector() {
        let message = [
            0x4e, 0x00, 0x02, 0x31, 0x32, 0x00, 0x03, 0x41, 0x64, 0x61, 0x00, 0x06, 0x48, 0x65,
            0x6c, 0x6c, 0x6f, 0x21,
        ];
        let mut phone = Session::new(KEY, SALT, Role::Phone);
        let mut sealed = [0u8; 128];
        let len = phone.seal(&message, &mut sealed).unwrap();
        assert_eq!(hex(&sealed[..len]), SEALED_VECTOR);

        // Its chunks, encrypted kind, id 7.
        let chunks: Vec<Vec<u8>> = crate::chunk(crate::Kind::Encrypted, 7, &sealed[..len])
            .unwrap()
            .map(|c| c.as_slice().to_vec())
            .collect();
        assert_eq!(chunks.len(), 1);
        assert_eq!(hex(&chunks[0]), std::format!("433145070001{SEALED_VECTOR}"));
    }

    // A constant, so a change to the nonce, the counter's place or
    // the tag's place fails here rather than on a wrist.
    const SEALED_VECTOR: &str =
        "00000000ec005ec0cc1c4a504c39bb47a5f8baf836bffe3ecb55aa5205a82c44fbe0ff3570d8";
}
