//! Pairing: the X25519 exchange that gives the phone and the watch a
//! key of their own, because the watch channel's own encryption can
//! be read by anyone in range. `docs/watch.md` says why; this module
//! is the derivation both sides, and the iOS companion, must agree on
//! byte for byte.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::Error;

/// Which phone app a pairing belongs to. One watch app serves both,
/// and a pairing for one must never answer the other, so the flavour
/// is mixed into every key derived here: the same exchange under the
/// other flavour gives a different long-term key and a different
/// code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavour {
    Anemo,
    Vireo,
}

impl Flavour {
    /// The name that crosses the wire in the hello and pairing
    /// messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Flavour::Anemo => "anemo",
            Flavour::Vireo => "vireo",
        }
    }

    pub fn named(name: &str) -> Option<Self> {
        match name {
            "anemo" => Some(Flavour::Anemo),
            "vireo" => Some(Flavour::Vireo),
            _ => None,
        }
    }
}

/// One side's half of a pairing exchange. The caller gathers the
/// entropy: the phone from its random source, the watch by hashing
/// what the user does on its pairing screen, since it has no random
/// source an app can call. The seed is the private key itself, so it
/// must be 32 bytes nobody can guess, and it is never sent anywhere.
pub struct Pairing {
    secret: StaticSecret,
}

impl Pairing {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Pairing {
            secret: StaticSecret::from(seed),
        }
    }

    /// The public key to send to the other side, as a raw field.
    pub fn public_key(&self) -> [u8; 32] {
        PublicKey::from(&self.secret).to_bytes()
    }

    /// The shared secret with the other side's public key. A public
    /// key that forces the secret to a known value is refused, since
    /// an active listener could otherwise dictate the keys and the
    /// code would still match.
    pub fn shared_secret(&self, peer_public: &[u8; 32]) -> Result<[u8; 32], Error> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer_public));
        if !shared.was_contributory() {
            return Err(Error::NonContributory);
        }
        Ok(shared.to_bytes())
    }
}

/// The context every derivation here shares, so these keys can never
/// be confused with another protocol's use of the same exchange.
const CONTEXT: &[u8] = b"caelum-watch-c1";

fn derive(
    shared_secret: &[u8; 32],
    purpose: &[u8],
    flavour: Flavour,
    watch_public: &[u8; 32],
    phone_public: &[u8; 32],
    out: &mut [u8],
) {
    // The public keys go in watch-then-phone order whichever side is
    // deriving, and the flavour with them, so both sides derive the
    // same bytes and a pairing cannot be replayed across flavours or
    // with the roles swapped.
    let hkdf = Hkdf::<Sha256>::new(Some(CONTEXT), shared_secret);
    hkdf.expand_multi_info(
        &[
            purpose,
            b"\0",
            flavour.as_str().as_bytes(),
            b"\0",
            watch_public,
            phone_public,
        ],
        out,
    )
    .expect("the output is far shorter than HKDF allows");
}

/// The key both sides keep after pairing, and seal sessions with. It
/// is HKDF-SHA256 over the shared secret, with the context above as
/// salt and `long-term key`, the flavour and both public keys as
/// info. The watch keeps it in its stored blob and the phone with its
/// other secrets; forgetting the pairing deletes it.
pub fn long_term_key(
    shared_secret: &[u8; 32],
    flavour: Flavour,
    watch_public: &[u8; 32],
    phone_public: &[u8; 32],
) -> [u8; 32] {
    let mut key = [0u8; 32];
    derive(
        shared_secret,
        b"long-term key",
        flavour,
        watch_public,
        phone_public,
        &mut key,
    );
    key
}

/// The six-digit code both sides show while pairing, as ASCII digits.
/// It is derived like the long-term key but for its own purpose, so
/// showing it gives nothing away about the key. Four bytes of output
/// are read big-endian and taken modulo a million; the slight bias
/// that leaves is far below what a person comparing codes by eye
/// could be made to miss, and the code's job is to catch an active
/// listener in the room, not to be a key.
pub fn sas(
    shared_secret: &[u8; 32],
    flavour: Flavour,
    watch_public: &[u8; 32],
    phone_public: &[u8; 32],
) -> [u8; 6] {
    let mut bytes = [0u8; 4];
    derive(
        shared_secret,
        b"sas",
        flavour,
        watch_public,
        phone_public,
        &mut bytes,
    );
    let mut number = u32::from_be_bytes(bytes) % 1_000_000;
    let mut digits = [b'0'; 6];
    for at in (0..6).rev() {
        digits[at] = b'0' + (number % 10) as u8;
        number /= 10;
    }
    digits
}

/// The name a pairing goes by in the hello: the first eight bytes of
/// the long-term key's SHA-256, as sixteen lower-case hex digits. It
/// tells the phone which pairing the watch means without either side
/// sending the key, and it cannot be turned back into the key.
pub fn key_id(key: &[u8; 32]) -> [u8; 16] {
    let digest = Sha256::digest(key);
    let mut id = [0u8; 16];
    for (at, byte) in digest[..8].iter().enumerate() {
        id[at * 2] = hex_digit(byte >> 4);
        id[at * 2 + 1] = hex_digit(byte & 0x0f);
    }
    id
}

fn hex_digit(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0' + nibble,
        _ => b'a' + nibble - 10,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    // Fixed seeds, so the vectors below are the same on every run and
    // in the iOS companion's tests. They are not anybody's keys.
    const WATCH_SEED: [u8; 32] = [0x11; 32];
    const PHONE_SEED: [u8; 32] = [0x22; 32];

    #[test]
    fn both_sides_derive_the_same_key_and_code() {
        let watch = Pairing::from_seed(WATCH_SEED);
        let phone = Pairing::from_seed(PHONE_SEED);
        let watch_public = watch.public_key();
        let phone_public = phone.public_key();

        let from_watch = watch.shared_secret(&phone_public).unwrap();
        let from_phone = phone.shared_secret(&watch_public).unwrap();
        assert_eq!(from_watch, from_phone);

        let key = long_term_key(&from_watch, Flavour::Anemo, &watch_public, &phone_public);
        assert_eq!(
            key,
            long_term_key(&from_phone, Flavour::Anemo, &watch_public, &phone_public)
        );
        assert_eq!(
            sas(&from_watch, Flavour::Anemo, &watch_public, &phone_public),
            sas(&from_phone, Flavour::Anemo, &watch_public, &phone_public)
        );

        // The other flavour, and the roles swapped, derive other keys.
        assert_ne!(
            key,
            long_term_key(&from_watch, Flavour::Vireo, &watch_public, &phone_public)
        );
        assert_ne!(
            key,
            long_term_key(&from_watch, Flavour::Anemo, &phone_public, &watch_public)
        );
    }

    #[test]
    fn a_key_that_contributes_nothing_is_refused() {
        let watch = Pairing::from_seed(WATCH_SEED);
        assert_eq!(
            watch.shared_secret(&[0u8; 32]).err(),
            Some(Error::NonContributory)
        );
    }

    #[test]
    fn key_id_is_stable_and_hex() {
        let id = key_id(&[0x2a; 32]);
        assert_eq!(id, key_id(&[0x2a; 32]));
        assert!(
            id.iter()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_ne!(id, key_id(&[0x2b; 32]));
    }

    /// The pairing vector the iOS companion repeats, from the fixed
    /// seeds above, for Anemo.
    #[test]
    fn pairing_vector() {
        let watch = Pairing::from_seed(WATCH_SEED);
        let phone = Pairing::from_seed(PHONE_SEED);
        let watch_public = watch.public_key();
        let phone_public = phone.public_key();
        let shared = watch.shared_secret(&phone_public).unwrap();
        let key = long_term_key(&shared, Flavour::Anemo, &watch_public, &phone_public);
        let code = sas(&shared, Flavour::Anemo, &watch_public, &phone_public);

        assert_eq!(hex(&watch_public), WATCH_PUBLIC);
        assert_eq!(hex(&phone_public), PHONE_PUBLIC);
        assert_eq!(hex(&shared), SHARED);
        assert_eq!(hex(&key), LONG_TERM_KEY);
        assert_eq!(&code, CODE.as_bytes());
        assert_eq!(&key_id(&key), KEY_ID.as_bytes());
    }

    // Constants, so a change to the derivation fails here and in the
    // iOS companion's copy of this test, not between a phone and a
    // wrist that no longer agree.
    const WATCH_PUBLIC: &str = "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13";
    const PHONE_PUBLIC: &str = "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20";
    const SHARED: &str = "9e004098efc091d4ec2663b4e9f5cfd4d7064571690b4bea97ab146ab9f35056";
    const LONG_TERM_KEY: &str = "33fec69856a58bf7cf48eb0240c2e099d4358077d62513096dcabaf708c82bdd";
    const CODE: &str = "618580";
    const KEY_ID: &str = "a05bccd613a3def4";
}
