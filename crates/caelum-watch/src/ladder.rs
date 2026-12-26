//! A stepwise X25519 Montgomery ladder, for the watch.
//!
//! The pairing exchange in [`crate::pairing`] uses x25519-dalek,
//! which computes a whole scalar multiplication in one call. That
//! is fine on the phone, but on the watch it blocks the event loop
//! for seconds and the firmware kills the app for not answering.
//! This ladder does the same sum in slices: the caller runs a few
//! scalar bits per frame with [`Ladder::step`], draws, answers
//! events, and comes back for more. The inversion at the end is
//! sliced the same way, since it is nearly as much work again.
//!
//! The field arithmetic is written out by hand in radix 2^16, with
//! sixteen limbs and 64-bit accumulators. It is far slower per bit
//! than dalek, and that does not matter here: what matters is that
//! each slice is small, bounded, and needs no allocator. The ladder
//! swaps with masks rather than branches on the scalar, but the
//! normalisation loops and the inversion's multiply-or-not are not
//! formally constant time, so this should not be treated as
//! side-channel proof. The watch's pairing seed comes from taps and
//! crown turns in the same room as any listener, so that trade is
//! the one already made; the phone keeps using dalek.

/// One field element modulo 2^255 - 19, in radix 2^16. Limbs are
/// kept normalised to 0..65536 after every operation, so products
/// of two limbs always fit a 64-bit accumulator with room for the
/// sixteen terms a multiplication sums.
#[derive(Clone, Copy)]
struct Fe([i32; 16]);

impl Fe {
    const ZERO: Fe = Fe([0; 16]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    /// Decode a little-endian u-coordinate. The top bit is masked
    /// off, as X25519 requires, so a peer cannot smuggle a second
    /// encoding of the same point past the contributory check.
    fn from_bytes(bytes: &[u8; 32]) -> Fe {
        let mut limbs = [0i32; 16];
        for (at, limb) in limbs.iter_mut().enumerate() {
            *limb = i32::from(bytes[at * 2]) | (i32::from(bytes[at * 2 + 1]) << 8);
        }
        limbs[15] &= 0x7fff;
        Fe(limbs)
    }

    /// Encode canonically: the value is reduced below the prime
    /// first, since the arithmetic only promises a representative
    /// below 2^256, and both sides must agree byte for byte.
    fn to_bytes(self) -> [u8; 32] {
        // The prime in radix 2^16. A representative below 2^256 is
        // below twice the prime plus 38, so subtracting the prime
        // twice, each time only if the result stays non-negative,
        // always lands below it.
        const PRIME: [i32; 16] = [
            0xffed, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            0xffff, 0xffff, 0xffff, 0xffff, 0x7fff,
        ];
        let mut limbs = self.0;
        for _ in 0..2 {
            let mut diff = [0i32; 16];
            let mut borrow = 0i32;
            for at in 0..16 {
                let value = limbs[at] - PRIME[at] - borrow;
                borrow = i32::from(value < 0);
                diff[at] = value + (borrow << 16);
            }
            // Keep the difference only when it did not borrow, with
            // a mask so the choice does not branch on the value.
            let keep = -i32::from(borrow == 0);
            for at in 0..16 {
                limbs[at] ^= keep & (limbs[at] ^ diff[at]);
            }
        }
        let mut bytes = [0u8; 32];
        for (at, limb) in limbs.iter().enumerate() {
            bytes[at * 2] = (limb & 0xff) as u8;
            bytes[at * 2 + 1] = ((limb >> 8) & 0xff) as u8;
        }
        bytes
    }

    /// Carry-propagate wide limbs back into range. A carry out of
    /// the top limb is worth 38 at the bottom, because 2^256 is
    /// 38 modulo the prime. Euclidean division keeps negative
    /// limbs, which subtraction produces, moving the same way.
    fn normalise(mut wide: [i64; 16]) -> Fe {
        loop {
            let mut carry = 0i64;
            for limb in wide.iter_mut() {
                let value = *limb + carry;
                *limb = value.rem_euclid(1 << 16);
                carry = value.div_euclid(1 << 16);
            }
            if carry == 0 {
                break;
            }
            wide[0] += carry * 38;
        }
        let mut limbs = [0i32; 16];
        for (at, limb) in limbs.iter_mut().enumerate() {
            *limb = wide[at] as i32;
        }
        Fe(limbs)
    }

    fn add(self, other: Fe) -> Fe {
        let mut wide = [0i64; 16];
        for at in 0..16 {
            wide[at] = i64::from(self.0[at]) + i64::from(other.0[at]);
        }
        Fe::normalise(wide)
    }

    fn sub(self, other: Fe) -> Fe {
        let mut wide = [0i64; 16];
        for at in 0..16 {
            wide[at] = i64::from(self.0[at]) - i64::from(other.0[at]);
        }
        Fe::normalise(wide)
    }

    fn mul(self, other: Fe) -> Fe {
        // Terms past the top limb fold back times 38, the same
        // reduction normalise applies to a top carry.
        let mut wide = [0i64; 16];
        for (at, a) in self.0.iter().enumerate() {
            for (bt, b) in other.0.iter().enumerate() {
                let term = i64::from(*a) * i64::from(*b);
                if at + bt < 16 {
                    wide[at + bt] += term;
                } else {
                    wide[at + bt - 16] += term * 38;
                }
            }
        }
        Fe::normalise(wide)
    }

    fn square(self) -> Fe {
        self.mul(self)
    }

    /// Multiply by the ladder constant (486662 - 2) / 4.
    fn mul_a24(self) -> Fe {
        let mut wide = [0i64; 16];
        for at in 0..16 {
            wide[at] = i64::from(self.0[at]) * 121_665;
        }
        Fe::normalise(wide)
    }

    /// Swap two elements if `swap` is 1, leave them if it is 0,
    /// without branching on the scalar bit that decided it.
    fn cswap(a: &mut Fe, b: &mut Fe, swap: u8) {
        let mask = -i32::from(swap);
        for at in 0..16 {
            let xor = mask & (a.0[at] ^ b.0[at]);
            a.0[at] ^= xor;
            b.0[at] ^= xor;
        }
    }
}

/// Which half of the work a [`Ladder`] is in. Both halves count
/// down from bit 254, so one counter serves for each.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Ladder,
    Invert,
    Done,
}

/// An X25519 scalar multiplication that runs in slices.
///
/// Build one from the seed and the u-coordinate to multiply: the
/// basepoint for a public key ([`Ladder::public_key`]), or the
/// peer's public key for the shared secret
/// ([`Ladder::shared_secret`]). Then call [`Ladder::step`] with a
/// small bit budget per frame until it reports done, and take the
/// result with [`Ladder::finish`]. The struct is a few hundred
/// bytes of field elements, so the watch can keep it in its app
/// state rather than on its small stack.
pub struct Ladder {
    scalar: [u8; 32],
    x1: Fe,
    x2: Fe,
    z2: Fe,
    x3: Fe,
    z3: Fe,
    /// The running value of z2^(p - 2) during the inversion half.
    inverse: Fe,
    swap: u8,
    /// The next bit to process, counting down from 254. It goes
    /// negative for one step between phases, which is how the
    /// phase change is noticed.
    next_bit: i16,
    phase: Phase,
}

/// Bits in each half: the clamped scalar's top set bit is 254, and
/// the inversion exponent is below 2^255 as well.
const BITS: u16 = 255;

impl Ladder {
    /// A ladder for an arbitrary u-coordinate. The seed is clamped
    /// as X25519 requires, here rather than by the caller, so the
    /// result matches what x25519-dalek derives from the same seed.
    pub fn new(seed: [u8; 32], u_coordinate: [u8; 32]) -> Ladder {
        let mut scalar = seed;
        scalar[0] &= 248;
        scalar[31] &= 127;
        scalar[31] |= 64;
        let x1 = Fe::from_bytes(&u_coordinate);
        Ladder {
            scalar,
            x1,
            x2: Fe::ONE,
            z2: Fe::ZERO,
            x3: x1,
            z3: Fe::ONE,
            inverse: Fe::ONE,
            swap: 0,
            next_bit: 254,
            phase: Phase::Ladder,
        }
    }

    /// The ladder that derives this side's public key, multiplying
    /// the basepoint u = 9.
    pub fn public_key(seed: [u8; 32]) -> Ladder {
        let mut basepoint = [0u8; 32];
        basepoint[0] = 9;
        Ladder::new(seed, basepoint)
    }

    /// The ladder that derives the shared secret with the peer's
    /// public key. A peer key that forces the secret to zero gives
    /// an all-zero result, which the caller must refuse, exactly as
    /// [`crate::Pairing::shared_secret`] refuses it.
    pub fn shared_secret(seed: [u8; 32], peer_public: [u8; 32]) -> Ladder {
        Ladder::new(seed, peer_public)
    }

    /// Run at most `max_bits` bits of work, across both halves if
    /// the budget crosses between them, and report whether the
    /// result is ready. A budget of zero does nothing. Each ladder
    /// bit is a handful of field multiplications and each inversion
    /// bit is one squaring and at most one multiplication, so the
    /// work per call is bounded by the budget alone.
    pub fn step(&mut self, max_bits: usize) -> bool {
        let mut budget = max_bits;
        while budget > 0 && self.phase != Phase::Done {
            match self.phase {
                Phase::Ladder => self.ladder_bit(),
                Phase::Invert => self.invert_bit(),
                Phase::Done => break,
            }
            budget -= 1;
        }
        self.phase == Phase::Done
    }

    pub fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// How much work is done, as bits processed out of the total
    /// across both halves, for a progress bar on the pairing
    /// screen. The total is twice [`BITS`]: the ladder, then the
    /// inversion.
    pub fn progress(&self) -> (u16, u16) {
        let done = match self.phase {
            Phase::Ladder => BITS - 1 - self.next_bit as u16,
            Phase::Invert => BITS + (BITS - 1 - self.next_bit as u16),
            Phase::Done => BITS * 2,
        };
        (done, BITS * 2)
    }

    /// The 32-byte result, once [`Ladder::step`] reports done.
    /// Before that it is `None`, rather than a half-computed value
    /// a caller might send by mistake.
    pub fn finish(self) -> Option<[u8; 32]> {
        if self.phase != Phase::Done {
            return None;
        }
        Some(self.x2.mul(self.inverse).to_bytes())
    }

    fn scalar_bit(&self, bit: i16) -> u8 {
        (self.scalar[(bit / 8) as usize] >> (bit % 8)) & 1
    }

    /// One rung of the Montgomery ladder, as RFC 7748 writes it.
    fn ladder_bit(&mut self) {
        let bit = self.scalar_bit(self.next_bit);
        self.swap ^= bit;
        Fe::cswap(&mut self.x2, &mut self.x3, self.swap);
        Fe::cswap(&mut self.z2, &mut self.z3, self.swap);
        self.swap = bit;

        let a = self.x2.add(self.z2);
        let aa = a.square();
        let b = self.x2.sub(self.z2);
        let bb = b.square();
        let e = aa.sub(bb);
        let c = self.x3.add(self.z3);
        let d = self.x3.sub(self.z3);
        let da = d.mul(a);
        let cb = c.mul(b);
        self.x3 = da.add(cb).square();
        self.z3 = self.x1.mul(da.sub(cb).square());
        self.x2 = aa.mul(bb);
        self.z2 = e.mul(aa.add(e.mul_a24()));

        self.next_bit -= 1;
        if self.next_bit < 0 {
            Fe::cswap(&mut self.x2, &mut self.x3, self.swap);
            Fe::cswap(&mut self.z2, &mut self.z3, self.swap);
            self.phase = Phase::Invert;
            self.next_bit = 254;
        }
    }

    /// One bit of z2^(p - 2) by square-and-multiply. The exponent
    /// is 2^255 - 21, whose little-endian bytes are 0xeb, then
    /// 0xff up to a top byte of 0x7f.
    fn invert_bit(&mut self) {
        self.inverse = self.inverse.square();
        let byte = match self.next_bit / 8 {
            0 => 0xeb,
            31 => 0x7f,
            _ => 0xff,
        };
        if (byte >> (self.next_bit % 8)) & 1 == 1 {
            self.inverse = self.inverse.mul(self.z2);
        }
        self.next_bit -= 1;
        if self.next_bit < 0 {
            self.phase = Phase::Done;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    // The same fixed seeds and vectors as the pairing tests, so the
    // ladder is pinned to what x25519-dalek and the iOS companion
    // derive, not merely to itself.
    const WATCH_SEED: [u8; 32] = [0x11; 32];
    const PHONE_SEED: [u8; 32] = [0x22; 32];
    const WATCH_PUBLIC: &str = "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13";
    const PHONE_PUBLIC: &str = "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20";
    const SHARED: &str = "9e004098efc091d4ec2663b4e9f5cfd4d7064571690b4bea97ab146ab9f35056";

    fn unhex(text: &str) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).unwrap();
        }
        bytes
    }

    /// Run a ladder to the end in slices of `budget` bits, checking
    /// that progress only moves forwards and the result is not
    /// offered early.
    fn run(mut ladder: Ladder, budget: usize) -> [u8; 32] {
        let mut last = 0;
        loop {
            let done = ladder.step(budget);
            let (processed, total) = ladder.progress();
            assert!(processed >= last && processed <= total);
            last = processed;
            if done {
                assert_eq!(processed, total);
                break;
            }
        }
        ladder.finish().unwrap()
    }

    #[test]
    fn public_keys_match_the_pairing_vectors() {
        assert_eq!(hex(&run(Ladder::public_key(WATCH_SEED), 255)), WATCH_PUBLIC);
        assert_eq!(hex(&run(Ladder::public_key(PHONE_SEED), 255)), PHONE_PUBLIC);
    }

    #[test]
    fn shared_secret_matches_the_pairing_vector() {
        let from_watch = run(Ladder::shared_secret(WATCH_SEED, unhex(PHONE_PUBLIC)), 255);
        let from_phone = run(Ladder::shared_secret(PHONE_SEED, unhex(WATCH_PUBLIC)), 255);
        assert_eq!(hex(&from_watch), SHARED);
        assert_eq!(from_watch, from_phone);
    }

    #[test]
    fn small_slices_give_the_same_result() {
        // One bit at a time is the smallest slice the watch could
        // choose, and 17 crosses the phase boundary unevenly; both
        // must land on the same bytes as one large budget.
        for budget in [1, 17] {
            assert_eq!(
                hex(&run(Ladder::public_key(WATCH_SEED), budget)),
                WATCH_PUBLIC
            );
            assert_eq!(
                hex(&run(
                    Ladder::shared_secret(WATCH_SEED, unhex(PHONE_PUBLIC)),
                    budget
                )),
                SHARED
            );
        }
    }

    #[test]
    fn a_zero_peer_key_gives_a_zero_result() {
        // The contributory check in pairing refuses this; the ladder
        // only has to report it faithfully as all zero.
        assert_eq!(
            run(Ladder::shared_secret(WATCH_SEED, [0u8; 32]), 64),
            [0u8; 32]
        );
    }

    #[test]
    fn no_work_and_no_early_result() {
        let mut ladder = Ladder::public_key(WATCH_SEED);
        assert!(!ladder.step(0));
        assert_eq!(ladder.progress(), (0, 510));
        assert!(!ladder.is_done());
        assert!(ladder.finish().is_none());

        let mut ladder = Ladder::public_key(WATCH_SEED);
        assert!(!ladder.step(1));
        assert_eq!(ladder.progress(), (1, 510));
    }
}
