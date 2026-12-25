import XCTest
@testable import CaelumWatch

final class CryptoTests: XCTestCase {
    func testPairingVector() throws {
        let watch = try PairingKeyPair(seed: Vectors.data(Vectors.watchSeed))
        let phone = try PairingKeyPair(seed: Vectors.data(Vectors.phoneSeed))
        XCTAssertEqual(Vectors.hex(watch.publicKey), Vectors.watchPublicKey)
        XCTAssertEqual(Vectors.hex(phone.publicKey), Vectors.phonePublicKey)

        // Both sides derive the same key and code, from opposite
        // ends of the exchange.
        let fromPhone = try phone.derive(
            flavour: .anemo, peerPublicKey: watch.publicKey, role: .phone)
        let fromWatch = try watch.derive(
            flavour: .anemo, peerPublicKey: phone.publicKey, role: .watch)
        XCTAssertEqual(fromPhone, fromWatch)
        XCTAssertEqual(Vectors.hex(fromPhone.longTermKey), Vectors.longTermKey)
        XCTAssertEqual(fromPhone.code, Vectors.pairingCode)
        XCTAssertEqual(fromPhone.keyID, Vectors.keyID)
        XCTAssertEqual(WatchCrypto.keyID(longTermKey: fromPhone.longTermKey),
                       Vectors.keyID)
        // The crate's other key id check: key 0x2a repeated.
        XCTAssertEqual(
            WatchCrypto.keyID(longTermKey: Data(repeating: 0x2a, count: 32)),
            "544e62cee8033709")

        // The flavour is bound into the key: the same exchange for
        // Vireo is a different pairing.
        let vireo = try phone.derive(
            flavour: .vireo, peerPublicKey: watch.publicKey, role: .phone)
        XCTAssertNotEqual(vireo.longTermKey, fromPhone.longTermKey)
    }

    func testPairingRefusesBadKeys() throws {
        let phone = try PairingKeyPair(seed: Vectors.data(Vectors.phoneSeed))
        XCTAssertThrowsError(try phone.derive(
            flavour: .anemo, peerPublicKey: Data(repeating: 0, count: 31),
            role: .phone))
        // The all-zero public key is a small-order point; the
        // shared secret would be all zero and prove nothing.
        XCTAssertThrowsError(try phone.derive(
            flavour: .anemo, peerPublicKey: Data(repeating: 0, count: 32),
            role: .phone))
        XCTAssertThrowsError(try PairingKeyPair(seed: Data(repeating: 1, count: 16)))
    }

    func testSealedVectorAndReplayRefusal() throws {
        let key = Vectors.data(Vectors.sessionKey)
        let salt = Vectors.data(Vectors.sessionSalt)
        let phone = try WatchSession(longTermKey: key, salt: salt, role: .phone)
        let watch = try WatchSession(longTermKey: key, salt: salt, role: .watch)
        let plain = Vectors.data(Vectors.logicalNewMessage)

        // The crate's sealed vector, and its chunk at id 7.
        let first = try phone.seal(plain)
        XCTAssertEqual(Vectors.hex(first), Vectors.sealedVector)
        let chunks = try Chunker.chunk(kind: .encrypted, id: 7, payload: first)
        XCTAssertEqual(Vectors.hex(chunks[0]),
                       "433145070001" + Vectors.sealedVector)

        let second = try phone.seal(plain)
        XCTAssertEqual(try watch.open(first), plain)
        // The same sealed message again is a replay.
        XCTAssertThrowsError(try watch.open(first)) { error in
            XCTAssertEqual(error as? WatchCrypto.CryptoError, .replayedMessage)
        }
        XCTAssertEqual(try watch.open(second), plain)
        // And going backwards after that is refused too.
        XCTAssertThrowsError(try watch.open(first))
    }

    func testSealedTamperAndWrongDirectionRefused() throws {
        let key = Vectors.data(Vectors.sessionKey)
        let salt = Vectors.data(Vectors.sessionSalt)
        let phone = try WatchSession(longTermKey: key, salt: salt, role: .phone)
        let watch = try WatchSession(longTermKey: key, salt: salt, role: .watch)
        var sealed = try phone.seal(Vectors.data(Vectors.logicalNewMessage))
        sealed[sealed.count - 1] ^= 0x01
        XCTAssertThrowsError(try watch.open(sealed)) { error in
            XCTAssertEqual(error as? WatchCrypto.CryptoError, .openFailed)
        }
        // A phone-direction message does not open as a watch one:
        // the direction byte is in the nonce.
        let sealedByPhone = try phone.seal(Vectors.data(Vectors.logicalNewMessage))
        XCTAssertThrowsError(try phone.open(sealedByPhone))
        // A forged high counter that fails to open must not lock
        // out the real sender's next message.
        let next = try phone.seal(Vectors.data(Vectors.logicalNewMessage))
        XCTAssertEqual(try watch.open(next), Vectors.data(Vectors.logicalNewMessage))
    }

    func testSessionRejectsBadKeyAndSalt() {
        XCTAssertThrowsError(try WatchSession(
            longTermKey: Data(repeating: 0, count: 16),
            salt: Vectors.data(Vectors.sessionSalt), role: .phone))
        XCTAssertThrowsError(try WatchSession(
            longTermKey: Vectors.data(Vectors.sessionKey),
            salt: Data(repeating: 0, count: 7), role: .phone))
    }

    func testRandomSaltIsEightBytesAndFresh() {
        let first = WatchCrypto.randomSalt()
        let second = WatchCrypto.randomSalt()
        XCTAssertEqual(first.count, 8)
        XCTAssertNotEqual(first, second)
    }
}
