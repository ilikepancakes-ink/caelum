import CryptoKit
import Foundation

/// Pairing and session encryption for C1, inside channel K.
///
/// Channel K's secret is readable by any Bluetooth client in range,
/// so chat text needs its own encryption. Pairing is an X25519
/// exchange; both sides derive a long-term key with HKDF-SHA256 and
/// show the same six-digit code, and the pairing is kept only when
/// the user confirms the code on both. Each session the phone sends
/// a fresh eight-byte salt in its hello, and every logical message
/// after that is ChaCha20-Poly1305 under the long-term key.
///
/// The constructions below are the wire format. They must match
/// `crates/caelum-watch` byte for byte; the tests pin them to shared
/// vectors so the two cannot drift apart silently.
///
/// - Both derivations are HKDF-SHA256 with the shared secret as
///   input key material and the context `"caelum-watch-c1"` as
///   salt. The info is the purpose (`"long-term key"` or `"sas"`),
///   a zero byte, the flavour, a zero byte, then both public keys
///   in watch-then-phone order whichever side is deriving. Binding
///   the flavour and both keys means a key paired for Anemo is not
///   a key for Vireo, even on the same watch, and a pairing cannot
///   be replayed with the roles swapped.
/// - Long-term key: 32 bytes of that derivation.
/// - Six-digit code: four bytes of its own derivation, read
///   big-endian, modulo 1,000,000, zero-padded to six digits.
///   Deriving it separately means showing it gives nothing away
///   about the key.
/// - Key id: the first eight bytes of `SHA256(longTermKey)`, hex.
///   The watch sends it in its hello so the phone knows which
///   pairing this is, without either side sending the key.
/// - Session nonce: direction byte (`0x50` phone, `0x57` watch),
///   then the message counter as four big-endian bytes, then the
///   first seven bytes of the session salt. The counter is also
///   sent, as a four-byte big-endian prefix of the sealed payload,
///   followed by the ciphertext and its 16-byte tag. Counters start
///   at 0 in each direction, only ever rise, and a receiver refuses
///   any counter it has already passed, so a replayed message is
///   refused even though channel K would happily carry it again.
public enum WatchCrypto {
    public enum CryptoError: Error, Equatable {
        case badKeyLength
        case badSaltLength
        case badPublicKey
        case weakSharedSecret
        case replayedMessage
        case counterExhausted
        case malformedSealedMessage
        case openFailed
    }

    public enum Role: Sendable {
        case phone
        case watch

        var directionByte: UInt8 {
            switch self {
            case .phone: return 0x50 // 'P'
            case .watch: return 0x57 // 'W'
            }
        }

        var peer: Role {
            switch self {
            case .phone: return .watch
            case .watch: return .phone
            }
        }
    }

    /// A fresh session salt for the phone's hello. Eight bytes from
    /// the system random source; the salt is not secret, it only
    /// has to never repeat under one long-term key.
    public static func randomSalt() -> Data {
        SymmetricKey(size: .bits64).withUnsafeBytes { Data($0) }
    }

    public static func keyID(longTermKey: Data) -> String {
        SHA256.hash(data: longTermKey).prefix(8)
            .map { String(format: "%02x", $0) }.joined()
    }

    /// The one derivation both the long-term key and the code come
    /// from, differing only in purpose and output length. This is
    /// `derive` in crates/caelum-watch/src/pairing.rs, byte for
    /// byte.
    private static func derive(purpose: String, flavour: WatchFlavour,
                               watchPublicKey: Data, phonePublicKey: Data,
                               sharedSecret: Data, outputByteCount: Int) -> Data {
        var info = Data(purpose.utf8)
        info.append(0)
        info.append(Data(flavour.rawValue.utf8))
        info.append(0)
        info.append(watchPublicKey)
        info.append(phonePublicKey)
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: sharedSecret),
            salt: Data("caelum-watch-c1".utf8),
            info: info,
            outputByteCount: outputByteCount
        )
        return key.withUnsafeBytes { Data($0) }
    }

    static func longTermKey(flavour: WatchFlavour, watchPublicKey: Data,
                            phonePublicKey: Data, sharedSecret: Data) -> Data {
        derive(purpose: "long-term key", flavour: flavour,
               watchPublicKey: watchPublicKey, phonePublicKey: phonePublicKey,
               sharedSecret: sharedSecret, outputByteCount: 32)
    }

    static func sas(flavour: WatchFlavour, watchPublicKey: Data,
                    phonePublicKey: Data, sharedSecret: Data) -> String {
        let bytes = [UInt8](derive(
            purpose: "sas", flavour: flavour,
            watchPublicKey: watchPublicKey, phonePublicKey: phonePublicKey,
            sharedSecret: sharedSecret, outputByteCount: 4))
        let value = (UInt32(bytes[0]) << 24) | (UInt32(bytes[1]) << 16)
            | (UInt32(bytes[2]) << 8) | UInt32(bytes[3])
        return String(format: "%06d", value % 1_000_000)
    }
}

/// One side's half of a pairing exchange. On the phone the key pair
/// is made fresh for each pairing attempt and thrown away after;
/// only the derived long-term key is kept, in the Keychain.
public struct PairingKeyPair {
    private let privateKey: Curve25519.KeyAgreement.PrivateKey

    public var publicKey: Data {
        privateKey.publicKey.rawRepresentation
    }

    public init() {
        privateKey = Curve25519.KeyAgreement.PrivateKey()
    }

    /// From 32 seed bytes, as the watch makes its key from gathered
    /// entropy and as the test vectors do. The phone normally uses
    /// the random initialiser above.
    public init(seed: Data) throws {
        guard seed.count == 32 else { throw WatchCrypto.CryptoError.badKeyLength }
        do {
            privateKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: seed)
        } catch {
            throw WatchCrypto.CryptoError.badKeyLength
        }
    }

    /// What a completed exchange yields, before the user confirms
    /// the code. Nothing here is stored until they do.
    public struct Derived: Equatable {
        public let longTermKey: Data
        public let code: String
        public var keyID: String { WatchCrypto.keyID(longTermKey: longTermKey) }
    }

    /// Derive the long-term key and code against the other side's
    /// public key. `role` says which side this device is, so both
    /// sides bind the public keys in the same order.
    public func derive(flavour: WatchFlavour, peerPublicKey: Data,
                       role: WatchCrypto.Role) throws -> Derived {
        guard peerPublicKey.count == 32 else {
            throw WatchCrypto.CryptoError.badPublicKey
        }
        let peer: Curve25519.KeyAgreement.PublicKey
        do {
            peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublicKey)
        } catch {
            throw WatchCrypto.CryptoError.badPublicKey
        }
        let shared: SharedSecret
        do {
            shared = try privateKey.sharedSecretFromKeyAgreement(with: peer)
        } catch {
            throw WatchCrypto.CryptoError.weakSharedSecret
        }
        let sharedData = shared.withUnsafeBytes { Data($0) }
        // An all-zero shared secret means the peer sent a small-order
        // point and the exchange proves nothing. Refuse it rather
        // than derive a key anyone could have chosen.
        guard sharedData.contains(where: { $0 != 0 }) else {
            throw WatchCrypto.CryptoError.weakSharedSecret
        }
        let watchPublic = role == .watch ? publicKey : peerPublicKey
        let phonePublic = role == .phone ? publicKey : peerPublicKey
        return Derived(
            longTermKey: WatchCrypto.longTermKey(
                flavour: flavour, watchPublicKey: watchPublic,
                phonePublicKey: phonePublic, sharedSecret: sharedData),
            code: WatchCrypto.sas(
                flavour: flavour, watchPublicKey: watchPublic,
                phonePublicKey: phonePublic, sharedSecret: sharedData)
        )
    }
}

/// The encrypted session after a paired hello. One instance per
/// session; a new hello with a new salt means a new instance, which
/// is what keeps nonces from ever repeating under one key.
public final class WatchSession {
    private let key: SymmetricKey
    private let salt: Data
    private let role: WatchCrypto.Role
    private var sendCounter: UInt32 = 0
    private var highestOpened: UInt32?
    private let lock = NSLock()

    public init(longTermKey: Data, salt: Data, role: WatchCrypto.Role) throws {
        guard longTermKey.count == 32 else {
            throw WatchCrypto.CryptoError.badKeyLength
        }
        guard salt.count == 8 else {
            throw WatchCrypto.CryptoError.badSaltLength
        }
        key = SymmetricKey(data: longTermKey)
        self.salt = salt
        self.role = role
    }

    private func nonce(direction: UInt8, counter: UInt32) throws -> ChaChaPoly.Nonce {
        var bytes = Data([direction])
        bytes.append(UInt8((counter >> 24) & 0xFF))
        bytes.append(UInt8((counter >> 16) & 0xFF))
        bytes.append(UInt8((counter >> 8) & 0xFF))
        bytes.append(UInt8(counter & 0xFF))
        bytes.append(salt.prefix(7))
        do {
            return try ChaChaPoly.Nonce(data: bytes)
        } catch {
            throw WatchCrypto.CryptoError.malformedSealedMessage
        }
    }

    /// Seal one logical message's encoding. The result is the
    /// counter prefix, ciphertext and tag, ready to chunk as kind
    /// `E`.
    public func seal(_ plain: Data) throws -> Data {
        guard plain.count + 4 + 16 <= Chunker.maxLogicalLength else {
            throw WatchCrypto.CryptoError.malformedSealedMessage
        }
        lock.lock()
        defer { lock.unlock() }
        guard sendCounter < UInt32.max else {
            throw WatchCrypto.CryptoError.counterExhausted
        }
        let counter = sendCounter
        let box = try ChaChaPoly.seal(
            plain, using: key, nonce: try nonce(direction: role.directionByte, counter: counter))
        sendCounter += 1
        var out = Data()
        out.append(UInt8((counter >> 24) & 0xFF))
        out.append(UInt8((counter >> 16) & 0xFF))
        out.append(UInt8((counter >> 8) & 0xFF))
        out.append(UInt8(counter & 0xFF))
        out.append(box.ciphertext)
        out.append(box.tag)
        return out
    }

    public func seal(_ message: LogicalMessage) throws -> Data {
        try seal(message.encoded())
    }

    /// Open one sealed payload from the other side. Gaps in the
    /// counter are fine (a chunk can be lost); going backwards is
    /// a replay and is refused.
    public func open(_ sealed: Data) throws -> Data {
        let sealed = Data(sealed)
        guard sealed.count >= 4 + 16 else {
            throw WatchCrypto.CryptoError.malformedSealedMessage
        }
        let bytes = [UInt8](sealed.prefix(4))
        let counter = (UInt32(bytes[0]) << 24) | (UInt32(bytes[1]) << 16)
            | (UInt32(bytes[2]) << 8) | UInt32(bytes[3])
        lock.lock()
        defer { lock.unlock() }
        if let highestOpened, counter <= highestOpened {
            throw WatchCrypto.CryptoError.replayedMessage
        }
        let ciphertext = sealed.subdata(in: 4..<(sealed.count - 16))
        let tag = sealed.subdata(in: (sealed.count - 16)..<sealed.count)
        let box: ChaChaPoly.SealedBox
        do {
            box = try ChaChaPoly.SealedBox(
                nonce: try nonce(direction: role.peer.directionByte, counter: counter),
                ciphertext: ciphertext, tag: tag)
        } catch let error as WatchCrypto.CryptoError {
            throw error
        } catch {
            throw WatchCrypto.CryptoError.malformedSealedMessage
        }
        let plain: Data
        do {
            plain = try ChaChaPoly.open(box, using: key)
        } catch {
            throw WatchCrypto.CryptoError.openFailed
        }
        // Only a message that opened moves the replay window, so a
        // forged high counter cannot lock out the real sender.
        highestOpened = counter
        return plain
    }

    public func openMessage(_ sealed: Data) throws -> LogicalMessage {
        try LogicalMessage.decode(open(sealed))
    }
}
