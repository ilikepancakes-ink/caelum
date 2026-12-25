import CommonCrypto
import Foundation

/// The FMC "channel K" frame codec: the outer Bluetooth framing the
/// watch firmware speaks, inside which C1 chunks travel.
///
/// A frame is `F5`, the body length as two big-endian bytes, `FFFF`,
/// `0001`, `0001`, an opcode as two big-endian bytes, then the body.
/// The body is the plaintext with its CRC-32 appended little-endian,
/// PKCS7 padded and encrypted with AES-128-CBC under the pairing
/// secret K and a fixed IV. K is readable by any Bluetooth client in
/// range (the shell hands it out), which is why the C1 layer encrypts
/// again; nothing here should be treated as private, and neither K
/// nor frame contents are ever logged.
public enum FrameCodec {
    /// Send an app message to the running watch app. The plaintext is
    /// a slot byte (`0xFF` for the running app) then the C1 chunk.
    public static let opcodeMessage: UInt16 = 0x90A5
    /// The watch's answer to a message: one status byte (0 ok,
    /// 7 no app running, 8 queue full, 9 app paused).
    public static let opcodeMessageAck: UInt16 = 0xB0A5
    /// An app message from the watch. The plaintext is a sequence
    /// byte, a slot byte, then the C1 chunk.
    public static let opcodeEvent: UInt16 = 0xB0A6
    /// Register this host with the watch. The plaintext is one dummy
    /// zero byte.
    public static let opcodePing: UInt16 = 0x90A7
    /// The ping answer: a status byte, the running app's slot, and
    /// flags.
    public static let opcodePingReply: UInt16 = 0xB0A7

    public static let headerLength = 11

    /// The fixed IV the firmware uses. It is part of the wire format,
    /// not a secret.
    private static let iv: [UInt8] = [
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x5A
    ]

    public struct Decoded: Equatable {
        public let opcode: UInt16
        public let plain: Data
    }

    public enum CodecError: Error {
        case badKeyLength
        case encryptionFailed
    }

    /// Encode one complete frame. `key` is K, 16 bytes.
    public static func encode(key: Data, opcode: UInt16, plain: Data) throws -> Data {
        guard key.count == 16 else { throw CodecError.badKeyLength }
        var withCrc = plain
        let crc = crc32(plain)
        withCrc.append(UInt8(crc & 0xFF))
        withCrc.append(UInt8((crc >> 8) & 0xFF))
        withCrc.append(UInt8((crc >> 16) & 0xFF))
        withCrc.append(UInt8((crc >> 24) & 0xFF))
        // PKCS7 always adds between 1 and 16 bytes.
        let pad = 16 - (withCrc.count % 16)
        withCrc.append(Data(repeating: UInt8(pad), count: pad))
        guard let body = aes(key: key, data: withCrc, encrypt: true) else {
            throw CodecError.encryptionFailed
        }
        var frame = Data()
        frame.reserveCapacity(headerLength + body.count)
        frame.append(0xF5)
        frame.append(UInt8((body.count >> 8) & 0xFF))
        frame.append(UInt8(body.count & 0xFF))
        frame.append(contentsOf: [0xFF, 0xFF, 0x00, 0x01, 0x00, 0x01])
        frame.append(UInt8((opcode >> 8) & 0xFF))
        frame.append(UInt8(opcode & 0xFF))
        frame.append(body)
        return frame
    }

    /// Decode one complete frame, or return nil if it is not a valid
    /// channel K frame under this key. Nothing X traffic shares the
    /// characteristic and fails here, which is how it is told apart.
    public static func decode(key: Data, frame: Data) -> Decoded? {
        let frame = Data(frame)
        guard key.count == 16, frame.count >= headerLength + 16 else { return nil }
        let bytes = [UInt8](frame)
        guard bytes[0] == 0xF5 else { return nil }
        let length = (Int(bytes[1]) << 8) | Int(bytes[2])
        guard length >= 16, length % 16 == 0,
              frame.count == headerLength + length else { return nil }
        let opcode = (UInt16(bytes[9]) << 8) | UInt16(bytes[10])
        let body = frame.subdata(in: headerLength..<frame.count)
        guard let padded = aes(key: key, data: body, encrypt: false) else { return nil }
        let paddedBytes = [UInt8](padded)
        let pad = Int(paddedBytes[paddedBytes.count - 1])
        guard pad >= 1, pad <= 16, pad <= paddedBytes.count else { return nil }
        for index in (paddedBytes.count - pad)..<paddedBytes.count {
            guard Int(paddedBytes[index]) == pad else { return nil }
        }
        let plainPlusCrc = paddedBytes.count - pad
        guard plainPlusCrc >= 4 else { return nil }
        let plain = Data(paddedBytes[0..<(plainPlusCrc - 4)])
        let stored = UInt32(paddedBytes[plainPlusCrc - 4])
            | (UInt32(paddedBytes[plainPlusCrc - 3]) << 8)
            | (UInt32(paddedBytes[plainPlusCrc - 2]) << 16)
            | (UInt32(paddedBytes[plainPlusCrc - 1]) << 24)
        guard crc32(plain) == stored else { return nil }
        return Decoded(opcode: opcode, plain: plain)
    }

    /// Parse exactly 32 hex characters into the 16 bytes of K.
    public static func parseHexKey(_ hex: String) -> Data? {
        let trimmed = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count == 32 else { return nil }
        var out = Data()
        out.reserveCapacity(16)
        var index = trimmed.startIndex
        for _ in 0..<16 {
            let pair = trimmed[index..<trimmed.index(index, offsetBy: 2)]
            guard let byte = UInt8(pair, radix: 16) else { return nil }
            out.append(byte)
            index = trimmed.index(index, offsetBy: 2)
        }
        return out
    }

    /// The standard CRC-32 (the one whose check value for
    /// "123456789" is 0xCBF43926), as the firmware appends it.
    public static func crc32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in data {
            crc = table[Int((crc ^ UInt32(byte)) & 0xFF)] ^ (crc >> 8)
        }
        return crc ^ 0xFFFF_FFFF
    }

    private static let table: [UInt32] = (0..<256).map { value in
        var crc = UInt32(value)
        for _ in 0..<8 {
            crc = (crc & 1) != 0 ? (0xEDB8_8320 ^ (crc >> 1)) : (crc >> 1)
        }
        return crc
    }

    /// AES-128-CBC with no padding of its own: the caller pads, so
    /// the padding rules stay visible in one place above.
    private static func aes(key: Data, data: Data, encrypt: Bool) -> Data? {
        guard data.count % kCCBlockSizeAES128 == 0 else { return nil }
        var out = Data(count: data.count)
        var moved = 0
        let status = out.withUnsafeMutableBytes { outBuffer in
            data.withUnsafeBytes { dataBuffer in
                key.withUnsafeBytes { keyBuffer in
                    iv.withUnsafeBytes { ivBuffer in
                        CCCrypt(
                            encrypt ? CCOperation(kCCEncrypt) : CCOperation(kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(0),
                            keyBuffer.baseAddress, key.count,
                            ivBuffer.baseAddress,
                            dataBuffer.baseAddress, data.count,
                            outBuffer.baseAddress, outBuffer.count,
                            &moved
                        )
                    }
                }
            }
        }
        guard status == CCCryptorStatus(kCCSuccess), moved == data.count else { return nil }
        return out
    }
}

/// Reassembles a notification byte stream into complete frames.
/// Notifications need not align with frames, and other traffic shares
/// the characteristic, so garbage before a `0xF5` is skipped and a
/// bogus length resynchronises by one byte. Confined to whichever
/// queue feeds it; not thread-safe.
public final class FrameReassembler {
    private var buffer = Data()

    public init() {}

    public func feed(_ chunk: Data) -> [Data] {
        guard !chunk.isEmpty else { return [] }
        buffer.append(chunk)
        var frames: [Data] = []
        while true {
            guard let start = buffer.firstIndex(of: 0xF5) else {
                buffer.removeAll()
                break
            }
            if start > buffer.startIndex {
                buffer = buffer.subdata(in: start..<buffer.endIndex)
            }
            guard buffer.count >= 3 else { break }
            let bytes = [UInt8](buffer.prefix(3))
            let length = (Int(bytes[1]) << 8) | Int(bytes[2])
            if length < 16 || length % 16 != 0 || length > 8192 {
                buffer = buffer.subdata(
                    in: buffer.index(after: buffer.startIndex)..<buffer.endIndex)
                continue
            }
            let total = FrameCodec.headerLength + length
            guard buffer.count >= total else { break }
            frames.append(buffer.subdata(
                in: buffer.startIndex..<buffer.index(
                    buffer.startIndex, offsetBy: total)))
            buffer = buffer.subdata(
                in: buffer.index(buffer.startIndex, offsetBy: total)..<buffer.endIndex)
        }
        return frames
    }

    public func reset() {
        buffer.removeAll()
    }
}
