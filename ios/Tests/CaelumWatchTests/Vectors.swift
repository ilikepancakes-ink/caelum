import Foundation

// Test vectors for the C1 protocol, copied from the tests in
// crates/caelum-watch so the Swift and Rust implementations cannot
// drift apart silently. If a value here ever disagrees with the
// crate, one side has a bug; do not just update the copy.
//
// The channel K frame vectors are the exception: that framing is
// the firmware's, not the crate's, and was computed from the frame
// format in docs/watch.md with AES checked against OpenSSL.
enum Vectors {
    static func data(_ hex: String) -> Data {
        var out = Data()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            out.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        return out
    }

    static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    // The field vector: a new message, handle 12, from Ada, saying
    // hello (fields.rs). Its chunk, encrypted kind, id 7.
    static let logicalNewMessage = "4e000231320003416461000648656c6c6f21"
    static let chunkNewMessage =
        "4331450700014e000231320003416461000648656c6c6f21"

    // The chunking vector: a plain logical message of the bytes
    // 0 to 129, id 7, so it takes two chunks (chunks.rs).
    static let chunk130First =
        "433150070002000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f70717273747576777879"
    static let chunk130Second = "4331500701027a7b7c7d7e7f8081"

    // A hello, for the command decoding tests: anemo, version 1,
    // no key id.
    static let logicalHello = "680005616e656d6f0001310000"
    static let chunkHelloPlainID0 = "433150000001680005616e656d6f0001310000"

    // The pairing vector (pairing.rs): watch seed 0x11 repeated,
    // phone seed 0x22 repeated, flavour anemo.
    static let watchSeed = String(repeating: "11", count: 32)
    static let phoneSeed = String(repeating: "22", count: 32)
    static let watchPublicKey =
        "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13"
    static let phonePublicKey =
        "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20"
    static let sharedSecret =
        "9e004098efc091d4ec2663b4e9f5cfd4d7064571690b4bea97ab146ab9f35056"
    static let longTermKey =
        "33fec69856a58bf7cf48eb0240c2e099d4358077d62513096dcabaf708c82bdd"
    static let pairingCode = "618580"
    static let keyID = "a05bccd613a3def4"

    // The sealed vector (session.rs): the field vector sealed by
    // the phone as the first message of a session with key 0x2a
    // repeated and salt 01 02 03 04 05 06 07 08. The nonce is
    // therefore 50 00000000 01020304050607.
    static let sessionKey = String(repeating: "2a", count: 32)
    static let sessionSalt = "0102030405060708"
    static let sealedVector =
        "00000000ec005ec0cc1c4a504c39bb47a5f8baf836bffe3ecb55aa5205a82c44fbe0ff3570d8"

    // Channel K frames under key 00..0f: a MSG carrying the hello
    // chunk above in the running slot, and a PING.
    static let channelKey = "000102030405060708090a0b0c0d0e0f"
    static let frameMessageHello =
        "f50020ffff0001000190a5851fc4f0b1bda3f31d8ab35da09c2036d68ed16e7be0595cc4934680146188e7"
    static let framePing =
        "f50010ffff0001000190a7d7a03ccf08ff2d1d1569f9684f3d6223"
}
