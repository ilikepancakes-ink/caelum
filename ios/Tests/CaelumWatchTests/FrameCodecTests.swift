import XCTest
@testable import CaelumWatch

final class FrameCodecTests: XCTestCase {
    func testCRC32CheckValue() {
        XCTAssertEqual(FrameCodec.crc32(Data("123456789".utf8)), 0xCBF4_3926)
        XCTAssertEqual(FrameCodec.crc32(Data()), 0)
    }

    func testFrameVectors() throws {
        let key = Vectors.data(Vectors.channelKey)
        var plain = Data([0xFF]) // running slot
        plain.append(Vectors.data(Vectors.chunkHelloPlainID0))
        let frame = try FrameCodec.encode(
            key: key, opcode: FrameCodec.opcodeMessage, plain: plain)
        XCTAssertEqual(Vectors.hex(frame), Vectors.frameMessageHello)

        let ping = try FrameCodec.encode(
            key: key, opcode: FrameCodec.opcodePing, plain: Data([0]))
        XCTAssertEqual(Vectors.hex(ping), Vectors.framePing)

        let decoded = FrameCodec.decode(key: key, frame: frame)
        XCTAssertEqual(decoded?.opcode, FrameCodec.opcodeMessage)
        XCTAssertEqual(decoded?.plain, plain)
    }

    func testDecodeRefusesOtherTraffic() throws {
        let key = Vectors.data(Vectors.channelKey)
        let frame = Vectors.data(Vectors.frameMessageHello)
        // Wrong key: this is how Nothing X traffic is told apart.
        XCTAssertNil(FrameCodec.decode(
            key: Data(repeating: 0xAA, count: 16), frame: frame))
        XCTAssertNil(FrameCodec.decode(key: key, frame: Data([0xF5, 0x00])))
        XCTAssertNil(FrameCodec.decode(key: key, frame: Data()))
        var corrupted = frame
        corrupted[corrupted.count - 1] ^= 0xFF
        XCTAssertNil(FrameCodec.decode(key: key, frame: corrupted))
    }

    func testParseHexKey() {
        XCTAssertEqual(FrameCodec.parseHexKey(Vectors.channelKey),
                       Vectors.data(Vectors.channelKey))
        XCTAssertEqual(FrameCodec.parseHexKey("  " + Vectors.channelKey.uppercased() + "\n"),
                       Vectors.data(Vectors.channelKey))
        XCTAssertNil(FrameCodec.parseHexKey("abcd"))
        XCTAssertNil(FrameCodec.parseHexKey(String(repeating: "z", count: 32)))
    }

    func testReassemblerSplitsAndResyncs() {
        let frame = Vectors.data(Vectors.frameMessageHello)
        let reassembler = FrameReassembler()
        // Garbage, then the frame in two notifications.
        XCTAssertTrue(reassembler.feed(Data([0x01, 0x02, 0x03])).isEmpty)
        XCTAssertTrue(reassembler.feed(frame.prefix(10)).isEmpty)
        XCTAssertEqual(reassembler.feed(frame.dropFirst(10)), [frame])
        // A bogus length resynchronises onto the real frame after it.
        XCTAssertTrue(reassembler.feed(Data([0xF5, 0x00, 0x03])).isEmpty)
        XCTAssertEqual(reassembler.feed(frame), [frame])
        reassembler.reset()
        XCTAssertTrue(reassembler.feed(frame.prefix(5)).isEmpty)
    }
}
