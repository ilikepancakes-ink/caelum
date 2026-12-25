import XCTest
@testable import CaelumWatch

final class ProtocolTests: XCTestCase {
    func testFieldEncodingVector() throws {
        // The crate's field vector, built the way the phone builds
        // a new-message alert with previews on. The alert carries a
        // conversation name as well, so build the vector's exact
        // fields directly and through the writer.
        var writer = FieldWriter()
        try writer.append(12)
        try writer.append("Ada")
        try writer.append("Hello!")
        var message = Data([UInt8(ascii: "N")])
        message.append(writer.data)
        XCTAssertEqual(Vectors.hex(message), Vectors.logicalNewMessage)

        let chunks = try Chunker.chunk(
            kind: .encrypted, id: 7, payload: message)
        XCTAssertEqual(chunks.count, 1)
        XCTAssertEqual(Vectors.hex(chunks[0]), Vectors.chunkNewMessage)

        let decoded = try LogicalMessage.decode(Vectors.data(Vectors.logicalNewMessage))
        XCTAssertEqual(decoded.typeCharacter, "N")
        var reader = decoded.reader()
        XCTAssertEqual(try reader.nextInt(), 12)
        XCTAssertEqual(try reader.nextString(), "Ada")
        XCTAssertEqual(try reader.nextString(), "Hello!")
        XCTAssertTrue(reader.isAtEnd)
    }

    func testHelloChunkVector() throws {
        let chunks = try Chunker.chunk(
            kind: .plain, id: 0, payload: Vectors.data(Vectors.logicalHello))
        XCTAssertEqual(chunks.count, 1)
        XCTAssertEqual(Vectors.hex(chunks[0]), Vectors.chunkHelloPlainID0)

        let reassembler = ChunkReassembler()
        let completed = reassembler.feed(chunks[0])
        XCTAssertEqual(completed?.kind, .plain)
        XCTAssertEqual(completed?.id, 0)
        XCTAssertEqual(completed?.payload, Vectors.data(Vectors.logicalHello))
        // The same chunk again is a retransmission, not a new hello.
        XCTAssertNil(reassembler.feed(chunks[0]))
    }

    func testChunkingVector() throws {
        // The crate's chunking vector: 130 plain bytes, id 7.
        let payload = Data((0..<130).map { UInt8($0) })
        let chunks = try Chunker.chunk(kind: .plain, id: 7, payload: payload)
        XCTAssertEqual(chunks.count, 2)
        XCTAssertEqual(Vectors.hex(chunks[0]), Vectors.chunk130First)
        XCTAssertEqual(Vectors.hex(chunks[1]), Vectors.chunk130Second)

        let reassembler = ChunkReassembler()
        XCTAssertNil(reassembler.feed(chunks[0]))
        XCTAssertEqual(reassembler.feed(chunks[1])?.payload, payload)
    }

    func testReassemblerDropsOutOfOrder() throws {
        let payload = Data(repeating: 0x61, count: 200)
        let chunks = try Chunker.chunk(kind: .encrypted, id: 3, payload: payload)
        let reassembler = ChunkReassembler()
        // The second chunk first: the message is dropped, and its
        // late chunks are ignored rather than starting it again.
        XCTAssertNil(reassembler.feed(chunks[1]))
        XCTAssertNil(reassembler.feed(chunks[0]))
        XCTAssertNil(reassembler.feed(chunks[1]))
        // Garbage is ignored, not fatal, and changes nothing.
        XCTAssertNil(reassembler.feed(Data([0x00, 0x01, 0x02])))
        XCTAssertNil(reassembler.feed(Data("XXE".utf8)))
        // After a reset, as a new session does, ids start again.
        reassembler.reset()
        XCTAssertNil(reassembler.feed(chunks[0]))
        XCTAssertEqual(reassembler.feed(chunks[1])?.payload, payload)
    }

    func testWatchCommandDecoding() throws {
        var writer = FieldWriter()
        try writer.append("anemo")
        try writer.append("1")
        try writer.append("")
        var hello = Data([UInt8(ascii: "h")])
        hello.append(writer.data)
        XCTAssertEqual(
            try WatchCommand.decode(LogicalMessage.decode(hello)),
            .hello(flavour: .anemo, version: "1", keyID: ""))

        let reply = LogicalMessage(
            type: "r", fields: [Data("4".utf8), Data("on my way".utf8)])
        XCTAssertEqual(try WatchCommand.decode(reply),
                       .reply(handle: 4, text: "on my way"))

        let reaction = LogicalMessage(
            type: "a",
            fields: [Data("4".utf8), Data("9".utf8), Data("love".utf8)])
        XCTAssertEqual(try WatchCommand.decode(reaction),
                       .reaction(handle: 4, messageHandle: 9, tapback: .love))

        let badTapback = LogicalMessage(
            type: "a",
            fields: [Data("4".utf8), Data("9".utf8), Data("shrug".utf8)])
        XCTAssertThrowsError(try WatchCommand.decode(badTapback))
    }

    func testTruncatedFieldsRefused() {
        XCTAssertThrowsError(try parseFields(Data([0x00])))
        XCTAssertThrowsError(try parseFields(Data([0x00, 0x05, 0x61])))
        XCTAssertThrowsError(try LogicalMessage.decode(Data()))
    }

    func testSanitizeFoldsAndDrops() {
        // The crate's sanitize cases, repeated.
        XCTAssertEqual(
            WatchText.sanitize("\u{201C}Hello,\u{201D} she said\u{2026} it\u{2019}s fine \u{2014} really\u{2013}yes",
                               maxBytes: 80),
            "\"Hello,\" she said... it's fine - really-yes")
        XCTAssertEqual(WatchText.sanitize("\u{00AB}bonjour\u{00BB} \u{2022} item\u{00B7}one",
                                          maxBytes: 80),
                       "\"bonjour\" * item.one")
        XCTAssertEqual(WatchText.sanitize("Ren\u{00E9}e \u{1F389} stra\u{00DF}e \u{00C6}sop \u{0153}uvre",
                                          maxBytes: 80),
                       "Renee strasse AEsop oeuvre")
        XCTAssertEqual(WatchText.sanitize("\u{FF28}\u{FF45}\u{FF4C}\u{FF4C}\u{FF4F}\u{FF01}",
                                          maxBytes: 80),
                       "Hello!")
        XCTAssertEqual(WatchText.sanitize("hi \u{1F600} there", maxBytes: 80),
                       "hi there")
        XCTAssertEqual(WatchText.sanitize("  hello \n\t  world \r\n", maxBytes: 80),
                       "hello world")
        // Cyrillic is in the watch font and stays.
        XCTAssertEqual(WatchText.sanitize("\u{041F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}, \u{0401}\u{043B}\u{043A}\u{0430}!",
                                          maxBytes: 80),
                       "\u{041F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}, \u{0401}\u{043B}\u{043A}\u{0430}!")
    }

    func testTruncateOnCharacterBoundary() {
        // Each Cyrillic letter is two bytes; a 5-byte budget holds
        // two letters, never two and a half.
        XCTAssertEqual(WatchText.sanitize("\u{041F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}",
                                          maxBytes: 5),
                       "\u{041F}\u{0440}")
        XCTAssertEqual(WatchText.truncate("\u{041F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}",
                                          maxBytes: 5),
                       "\u{041F}\u{0440}")
        XCTAssertEqual(WatchText.sanitize("hello world", maxBytes: 6), "hello")
        XCTAssertEqual(WatchText.sanitize("hello world", maxBytes: 7), "hello w")
        // A folded character that does not fit whole is left out.
        XCTAssertEqual(WatchText.sanitize("a\u{2026}b", maxBytes: 3), "a")
        XCTAssertEqual(WatchText.sanitize("a\u{2026}b", maxBytes: 4), "a...")
        XCTAssertEqual(WatchText.truncate("hello", maxBytes: 0), "")
    }

    func testPreviewsOffSendsEmptyBody() throws {
        let alert = NewMessageAlert(conversationHandle: 2, conversationName: "Ada",
                                    senderName: "Ada", body: "secret words")
        let off = try PhoneMessage.newMessage(alert, previewsEnabled: false)
            .logicalMessage()
        XCTAssertEqual(off.stringField(3), "")
        let on = try PhoneMessage.newMessage(alert, previewsEnabled: true)
            .logicalMessage()
        XCTAssertEqual(on.stringField(3), "secret words")
    }

    func testSnapshotLimits() throws {
        let many = (0..<40).map {
            ConversationSummary(handle: $0, name: String(repeating: "n", count: 100),
                                preview: String(repeating: "p", count: 200),
                                unread: 0, mentions: 0, kind: .group,
                                encrypted: false)
        }
        let list = try PhoneMessage.conversationList(many).logicalMessage()
        XCTAssertEqual(list.fields.count, 30 * 7)
        XCTAssertEqual(list.fields[1].count, WatchText.maxNameBytes)
        XCTAssertEqual(list.fields[2].count, WatchText.maxPreviewBytes)
    }
}
