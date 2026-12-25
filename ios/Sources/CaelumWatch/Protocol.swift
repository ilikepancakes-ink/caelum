import Foundation

/// The C1 wire protocol between the phone and the watch Messages app,
/// as docs/watch.md in the repository describes it. This file is the
/// Swift half; `crates/caelum-watch` is the Rust half, and the tests
/// pin both to the same vectors.
///
/// App messages on channel K are at most 128 bytes, so a logical
/// message is chunked: `'C' '1' kind id index total payload...`,
/// with at most 122 payload bytes a chunk. A logical message is one
/// type byte, then fields; a field is its length as two big-endian
/// bytes, then that many bytes. Numbers are decimal ASCII fields,
/// flags are one-character fields (`1` or `0`), and binary values
/// are fields of raw bytes.

/// Which phone app the watch is talking to. One watch app serves
/// both; only the phone app of the chosen name answers it.
public enum WatchFlavour: String, CaseIterable, Codable, Sendable {
    case anemo
    case vireo

    public var displayName: String {
        switch self {
        case .anemo: return "Anemo"
        case .vireo: return "Vireo"
        }
    }
}

public enum WatchProtocolError: Error, Equatable {
    case emptyMessage
    case truncatedField
    case fieldTooLong
    case badChunk
    case messageTooLarge
    case badFieldValue(String)
}

// MARK: - Fields

/// Builds the field part of a logical message.
public struct FieldWriter {
    public private(set) var data = Data()

    public init() {}

    public mutating func append(_ field: Data) throws {
        guard field.count <= 0xFFFF else { throw WatchProtocolError.fieldTooLong }
        data.append(UInt8((field.count >> 8) & 0xFF))
        data.append(UInt8(field.count & 0xFF))
        data.append(field)
    }

    public mutating func append(_ field: String) throws {
        try append(Data(field.utf8))
    }

    public mutating func append(_ field: Int) throws {
        try append(String(field))
    }

    public mutating func append(flag: Bool) throws {
        try append(flag ? "1" : "0")
    }
}

/// Reads fields back, one at a time, so a reader can stop where the
/// message stops making sense instead of trusting a count up front.
public struct FieldReader {
    private let fields: [Data]
    private var position = 0

    public init(fields: [Data]) {
        self.fields = fields
    }

    public var remaining: Int { fields.count - position }
    public var isAtEnd: Bool { position >= fields.count }

    public mutating func nextData() throws -> Data {
        guard position < fields.count else { throw WatchProtocolError.truncatedField }
        defer { position += 1 }
        return fields[position]
    }

    public mutating func nextString() throws -> String {
        let data = try nextData()
        guard let string = String(data: data, encoding: .utf8) else {
            throw WatchProtocolError.badFieldValue("not UTF-8")
        }
        return string
    }

    public mutating func nextInt() throws -> Int {
        let string = try nextString()
        guard let value = Int(string) else {
            throw WatchProtocolError.badFieldValue("not a number: \(string)")
        }
        return value
    }

    public mutating func nextFlag() throws -> Bool {
        switch try nextString() {
        case "1": return true
        case "0": return false
        case let other: throw WatchProtocolError.badFieldValue("not a flag: \(other)")
        }
    }

    /// The fields not yet read, for the list and thread snapshots
    /// whose tail is a repeating group.
    public mutating func rest() -> [Data] {
        defer { position = fields.count }
        guard position < fields.count else { return [] }
        return Array(fields[position...])
    }
}

/// Split a field block into its fields, refusing anything truncated.
public func parseFields(_ data: Data) throws -> [Data] {
    let bytes = [UInt8](Data(data))
    var fields: [Data] = []
    var offset = 0
    while offset < bytes.count {
        guard offset + 2 <= bytes.count else { throw WatchProtocolError.truncatedField }
        let length = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
        offset += 2
        guard offset + length <= bytes.count else { throw WatchProtocolError.truncatedField }
        fields.append(Data(bytes[offset..<(offset + length)]))
        offset += length
    }
    return fields
}

// MARK: - Logical messages

/// One logical message: a type byte and its fields. Encrypted
/// messages encrypt this whole encoding; see Crypto.swift.
public struct LogicalMessage: Equatable {
    public let type: UInt8
    public let fields: [Data]

    public init(type: UInt8, fields: [Data]) {
        self.type = type
        self.fields = fields
    }

    public init(type: Character, fields: [Data]) {
        self.init(type: type.asciiValue ?? 0, fields: fields)
    }

    public var typeCharacter: Character {
        Character(UnicodeScalar(type))
    }

    public func encoded() throws -> Data {
        var writer = FieldWriter()
        for field in fields { try writer.append(field) }
        var out = Data([type])
        out.append(writer.data)
        return out
    }

    public static func decode(_ data: Data) throws -> LogicalMessage {
        let data = Data(data)
        guard let type = data.first else { throw WatchProtocolError.emptyMessage }
        return LogicalMessage(type: type, fields: try parseFields(data.dropFirst()))
    }

    public func reader() -> FieldReader {
        FieldReader(fields: fields)
    }

    public func stringField(_ index: Int) -> String? {
        guard fields.indices.contains(index) else { return nil }
        return String(data: fields[index], encoding: .utf8)
    }
}

// MARK: - Chunking

public enum ChunkKind: UInt8, Sendable {
    /// A plain logical message: hello and pairing only. These carry
    /// no names and no message text.
    case plain = 0x50 // 'P'
    /// An encrypted logical message: counter, ciphertext and tag.
    case encrypted = 0x45 // 'E'
}

public enum Chunker {
    public static let headerLength = 6
    public static let maxChunkLength = 128
    public static let maxPayloadLength = maxChunkLength - headerLength
    /// The longest logical message either side may send, matching
    /// `MAX_LOGICAL` in the Rust crate. A thread snapshot is the
    /// largest message the protocol defines, so the phone trims it
    /// to fit (see `PhoneMessage.thread`) rather than sending a
    /// snapshot the watch would have to refuse. Sixty-eight chunks
    /// carry it, which the one-byte total can say.
    public static let maxLogicalLength = 8192

    public static func chunk(kind: ChunkKind, id: UInt8, payload: Data) throws -> [Data] {
        guard payload.count <= maxLogicalLength else {
            throw WatchProtocolError.messageTooLarge
        }
        let total = max(1, (payload.count + maxPayloadLength - 1) / maxPayloadLength)
        guard total <= 255 else { throw WatchProtocolError.messageTooLarge }
        let payload = Data(payload)
        return (0..<total).map { index in
            var chunk = Data()
            chunk.append(contentsOf: [0x43, 0x31, kind.rawValue, id, UInt8(index), UInt8(total)])
            let start = index * maxPayloadLength
            let end = min(start + maxPayloadLength, payload.count)
            if start < end {
                chunk.append(payload.subdata(in: start..<end))
            }
            return chunk
        }
    }
}

/// Puts chunks back together, one logical message at a time, with
/// the same rules as `Reassembler` in the Rust crate. Chunks of one
/// message arrive in order or the message is dropped: a gap, a
/// duplicate or a chunk of another message abandons it, and the
/// rest of its chunks are ignored when they turn up late. The last
/// id that finished is ignored, which makes a retransmitted hello
/// harmless, and because ids arrive in order a wrapped id is told
/// from a replay by that alone. Call `reset()` when a new session
/// starts and ids begin again. Confined to one queue; not
/// thread-safe.
public final class ChunkReassembler {
    public struct Completed: Equatable {
        public let kind: ChunkKind
        public let id: UInt8
        public let payload: Data
    }

    private var currentKind: ChunkKind?
    private var currentID: UInt8 = 0
    private var currentTotal = 0
    private var nextIndex = 0
    private var buffer = Data()
    private var finishedID: UInt8?
    private var droppedID: UInt8?

    public init() {}

    public func reset() {
        currentKind = nil
        buffer.removeAll()
        finishedID = nil
        droppedID = nil
    }

    private func dropCurrent() {
        if currentKind != nil {
            droppedID = currentID
        }
        currentKind = nil
        buffer.removeAll()
    }

    /// Feed one app message from the watch. Returns the completed
    /// logical payload when the last chunk of a message arrives,
    /// and nil while a message is still arriving, has been dropped,
    /// or was not a C1 chunk at all (the channel carries other
    /// apps' messages, and those are not ours to judge).
    public func feed(_ chunk: Data) -> Completed? {
        let bytes = [UInt8](Data(chunk))
        guard bytes.count >= Chunker.headerLength,
              bytes.count <= Chunker.maxChunkLength,
              bytes[0] == 0x43, bytes[1] == 0x31,
              let kind = ChunkKind(rawValue: bytes[2]) else {
            return nil
        }
        let id = bytes[3]
        let index = Int(bytes[4])
        let total = Int(bytes[5])
        let payload = Data(bytes[Chunker.headerLength...])
        guard total >= 1, index < total,
              total * Chunker.maxPayloadLength >= payload.count,
              total <= (Chunker.maxLogicalLength + Chunker.maxPayloadLength - 1)
                / Chunker.maxPayloadLength else {
            return nil
        }
        // Every chunk but the last is full, or the sender is not
        // chunking the way the protocol says and the pieces cannot
        // be trusted to join up.
        if index + 1 < total && payload.count != Chunker.maxPayloadLength {
            return nil
        }

        if finishedID == id || droppedID == id {
            if currentKind != nil && currentID == id {
                currentKind = nil
                buffer.removeAll()
            }
            return nil
        }

        if currentKind != nil {
            if id != currentID || kind != currentKind || total != currentTotal {
                // Another message has started. The one in hand will
                // never finish in order now; a first chunk may
                // start its own message below.
                dropCurrent()
                if index != 0 {
                    droppedID = id
                    return nil
                }
            } else if index != nextIndex {
                dropCurrent()
                return nil
            }
        } else if index != 0 {
            // The start was missed; the rest is of no use.
            droppedID = id
            return nil
        }

        guard buffer.count + payload.count <= Chunker.maxLogicalLength else {
            dropCurrent()
            droppedID = id
            return nil
        }
        buffer.append(payload)

        if index + 1 == total {
            let completed = Completed(kind: kind, id: id, payload: buffer)
            currentKind = nil
            buffer.removeAll()
            finishedID = id
            return completed
        }
        currentKind = kind
        currentID = id
        currentTotal = total
        nextIndex = index + 1
        return nil
    }
}

// MARK: - Text for the watch font

/// The watch font has ASCII and Cyrillic letters. The phone folds
/// smart punctuation to ASCII and drops what the font cannot draw,
/// so the watch never has to guess. Attachments become words
/// (`[photo]`, `[voice message]`) before this point, in the shell.
public enum WatchText {
    public static let maxNameBytes = 48
    public static let maxPreviewBytes = 80
    public static let maxBodyBytes = 600

    /// Fold to the watch font and cut to a byte budget, as
    /// `sanitize` in the Rust crate does: whitespace runs become
    /// one space, neither end is a space, and a character that
    /// does not fit whole is left out with everything after it,
    /// rather than split.
    public static func sanitize(_ text: String, maxBytes: Int) -> String {
        guard maxBytes > 0 else { return "" }
        var out = String()
        var used = 0
        var pendingSpace = false
        for scalar in text.unicodeScalars {
            if CharacterSet.whitespacesAndNewlines.contains(scalar) {
                pendingSpace = used > 0
                continue
            }
            guard let piece = fold(scalar) else { continue }
            let width = piece.utf8.count + (pendingSpace ? 1 : 0)
            if used + width > maxBytes { break }
            if pendingSpace {
                out.append(" ")
                used += 1
                pendingSpace = false
            }
            out += piece
            used += piece.utf8.count
        }
        return out
    }

    public static func fold(_ text: String) -> String {
        sanitize(text, maxBytes: Int.max / 2)
    }

    /// Cut text that is already fit for the watch to a byte budget,
    /// on a character boundary, as `cut_to_budget` in the Rust
    /// crate does.
    public static func truncate(_ text: String, maxBytes: Int) -> String {
        guard maxBytes > 0 else { return "" }
        guard text.utf8.count > maxBytes else { return text }
        var out = String()
        var used = 0
        for character in text {
            let width = String(character).utf8.count
            if used + width > maxBytes { break }
            out.append(character)
            used += width
        }
        return out
    }

    /// One character as the watch draws it, or nil to drop it.
    /// This is `fold` in crates/caelum-watch/src/sanitize.rs.
    private static func fold(_ scalar: Unicode.Scalar) -> String? {
        switch scalar.value {
        case 0x20...0x7E:
            return String(Character(scalar))
        case 0x0401, 0x0451, 0x0410...0x044F:
            // Cyrillic letters, which the font has.
            return String(Character(scalar))
        case 0x2018, 0x2019, 0x201A, 0x201B, 0x2032, 0x02BC:
            return "'"
        case 0x201C, 0x201D, 0x201E, 0x00AB, 0x00BB, 0x2033:
            return "\""
        case 0x2010...0x2015, 0x2212:
            return "-"
        case 0x2026:
            return "..."
        case 0x2022:
            return "*"
        case 0x00B7:
            return "."
        case 0xFF01...0xFF5E:
            // Full-width ASCII, as ASCII.
            return Unicode.Scalar(scalar.value - 0xFEE0).map { String(Character($0)) }
        // Accented Latin letters, without their accents. A name
        // keeps its shape, which dropping the letter would not.
        case 0x00E0...0x00E5, 0x0101, 0x0103, 0x0105: return "a"
        case 0x00C0...0x00C5, 0x0100, 0x0102, 0x0104: return "A"
        case 0x00E6: return "ae"
        case 0x00C6: return "AE"
        case 0x00E7, 0x0107, 0x0109, 0x010B, 0x010D: return "c"
        case 0x00C7, 0x0106, 0x0108, 0x010A, 0x010C: return "C"
        case 0x010F, 0x0111, 0x00F0: return "d"
        case 0x010E, 0x0110, 0x00D0: return "D"
        case 0x00E8...0x00EB, 0x0113, 0x0115, 0x0117, 0x0119, 0x011B: return "e"
        case 0x00C8...0x00CB, 0x0112, 0x0114, 0x0116, 0x0118, 0x011A: return "E"
        case 0x011D, 0x011F, 0x0121, 0x0123: return "g"
        case 0x011C, 0x011E, 0x0120, 0x0122: return "G"
        case 0x0125, 0x0127: return "h"
        case 0x0124, 0x0126: return "H"
        case 0x00EC...0x00EF, 0x0129, 0x012B, 0x012D, 0x012F, 0x0131: return "i"
        case 0x00CC...0x00CF, 0x0128, 0x012A, 0x012C, 0x012E, 0x0130: return "I"
        case 0x0135: return "j"
        case 0x0134: return "J"
        case 0x0137: return "k"
        case 0x0136: return "K"
        case 0x013A, 0x013C, 0x013E, 0x0140, 0x0142: return "l"
        case 0x0139, 0x013B, 0x013D, 0x013F, 0x0141: return "L"
        case 0x00F1, 0x0144, 0x0146, 0x0148: return "n"
        case 0x00D1, 0x0143, 0x0145, 0x0147: return "N"
        case 0x00F2...0x00F6, 0x00F8, 0x014D, 0x014F, 0x0151: return "o"
        case 0x00D2...0x00D6, 0x00D8, 0x014C, 0x014E, 0x0150: return "O"
        case 0x0153: return "oe"
        case 0x0152: return "OE"
        case 0x0155, 0x0157, 0x0159: return "r"
        case 0x0154, 0x0156, 0x0158: return "R"
        case 0x015B, 0x015D, 0x015F, 0x0161, 0x0219: return "s"
        case 0x015A, 0x015C, 0x015E, 0x0160, 0x0218: return "S"
        case 0x00DF: return "ss"
        case 0x1E9E: return "SS"
        case 0x0163, 0x0165, 0x0167, 0x021B: return "t"
        case 0x0162, 0x0164, 0x0166, 0x021A: return "T"
        case 0x00FE: return "th"
        case 0x00DE: return "TH"
        case 0x00F9...0x00FC, 0x0169, 0x016B, 0x016D, 0x016F, 0x0171, 0x0173: return "u"
        case 0x00D9...0x00DC, 0x0168, 0x016A, 0x016C, 0x016E, 0x0170, 0x0172: return "U"
        case 0x0175: return "w"
        case 0x0174: return "W"
        case 0x00FD, 0x00FF, 0x0177: return "y"
        case 0x00DD, 0x0176, 0x0178: return "Y"
        case 0x017A, 0x017C, 0x017E: return "z"
        case 0x0179, 0x017B, 0x017D: return "Z"
        default:
            // Emoji, other scripts, combining marks whose letter
            // has already been written, control characters.
            return nil
        }
    }
}

// MARK: - Snapshots the shell supplies

public enum ConversationKindWatch: String, Sendable {
    case direct = "d"
    case group = "g"
}

/// One row of the conversation list. The handle is a small number
/// the phone assigns for the session, never a room id or address.
public struct ConversationSummary: Equatable, Sendable {
    public var handle: Int
    public var name: String
    public var preview: String
    public var unread: Int
    public var mentions: Int
    public var kind: ConversationKindWatch
    public var encrypted: Bool

    public init(handle: Int, name: String, preview: String, unread: Int,
                mentions: Int, kind: ConversationKindWatch, encrypted: Bool) {
        self.handle = handle
        self.name = name
        self.preview = preview
        self.unread = unread
        self.mentions = mentions
        self.kind = kind
        self.encrypted = encrypted
    }
}

public struct ThreadMessageWatch: Equatable, Sendable {
    /// Names this message within the snapshot, so a tapback can
    /// find it. Session-local, like the conversation handle.
    public var handle: Int
    public var own: Bool
    public var senderName: String
    public var body: String
    /// `HH:MM`, in the phone's time zone.
    public var time: String
    /// `sending`, `sent`, `delivered`, `read`, `failed`, or empty.
    public var state: String
    /// A short text such as `love x2`, or empty.
    public var reactions: String

    public init(handle: Int, own: Bool, senderName: String, body: String,
                time: String, state: String, reactions: String = "") {
        self.handle = handle
        self.own = own
        self.senderName = senderName
        self.body = body
        self.time = time
        self.state = state
        self.reactions = reactions
    }
}

public struct ThreadSnapshot: Equatable, Sendable {
    public var conversationHandle: Int
    public var name: String
    /// Oldest first, at most the last 30.
    public var messages: [ThreadMessageWatch]

    public init(conversationHandle: Int, name: String, messages: [ThreadMessageWatch]) {
        self.conversationHandle = conversationHandle
        self.name = name
        self.messages = messages
    }
}

public struct NewMessageAlert: Equatable, Sendable {
    public var conversationHandle: Int
    public var conversationName: String
    public var senderName: String
    public var body: String

    public init(conversationHandle: Int, conversationName: String,
                senderName: String, body: String) {
        self.conversationHandle = conversationHandle
        self.conversationName = conversationName
        self.senderName = senderName
        self.body = body
    }
}

/// The tapback reactions, by the name the watch sends. The shell
/// maps each to the emoji it sends as a reaction in the chat.
public enum Tapback: String, CaseIterable, Sendable {
    case love
    case like
    case dislike
    case laugh
    case emphasise
    case question

    /// The emoji the phone sends as the reaction, matching
    /// `TAPBACKS` in the Rust crate. The names are the protocol's,
    /// so they do not change with the emoji a platform prefers.
    public var emoji: String {
        switch self {
        case .love: return "\u{2764}\u{FE0F}"
        case .like: return "\u{1F44D}"
        case .dislike: return "\u{1F44E}"
        case .laugh: return "\u{1F602}"
        case .emphasise: return "\u{203C}\u{FE0F}"
        case .question: return "\u{2753}"
        }
    }
}

/// The quick replies the watch offers, matching the Rust crate.
public let watchQuickReplies: [String] = [
    "OK", "Yes", "No", "Thanks!", "Sounds good", "On my way",
    "Call you later", "Haha"
]

public enum DictationState: String, Sendable {
    case listening
    case draft
    case error
    case done
}

// MARK: - Watch to phone

/// A command from the watch, decoded. Plain messages (hello and
/// pairing) and encrypted ones decode the same way once opened.
public enum WatchCommand: Equatable {
    case hello(flavour: WatchFlavour, version: String, keyID: String)
    case pairingRequest(flavour: WatchFlavour, watchPublicKey: Data)
    case pairingConfirmed(flavour: WatchFlavour, confirmed: Bool)
    case list
    case openThread(handle: Int)
    case loadOlder(handle: Int)
    case closeThread
    case reply(handle: Int, text: String)
    case markRead(handle: Int)
    case reaction(handle: Int, messageHandle: Int, tapback: Tapback)
    case dictate(handle: Int)
    case stopDictation
    case unknown(type: UInt8)

    public static func decode(_ message: LogicalMessage) throws -> WatchCommand {
        var reader = message.reader()
        switch message.typeCharacter {
        case "h":
            let flavour = try flavourField(&reader)
            return .hello(flavour: flavour, version: try reader.nextString(),
                          keyID: try reader.nextString())
        case "p":
            let flavour = try flavourField(&reader)
            return .pairingRequest(flavour: flavour, watchPublicKey: try reader.nextData())
        case "c":
            let flavour = try flavourField(&reader)
            return .pairingConfirmed(flavour: flavour, confirmed: try reader.nextFlag())
        case "l":
            return .list
        case "t":
            return .openThread(handle: try reader.nextInt())
        case "o":
            return .loadOlder(handle: try reader.nextInt())
        case "x":
            return .closeThread
        case "r":
            let handle = try reader.nextInt()
            return .reply(handle: handle, text: try reader.nextString())
        case "k":
            return .markRead(handle: try reader.nextInt())
        case "a":
            let handle = try reader.nextInt()
            let messageHandle = try reader.nextInt()
            let name = try reader.nextString()
            guard let tapback = Tapback(rawValue: name) else {
                throw WatchProtocolError.badFieldValue("not a tapback: \(name)")
            }
            return .reaction(handle: handle, messageHandle: messageHandle, tapback: tapback)
        case "d":
            return .dictate(handle: try reader.nextInt())
        case "s":
            return .stopDictation
        default:
            return .unknown(type: message.type)
        }
    }

    private static func flavourField(_ reader: inout FieldReader) throws -> WatchFlavour {
        let name = try reader.nextString()
        guard let flavour = WatchFlavour(rawValue: name) else {
            throw WatchProtocolError.badFieldValue("not a flavour: \(name)")
        }
        return flavour
    }
}

// MARK: - Phone to watch

/// A message from the phone, ready to chunk. Hello and pairing
/// messages go plain; everything else goes through the encrypted
/// session. The view model decides which, by type.
public enum PhoneMessage {
    case hello(flavour: WatchFlavour, appName: String, accountLabel: String,
               salt: Data, paired: Bool)
    case pairing(flavour: WatchFlavour, phonePublicKey: Data, code: String)
    case pairingResult(flavour: WatchFlavour, kept: Bool)
    case conversationList([ConversationSummary])
    case thread(ThreadSnapshot)
    /// With previews off the body field is sent empty: the watch
    /// vibrates and counts it unread, but the text waits until the
    /// thread is opened there.
    case newMessage(NewMessageAlert, previewsEnabled: Bool)
    case dictation(state: DictationState, text: String)
    case status(String)
    case error(String)

    public var isPlain: Bool {
        switch self {
        case .hello, .pairing, .pairingResult: return true
        default: return false
        }
    }

    /// How many bytes a thread snapshot encodes to, type byte,
    /// fields and their lengths included, after sanitising. Only
    /// used to trim the snapshot to fit the longest logical
    /// message, with the sealed overhead left as headroom by the
    /// caller.
    private static func threadByteCount(
        _ snapshot: ThreadSnapshot, _ messages: [ThreadMessageWatch]
    ) -> Int {
        func field(_ text: String) -> Int { 2 + text.utf8.count }
        var count = 1 + field(String(snapshot.conversationHandle))
            + field(WatchText.sanitize(
                snapshot.name, maxBytes: WatchText.maxNameBytes))
        for message in messages {
            count += field(String(message.handle)) + field("1")
                + field(WatchText.sanitize(
                    message.senderName, maxBytes: WatchText.maxNameBytes))
                + field(WatchText.sanitize(
                    message.body, maxBytes: WatchText.maxBodyBytes))
                + field(message.time) + field(message.state)
                + field(WatchText.sanitize(
                    message.reactions, maxBytes: WatchText.maxPreviewBytes))
        }
        return count
    }

    public func logicalMessage() throws -> LogicalMessage {
        var fields: [Data] = []
        func add(_ string: String) { fields.append(Data(string.utf8)) }
        func add(_ data: Data) { fields.append(data) }
        func add(flag: Bool) { add(flag ? "1" : "0") }

        switch self {
        case let .hello(flavour, appName, accountLabel, salt, paired):
            add(flavour.rawValue)
            add(WatchText.sanitize(appName, maxBytes: WatchText.maxNameBytes))
            add(WatchText.sanitize(accountLabel, maxBytes: WatchText.maxNameBytes))
            add(salt)
            add(flag: paired)
            return LogicalMessage(type: "H", fields: fields)
        case let .pairing(flavour, phonePublicKey, code):
            add(flavour.rawValue)
            add(phonePublicKey)
            add(code)
            return LogicalMessage(type: "P", fields: fields)
        case let .pairingResult(flavour, kept):
            add(flavour.rawValue)
            add(flag: kept)
            return LogicalMessage(type: "C", fields: fields)
        case let .conversationList(conversations):
            for conversation in conversations.prefix(30) {
                add(String(conversation.handle))
                add(WatchText.sanitize(conversation.name, maxBytes: WatchText.maxNameBytes))
                add(WatchText.sanitize(conversation.preview, maxBytes: WatchText.maxPreviewBytes))
                add(String(max(0, conversation.unread)))
                add(String(max(0, conversation.mentions)))
                add(conversation.kind.rawValue)
                add(flag: conversation.encrypted)
            }
            return LogicalMessage(type: "L", fields: fields)
        case let .thread(snapshot):
            // At most the last 30 messages, and fewer when their
            // bodies would take the snapshot past the longest
            // logical message the watch accepts: oldest go first,
            // so what is shown is always the newest end.
            var messages = Array(snapshot.messages.suffix(30))
            while messages.count > 1
                && Self.threadByteCount(snapshot, messages) > Chunker.maxLogicalLength - 20 {
                messages.removeFirst()
            }
            add(String(snapshot.conversationHandle))
            add(WatchText.sanitize(snapshot.name, maxBytes: WatchText.maxNameBytes))
            for message in messages {
                add(String(message.handle))
                add(flag: message.own)
                add(WatchText.sanitize(message.senderName, maxBytes: WatchText.maxNameBytes))
                add(WatchText.sanitize(message.body, maxBytes: WatchText.maxBodyBytes))
                add(message.time)
                add(message.state)
                add(WatchText.sanitize(message.reactions, maxBytes: WatchText.maxPreviewBytes))
            }
            return LogicalMessage(type: "T", fields: fields)
        case let .newMessage(alert, previewsEnabled):
            add(String(alert.conversationHandle))
            add(WatchText.sanitize(alert.conversationName, maxBytes: WatchText.maxNameBytes))
            add(WatchText.sanitize(alert.senderName, maxBytes: WatchText.maxNameBytes))
            add(previewsEnabled
                ? WatchText.sanitize(alert.body, maxBytes: WatchText.maxBodyBytes)
                : "")
            return LogicalMessage(type: "N", fields: fields)
        case let .dictation(state, text):
            add(state.rawValue)
            add(WatchText.sanitize(text, maxBytes: WatchText.maxBodyBytes))
            return LogicalMessage(type: "D", fields: fields)
        case let .status(text):
            add(WatchText.sanitize(text, maxBytes: WatchText.maxPreviewBytes))
            return LogicalMessage(type: "S", fields: fields)
        case let .error(text):
            add(WatchText.sanitize(text, maxBytes: WatchText.maxPreviewBytes))
            return LogicalMessage(type: "E", fields: fields)
        }
    }
}
