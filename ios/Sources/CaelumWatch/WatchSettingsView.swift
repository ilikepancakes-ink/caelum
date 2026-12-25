import Combine
import Foundation
import SwiftUI

/// What the future iOS shell implements so the companion can work.
/// The shell stays the chat client: it supplies snapshots named by
/// session handles it assigns, and receives the watch's commands.
/// It never hands over a room id, an address, a token or a protocol
/// key; handles are all the watch ever sees.
///
/// Methods are called on the main queue and should answer from
/// state the shell already holds, not wait on the network. A
/// snapshot that needs loading can be sent later with
/// `WatchSettingsViewModel.refreshConversationList()` or
/// `refreshOpenThread()`.
@MainActor
public protocol WatchShellDelegate: AnyObject {
    /// Which app this shell is. Only the matching flavour on the
    /// watch is answered, so Anemo and Vireo can both have the
    /// watch connected in their settings at once.
    var watchFlavour: WatchFlavour { get }
    /// The user's own name or id, shown on the watch's first screen.
    var watchAccountLabel: String { get }
    /// The app name shown beside it. Defaults to the flavour name.
    var watchAppName: String { get }

    /// The conversation list, most recent first, at most 30.
    /// Previews here are the list's last-message lines; the
    /// previews setting governs new-message alerts, and a shell
    /// that wants the list itself blank can return empty previews
    /// when `WatchSettingsViewModel.previewsEnabled` is off.
    func watchConversationList() -> [ConversationSummary]
    /// The last messages of a thread the watch opened, or nil if
    /// the handle is no longer known.
    func watchThread(handle: Int) -> ThreadSnapshot?
    /// A snapshot including older messages, after loading them, or
    /// nil if there are no older messages to show.
    func watchOlderThread(handle: Int) -> ThreadSnapshot?

    /// Send a reply the user confirmed on the watch. Return false
    /// if it could not be sent, and the watch is told so.
    func watchDidReceiveReply(handle: Int, text: String) -> Bool
    func watchDidMarkRead(handle: Int) -> Bool
    func watchDidReact(handle: Int, messageHandle: Int, tapback: Tapback) -> Bool
    /// The watch asked to dictate a reply. The companion runs
    /// dictation itself and returns the draft to the watch; return
    /// false to refuse, for example while a call is going on.
    func watchDidRequestDictation(handle: Int) -> Bool
}

extension WatchShellDelegate {
    public var watchAppName: String { watchFlavour.displayName }
    public func watchDidRequestDictation(handle: Int) -> Bool { true }
}

/// Drives the settings section and, behind it, the whole companion:
/// the Bluetooth link, pairing, the encrypted session, snapshots
/// out and commands in. The shell creates one at launch (so a
/// background Bluetooth wake finds it ready), keeps it, and calls
/// `notifyNewMessage` as messages arrive.
@MainActor
public final class WatchSettingsViewModel: ObservableObject {
    @Published public private(set) var linkState: WatchLinkState = .idle
    @Published public private(set) var discovered: [DiscoveredWatch] = []
    @Published public private(set) var isPaired = false
    @Published public private(set) var watchName: String?
    /// The six-digit code to compare with the watch, while pairing.
    @Published public private(set) var pairingCode: String?
    /// Pairing is open because the user connected a watch in
    /// settings. The watch's pairing request is only answered
    /// while this is true.
    @Published public private(set) var pairingOpen = false
    @Published public private(set) var previewsEnabled = false
    /// A short line for the settings view when something needs
    /// saying. Never message text.
    @Published public private(set) var statusMessage: String?

    public let flavour: WatchFlavour
    private weak var shell: WatchShellDelegate?
    private let store: KeychainStore
    private let link: WatchLink
    private let dictation: WatchDictation
    private var cancellables: Set<AnyCancellable> = []

    private var preferences: WatchPreferences
    private let reassembler = ChunkReassembler()
    private var session: WatchSession?
    private var outgoingID: UInt8 = 0
    private var openThreadHandle: Int?
    private var pendingPairing: PairingKeyPair.Derived?
    private var phoneConfirmedPairing = false
    private var watchConfirmedPairing = false
    private var pairingWindowWork: DispatchWorkItem?
    private var dictationHandle: Int?
    private var lastPartialSent = Date.distantPast

    public init(flavour: WatchFlavour, shell: WatchShellDelegate,
                store: KeychainStore = KeychainStore(),
                dictation: WatchDictation = WatchDictation()) {
        self.flavour = flavour
        self.shell = shell
        self.store = store
        self.dictation = dictation
        self.link = WatchLink(cachedChannelKey: store.loadChannelKey())
        self.preferences = store.loadPreferences()
        self.previewsEnabled = preferences.previewsEnabled
        self.watchName = preferences.watchName
        self.isPaired = store.isPaired(flavour: flavour)

        // The sinks hop to the main actor explicitly. App messages
        // keep their order because the tasks are created in order
        // on the main queue and run in that order.
        link.state
            .receive(on: DispatchQueue.main)
            .sink { [weak self] state in
                Task { @MainActor in self?.linkState = state }
            }
            .store(in: &cancellables)
        link.discovered
            .receive(on: DispatchQueue.main)
            .sink { [weak self] watches in
                Task { @MainActor in self?.discovered = watches }
            }
            .store(in: &cancellables)
        link.appMessages
            .receive(on: DispatchQueue.main)
            .sink { [weak self] chunk in
                Task { @MainActor in self?.handleAppChunk(chunk) }
            }
            .store(in: &cancellables)
        let store = self.store
        link.channelKeyObtained
            .sink { key in
                try? store.saveChannelKey(key)
            }
            .store(in: &cancellables)
        link.noAppRunning
            .receive(on: DispatchQueue.main)
            .sink { [weak self] in
                Task { @MainActor in
                    self?.statusMessage =
                        "Connected. Open Messages on the watch to use it."
                }
            }
            .store(in: &cancellables)

        if let identifier = preferences.peripheralIdentifier {
            link.connectKnown(identifier: identifier, name: preferences.watchName)
        }
    }

    // MARK: Settings actions

    public func startScanning() {
        statusMessage = nil
        link.startScanning()
    }

    public func stopScanning() {
        link.stopScanning()
    }

    /// Connect to a watch from the scan list. Doing this in
    /// settings is what opens pairing: for the next few minutes,
    /// and only then, a pairing request from the watch is answered.
    public func connect(to watch: DiscoveredWatch) {
        preferences.peripheralIdentifier = watch.id
        preferences.watchName = watch.name
        watchName = watch.name
        store.savePreferences(preferences)
        openPairingWindow()
        link.connect(to: watch)
    }

    public func reconnect() {
        guard let identifier = preferences.peripheralIdentifier else { return }
        openPairingWindow()
        link.connectKnown(identifier: identifier, name: preferences.watchName)
    }

    public func disconnect() {
        closePairingWindow()
        session = nil
        link.disconnect()
    }

    /// Forget the watch: delete the long-term key and the chosen
    /// device. The watch keeps its half until it is forgotten
    /// there too, but without this phone's key it cannot be read.
    public func forgetWatch() {
        closePairingWindow()
        pendingPairing = nil
        pairingCode = nil
        session = nil
        openThreadHandle = nil
        store.forget(flavour: flavour)
        preferences = WatchPreferences()
        previewsEnabled = false
        watchName = nil
        isPaired = false
        link.disconnect()
    }

    public func setPreviewsEnabled(_ enabled: Bool) {
        previewsEnabled = enabled
        preferences.previewsEnabled = enabled
        store.savePreferences(preferences)
    }

    /// The user compared the code on the phone and the watch and
    /// they match. The pairing is kept once the watch confirms
    /// too; either side refusing ends it.
    public func confirmPairingCodesMatch() {
        phoneConfirmedPairing = true
        completePairingIfBothConfirmed()
    }

    public func rejectPairing() {
        guard pendingPairing != nil else { return }
        send(.pairingResult(flavour: flavour, kept: false))
        pendingPairing = nil
        pairingCode = nil
        closePairingWindow()
        statusMessage = "Pairing was refused. Connect the watch to try again."
    }

    // MARK: What the shell pushes

    /// A new message arrived. With previews off the watch still
    /// vibrates and counts it unread, but the body is not sent.
    public func notifyNewMessage(_ alert: NewMessageAlert) {
        send(.newMessage(alert, previewsEnabled: previewsEnabled))
        refreshConversationList()
        if openThreadHandle == alert.conversationHandle {
            refreshOpenThread()
        }
    }

    public func refreshConversationList() {
        guard session != nil, let shell else { return }
        send(.conversationList(shell.watchConversationList()))
    }

    public func refreshOpenThread() {
        guard session != nil, let shell, let handle = openThreadHandle,
              let snapshot = shell.watchThread(handle: handle) else { return }
        send(.thread(snapshot))
    }

    // MARK: Pairing window

    private func openPairingWindow() {
        pairingOpen = true
        pairingWindowWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            Task { @MainActor in self?.pairingOpen = false }
        }
        pairingWindowWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 180, execute: work)
    }

    private func closePairingWindow() {
        pairingOpen = false
        pairingWindowWork?.cancel()
        pairingWindowWork = nil
    }

    private func completePairingIfBothConfirmed() {
        guard let pendingPairing, phoneConfirmedPairing,
              watchConfirmedPairing else { return }
        do {
            try store.saveLongTermKey(pendingPairing.longTermKey, flavour: flavour)
        } catch {
            send(.pairingResult(flavour: flavour, kept: false))
            statusMessage = "The pairing could not be saved on the phone."
            self.pendingPairing = nil
            pairingCode = nil
            closePairingWindow()
            return
        }
        isPaired = true
        self.pendingPairing = nil
        pairingCode = nil
        closePairingWindow()
        statusMessage = nil
        send(.pairingResult(flavour: flavour, kept: true))
        // The watch now says hello again with its key id, and the
        // encrypted session starts from there.
    }

    // MARK: Incoming C1

    private func handleAppChunk(_ chunk: Data) {
        guard let completed = reassembler.feed(chunk) else { return }
        switch completed.kind {
        case .plain:
            guard let message = try? LogicalMessage.decode(completed.payload),
                  let command = try? WatchCommand.decode(message) else { return }
            handlePlain(command)
        case .encrypted:
            guard let session,
                  let message = try? session.openMessage(completed.payload),
                  let command = try? WatchCommand.decode(message) else {
                // No session, a replay, or a message that does not
                // open: all are dropped without a reply, so a
                // stranger in range learns nothing from probing.
                return
            }
            handleEncrypted(command)
        }
    }

    private func handlePlain(_ command: WatchCommand) {
        switch command {
        case let .hello(flavour, _, keyID):
            guard flavour == self.flavour else { return }
            handleHello(keyID: keyID)
        case let .pairingRequest(flavour, watchPublicKey):
            guard flavour == self.flavour, pairingOpen else { return }
            let keyPair = PairingKeyPair()
            guard let derived = try? keyPair.derive(
                flavour: flavour, peerPublicKey: watchPublicKey, role: .phone)
            else { return }
            pendingPairing = derived
            phoneConfirmedPairing = false
            watchConfirmedPairing = false
            pairingCode = derived.code
            send(.pairing(flavour: flavour, phonePublicKey: keyPair.publicKey,
                          code: derived.code))
        case let .pairingConfirmed(flavour, confirmed):
            guard flavour == self.flavour, pendingPairing != nil else { return }
            if confirmed {
                watchConfirmedPairing = true
                completePairingIfBothConfirmed()
            } else {
                rejectPairing()
            }
        default:
            // Everything else must arrive encrypted. A plain reply
            // or mark-read is not acted on, whoever sent it.
            return
        }
    }

    private func handleHello(keyID: String) {
        let salt = WatchCrypto.randomSalt()
        let longTermKey = store.loadLongTermKey(flavour: flavour)
        let paired = longTermKey.map {
            !keyID.isEmpty && WatchCrypto.keyID(longTermKey: $0) == keyID
        } ?? false
        // A new hello is a new session: fresh salt, counters and
        // chunk ids from the start, on both sides.
        reassembler.reset()
        outgoingID = 0
        openThreadHandle = nil
        if paired, let longTermKey {
            session = try? WatchSession(
                longTermKey: longTermKey, salt: salt, role: .phone)
        } else {
            session = nil
        }
        send(.hello(flavour: flavour, appName: shell?.watchAppName ?? flavour.displayName,
                    accountLabel: shell?.watchAccountLabel ?? "",
                    salt: salt, paired: paired))
        if paired {
            statusMessage = nil
            refreshConversationList()
        } else if pairingOpen {
            statusMessage =
                "Open Messages on the watch and choose \(flavour.displayName) to pair."
        }
    }

    private func handleEncrypted(_ command: WatchCommand) {
        guard let shell else { return }
        switch command {
        case .list:
            refreshConversationList()
        case let .openThread(handle):
            openThreadHandle = handle
            if let snapshot = shell.watchThread(handle: handle) {
                send(.thread(snapshot))
            } else {
                send(.error("That conversation is no longer on the phone"))
            }
        case let .loadOlder(handle):
            if let snapshot = shell.watchOlderThread(handle: handle) {
                send(.thread(snapshot))
            } else {
                send(.status("No older messages"), droppable: true)
            }
        case .closeThread:
            openThreadHandle = nil
        case let .reply(handle, text):
            if shell.watchDidReceiveReply(handle: handle, text: text) {
                send(.status("Sent"), droppable: true)
                refreshConversationList()
                if openThreadHandle == handle { refreshOpenThread() }
            } else {
                send(.error("That reply could not be sent"))
            }
        case let .markRead(handle):
            if shell.watchDidMarkRead(handle: handle) {
                refreshConversationList()
            }
        case let .reaction(handle, messageHandle, tapback):
            if shell.watchDidReact(handle: handle, messageHandle: messageHandle,
                                   tapback: tapback) {
                if openThreadHandle == handle { refreshOpenThread() }
            } else {
                send(.error("That reaction could not be sent"))
            }
        case let .dictate(handle):
            startDictation(handle: handle)
        case .stopDictation:
            dictation.stop()
        case .hello, .pairingRequest, .pairingConfirmed, .unknown:
            return
        }
    }

    // MARK: Dictation

    private func startDictation(handle: Int) {
        guard let shell, shell.watchDidRequestDictation(handle: handle) else {
            send(.dictation(state: .error, text: "Dictation is not available now"))
            return
        }
        dictationHandle = handle
        dictation.onEvent = { [weak self] event in
            Task { @MainActor [weak self] in
                guard let self else { return }
                switch event {
                case let .partial(text):
                    // Partials arrive faster than the watch queue
                    // drains; the draft only needs to look alive.
                    let now = Date()
                    guard now.timeIntervalSince(self.lastPartialSent) > 0.4 else { return }
                    self.lastPartialSent = now
                    self.send(.dictation(state: .draft, text: text), droppable: true)
                case let .final(text):
                    // A draft for the watch to send or discard, never
                    // sent by itself.
                    self.send(.dictation(state: .draft, text: text))
                    self.dictationHandle = nil
                case let .error(message):
                    self.send(.dictation(state: .error, text: message))
                    self.dictationHandle = nil
                }
            }
        }
        send(.dictation(state: .listening, text: ""), droppable: true)
        if dictation.isAuthorised {
            dictation.start()
        } else {
            dictation.requestAuthorisation { [weak self] granted in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    if granted {
                        self.dictation.start()
                    } else {
                        self.send(.dictation(
                            state: .error,
                            text: "Dictation permission is off on the phone"))
                    }
                }
            }
        }
    }

    // MARK: Outgoing C1

    private func send(_ message: PhoneMessage, droppable: Bool = false) {
        guard let logical = try? message.logicalMessage(),
              let plain = try? logical.encoded() else { return }
        let kind: ChunkKind
        let payload: Data
        if message.isPlain {
            kind = .plain
            payload = plain
        } else {
            guard let session, let sealed = try? session.seal(plain) else { return }
            kind = .encrypted
            payload = sealed
        }
        guard let chunks = try? Chunker.chunk(
            kind: kind, id: outgoingID, payload: payload) else { return }
        outgoingID &+= 1
        for chunk in chunks {
            link.sendAppMessage(chunk, droppable: droppable)
        }
    }
}

// MARK: - Settings view

/// The Watch section for account settings. The shell puts
/// `WatchSettingsSection` in its settings form, or shows
/// `WatchSettingsView` as a page of its own.
public struct WatchSettingsView: View {
    @ObservedObject private var model: WatchSettingsViewModel

    public init(model: WatchSettingsViewModel) {
        self.model = model
    }

    public var body: some View {
        Form {
            WatchSettingsSection(model: model)
        }
        .navigationTitle("Watch")
    }
}

public struct WatchSettingsSection: View {
    @ObservedObject private var model: WatchSettingsViewModel
    @State private var confirmingForget = false

    public init(model: WatchSettingsViewModel) {
        self.model = model
    }

    public var body: some View {
        Section {
            HStack {
                Text("CMF watch")
                Spacer()
                Text(model.linkState.displayText)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.trailing)
            }
            if let statusMessage = model.statusMessage {
                Text(statusMessage)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }

            if let code = model.pairingCode {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Check this code matches the one on the watch:")
                    Text(code)
                        .font(.system(.largeTitle, design: .monospaced))
                        .accessibilityLabel(
                            "Pairing code "
                                + code.map { String($0) }.joined(separator: " "))
                    HStack {
                        Button("Codes match") { model.confirmPairingCodesMatch() }
                        Spacer()
                        Button("They do not", role: .destructive) {
                            model.rejectPairing()
                        }
                    }
                }
            } else if model.pairingOpen && !model.isPaired {
                Text("Pairing is open. Open Messages on the watch and "
                    + "choose \(model.flavour.displayName).")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }

            if model.linkState == .scanning {
                if model.discovered.isEmpty {
                    Text("Looking for a watch nearby")
                        .foregroundStyle(.secondary)
                }
                ForEach(model.discovered) { watch in
                    Button {
                        model.connect(to: watch)
                    } label: {
                        HStack {
                            Text(watch.name)
                            Spacer()
                            Text("Connect")
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                Button("Stop scanning") { model.stopScanning() }
            } else if !model.linkState.isReady {
                Button("Connect a watch") { model.startScanning() }
                if model.watchName != nil {
                    Button("Reconnect to \(model.watchName ?? "watch")") {
                        model.reconnect()
                    }
                }
            }

            Toggle("Show message previews on the watch", isOn: Binding(
                get: { model.previewsEnabled },
                set: { model.setPreviewsEnabled($0) }
            ))

            if model.linkState.isReady {
                Button("Disconnect") { model.disconnect() }
            }
            if model.isPaired || model.watchName != nil {
                Button("Forget watch", role: .destructive) {
                    confirmingForget = true
                }
            }
        } header: {
            Text("Watch")
        } footer: {
            Text("Messages on the watch shows your conversations and lets "
                + "you reply by quick reply, reaction or dictation on the "
                + "phone. The watch link runs next to Nothing X. Previews "
                + "are off until you turn them on; without them a new "
                + "message still vibrates the watch, but its text waits "
                + "until you open the thread there.")
        }
        .confirmationDialog(
            "Forget this watch?",
            isPresented: $confirmingForget,
            titleVisibility: .visible
        ) {
            Button("Forget watch", role: .destructive) { model.forgetWatch() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The pairing key on this phone is deleted. You can pair "
                + "the watch again from here.")
        }
    }
}
