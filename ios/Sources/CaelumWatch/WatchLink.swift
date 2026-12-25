import Combine
import CoreBluetooth
import Foundation

/// The Bluetooth link to the watch, as a second GATT client next to
/// Nothing X, which is how FMC companions work: Nothing X keeps
/// doing its own things (notifications, health) and this link only
/// speaks channel K to the running Messages app.
///
/// State and messages are published with Combine. Publishers emit
/// on the link's own queue, except `state`, which emits on the main
/// queue because it drives the settings view; receive the others
/// on whichever queue suits the subscriber.
///
/// The shell must create this early in launch, with the
/// `bluetooth-central` background mode declared, so iOS can restore
/// the connection and wake the app for watch traffic. See the
/// README in this folder for the background limits.
public enum WatchLinkState: Equatable {
    case bluetoothOff
    case unauthorised
    case unsupported
    case idle
    case scanning
    case connecting(name: String)
    case connected(name: String)
    /// Connected, channel K open, and the watch has answered a
    /// ping. `runningSlot` is the app slot the watch reports.
    case ready(name: String, runningSlot: Int?)
    case disconnected(reason: String)

    /// Words for the settings view. No message text ever appears
    /// here.
    public var displayText: String {
        switch self {
        case .bluetoothOff: return "Bluetooth is off"
        case .unauthorised: return "Bluetooth permission is off for this app"
        case .unsupported: return "This device has no Bluetooth LE"
        case .idle: return "No watch connected"
        case .scanning: return "Looking for a watch"
        case let .connecting(name): return "Connecting to \(name)"
        case let .connected(name): return "Connected to \(name), opening the watch channel"
        case let .ready(name, _): return "Connected to \(name)"
        case let .disconnected(reason): return reason
        }
    }

    public var isReady: Bool {
        if case .ready = self { return true }
        return false
    }
}

/// A watch seen while scanning, or remembered from before.
public struct DiscoveredWatch: Identifiable, Equatable {
    public let id: UUID
    public let name: String
    public let rssi: Int?

    public init(id: UUID, name: String, rssi: Int? = nil) {
        self.id = id
        self.name = name
        self.rssi = rssi
    }
}

public final class WatchLink: NSObject {
    // The characteristics channel K lives on. The command pair
    // carries encrypted frames; the shell pair answers AT commands,
    // of which this link only ever sends GETSECRET.
    static let commandWriteUUID = CBUUID(string: "FFF2")
    static let commandNotifyUUID = CBUUID(string: "FFF1")
    static let shellWriteUUID = CBUUID(string: "77D4FF01-2FE2-2334-0D35-9CCD078F529C")
    static let shellNotifyUUID = CBUUID(string: "77D4FF02-2FE2-2334-0D35-9CCD078F529C")

    public let state = CurrentValueSubject<WatchLinkState, Never>(.idle)
    /// C1 chunks from the watch app, one app message at a time.
    public let appMessages = PassthroughSubject<Data, Never>()
    public let discovered = CurrentValueSubject<[DiscoveredWatch], Never>([])
    /// The watch said no Messages app is running (ack status 7).
    /// Queued messages are dropped when this fires.
    public let noAppRunning = PassthroughSubject<Void, Never>()
    /// K was read from the shell, so the caller can cache it. Never
    /// log this value.
    public let channelKeyObtained = PassthroughSubject<Data, Never>()

    private let queue = DispatchQueue(label: "im.caelum.watch-link")
    private var central: CBCentralManager!
    private var peripheral: CBPeripheral?
    private var commandWrite: CBCharacteristic?
    private var commandNotify: CBCharacteristic?
    private var shellWrite: CBCharacteristic?
    private var shellNotify: CBCharacteristic?

    private var wantsConnection = false
    private var knownIdentifier: UUID?
    private var knownName: String?
    private var reconnectAttempt = 0
    private var reconnectWork: DispatchWorkItem?
    private var pingTimer: DispatchSourceTimer?

    private var channelKey: Data?
    private var cachedChannelKey: Data?
    private var awaitingSecret = false
    private var shellBuffer = Data()
    private var secretWork: DispatchWorkItem?
    private let reassembler = FrameReassembler()
    private var runningSlot: Int?
    private var channelSetupStarted = false
    private var linkReady = false

    // One MSG in flight at a time, awaiting its ack, as the watch's
    // queues are four deep and a snapshot is many chunks.
    private var sendQueue: [Data] = []
    private var awaitingAck = false
    private var ackDeadline = Date.distantPast
    private var ackRetryDelay: TimeInterval = 0.5
    private var ackWork: DispatchWorkItem?

    private var seenPeripherals: [UUID: CBPeripheral] = [:]
    private var seenWatches: [UUID: DiscoveredWatch] = [:]

    /// `cachedChannelKey` is a K read on an earlier connection, used
    /// only if the shell does not answer in time.
    public init(cachedChannelKey: Data? = nil) {
        self.cachedChannelKey = cachedChannelKey
        super.init()
        // The restore identifier is what lets iOS relaunch the app
        // in the background for watch traffic and hand the
        // connection back in willRestoreState.
        central = CBCentralManager(
            delegate: self, queue: queue,
            options: [CBCentralManagerOptionRestoreIdentifierKey: "im.caelum.watch-link"])
    }

    // MARK: What the shell asks for

    /// Look for watches nearby. iOS gives no list of bonded
    /// devices, so a first connection comes from a scan; after
    /// that, `connectKnown` finds the watch again by identifier.
    /// Scanning is unfiltered by service (the firmware's service
    /// layout is not something to guess at) and filtered by name
    /// instead, which also keeps other people's gadgets out of the
    /// settings list.
    public func startScanning() {
        queue.async { [weak self] in
            guard let self, self.central.state == .poweredOn else { return }
            self.seenWatches.removeAll()
            self.discovered.send([])
            self.publish(.scanning)
            self.central.scanForPeripherals(withServices: nil, options: nil)
        }
    }

    public func stopScanning() {
        queue.async { [weak self] in
            guard let self else { return }
            self.central.stopScan()
            if self.state.value == .scanning { self.publish(.idle) }
        }
    }

    public func connect(to watch: DiscoveredWatch) {
        queue.async { [weak self] in
            guard let self else { return }
            self.knownIdentifier = watch.id
            self.knownName = watch.name
            self.wantsConnection = true
            self.reconnectAttempt = 0
            self.central.stopScan()
            if let peripheral = self.seenPeripherals[watch.id] {
                self.beginConnect(peripheral)
            } else {
                self.connectKnownLocked()
            }
        }
    }

    /// Reconnect to the watch chosen earlier, without scanning.
    /// Safe to call at launch before Bluetooth is ready; the
    /// connection is made when the radio comes up.
    public func connectKnown(identifier: UUID, name: String?) {
        queue.async { [weak self] in
            guard let self else { return }
            self.knownIdentifier = identifier
            self.knownName = name
            self.wantsConnection = true
            self.connectKnownLocked()
        }
    }

    /// Disconnect and stop reconnecting. The pairing is not touched;
    /// forgetting the watch is the settings view's business.
    public func disconnect() {
        queue.async { [weak self] in
            guard let self else { return }
            self.wantsConnection = false
            self.reconnectWork?.cancel()
            self.teardownLocked()
            self.publish(.idle)
        }
    }

    /// Queue one C1 chunk for the watch app. Droppable chunks
    /// (status chatter) are shed first when the link is behind.
    public func sendAppMessage(_ chunk: Data, droppable: Bool = false) {
        queue.async { [weak self] in
            guard let self else { return }
            if droppable && (!self.linkReady || self.sendQueue.count > 2) {
                return
            }
            if self.sendQueue.count > 256 {
                // A thread snapshot is well under this. Past it,
                // something is stuck and older chunks are worthless.
                self.sendQueue.removeFirst(self.sendQueue.count - 256)
            }
            self.sendQueue.append(chunk)
            self.processSendQueueLocked()
        }
    }

    // MARK: Connection lifecycle (link queue)

    private func publish(_ newState: WatchLinkState) {
        DispatchQueue.main.async { [weak self] in
            self?.state.send(newState)
        }
    }

    private var displayName: String {
        knownName ?? peripheral?.name ?? "watch"
    }

    private func connectKnownLocked() {
        guard wantsConnection, central.state == .poweredOn,
              let knownIdentifier else { return }
        if let peripheral, peripheral.state == .connected
            || peripheral.state == .connecting {
            return
        }
        let found = central.retrievePeripherals(withIdentifiers: [knownIdentifier])
        if let peripheral = found.first {
            beginConnect(peripheral)
        } else {
            // Not known to the system any more (the watch was
            // unpaired in Settings, say). Scanning is the way back.
            publish(.disconnected(reason: "Watch not found. Scan to connect it again."))
        }
    }

    private func beginConnect(_ peripheral: CBPeripheral) {
        self.peripheral = peripheral
        peripheral.delegate = self
        publish(.connecting(name: displayName))
        central.connect(peripheral, options: nil)
    }

    private func scheduleReconnectLocked() {
        guard wantsConnection else { return }
        let delays: [TimeInterval] = [2, 5, 10, 20, 30]
        let delay = delays[min(reconnectAttempt, delays.count - 1)]
        reconnectAttempt += 1
        reconnectWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            self?.connectKnownLocked()
        }
        reconnectWork = work
        queue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    private func teardownLocked() {
        pingTimer?.cancel()
        pingTimer = nil
        ackWork?.cancel()
        secretWork?.cancel()
        awaitingAck = false
        awaitingSecret = false
        sendQueue.removeAll()
        reassembler.reset()
        shellBuffer.removeAll()
        channelKey = nil
        runningSlot = nil
        channelSetupStarted = false
        linkReady = false
        commandWrite = nil
        commandNotify = nil
        shellWrite = nil
        shellNotify = nil
        if let peripheral, peripheral.state != .disconnected {
            central.cancelPeripheralConnection(peripheral)
        }
        peripheral = nil
    }

    // MARK: Channel K setup

    private func requestSecretLocked() {
        guard let peripheral, let shellWrite,
              peripheral.state == .connected else { return }
        shellBuffer.removeAll()
        awaitingSecret = true
        writeLocked(Data("AT GETSECRET\r\n".utf8), to: shellWrite)
        secretWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.awaitingSecret else { return }
            self.awaitingSecret = false
            // Accept a bare hex key even if the trailing OK never
            // arrived, then fall back to the cached key, then ask
            // again. The shell buffer can contain K: never log it.
            if let key = Self.parseSecret(self.shellBuffer) {
                self.onChannelKeyLocked(key)
            } else if let cached = self.cachedChannelKey {
                self.onChannelKeyLocked(cached)
            } else {
                self.queue.asyncAfter(deadline: .now() + 15) { [weak self] in
                    self?.requestSecretLocked()
                }
            }
        }
        secretWork = work
        queue.asyncAfter(deadline: .now() + 5, execute: work)
    }

    private static func parseSecret(_ data: Data) -> Data? {
        guard let text = String(data: data, encoding: .ascii),
              let regex = try? NSRegularExpression(pattern: "[0-9a-fA-F]{32}")
        else { return nil }
        let range = NSRange(text.startIndex..., in: text)
        for match in regex.matches(in: text, range: range) {
            if let matchRange = Range(match.range, in: text),
               let key = FrameCodec.parseHexKey(String(text[matchRange])) {
                return key
            }
        }
        return nil
    }

    private func onChannelKeyLocked(_ key: Data) {
        channelKey = key
        cachedChannelKey = key
        channelKeyObtained.send(key)
        sendPingLocked()
        pingTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 20, repeating: 20)
        timer.setEventHandler { [weak self] in
            self?.sendPingLocked()
        }
        timer.resume()
        pingTimer = timer
        processSendQueueLocked()
    }

    private func sendPingLocked() {
        guard let channelKey else { return }
        if let frame = try? FrameCodec.encode(
            key: channelKey, opcode: FrameCodec.opcodePing, plain: Data([0])) {
            writeFrameLocked(frame)
        }
    }

    private func writeFrameLocked(_ frame: Data) {
        guard let peripheral, let commandWrite else { return }
        let limit = max(20, peripheral.maximumWriteValueLength(for: .withResponse))
        var offset = 0
        while offset < frame.count {
            let end = min(offset + limit, frame.count)
            writeLocked(frame.subdata(in: offset..<end), to: commandWrite)
            offset = end
        }
    }

    private func writeLocked(_ data: Data, to characteristic: CBCharacteristic) {
        guard let peripheral, peripheral.state == .connected else { return }
        let type: CBCharacteristicWriteType =
            characteristic.properties.contains(.write) ? .withResponse : .withoutResponse
        peripheral.writeValue(data, for: characteristic, type: type)
    }

    // MARK: App message queue with ack pacing

    private func processSendQueueLocked() {
        guard !awaitingAck, !sendQueue.isEmpty,
              channelKey != nil, commandWrite != nil else { return }
        ackDeadline = Date().addingTimeInterval(30)
        ackRetryDelay = 0.5
        sendCurrentLocked()
    }

    private func sendCurrentLocked() {
        guard let channelKey, let chunk = sendQueue.first else { return }
        var plain = Data([0xFF]) // slot: the running app
        plain.append(chunk)
        guard let frame = try? FrameCodec.encode(
            key: channelKey, opcode: FrameCodec.opcodeMessage, plain: plain)
        else {
            sendQueue.removeFirst()
            processSendQueueLocked()
            return
        }
        awaitingAck = true
        writeFrameLocked(frame)
        ackWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.awaitingAck else { return }
            self.retryOrDropLocked()
        }
        ackWork = work
        queue.asyncAfter(deadline: .now() + 3, execute: work)
    }

    private func onAckLocked(_ status: UInt8) {
        guard awaitingAck else { return }
        ackWork?.cancel()
        switch status {
        case 0: // ok
            if !sendQueue.isEmpty { sendQueue.removeFirst() }
            awaitingAck = false
            processSendQueueLocked()
        case 8, 9: // queue full, app paused: back off and retry
            retryOrDropLocked()
        case 7: // no app running
            sendQueue.removeAll()
            awaitingAck = false
            noAppRunning.send()
        default:
            if !sendQueue.isEmpty { sendQueue.removeFirst() }
            awaitingAck = false
            processSendQueueLocked()
        }
    }

    private func retryOrDropLocked() {
        guard Date() < ackDeadline, channelKey != nil, !sendQueue.isEmpty else {
            if !sendQueue.isEmpty { sendQueue.removeFirst() }
            awaitingAck = false
            processSendQueueLocked()
            return
        }
        let delay = ackRetryDelay
        ackRetryDelay = min(ackRetryDelay * 2, 5)
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.awaitingAck else { return }
            self.sendCurrentLocked()
        }
        ackWork = work
        queue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    // MARK: Incoming frames

    private func onCommandDataLocked(_ data: Data) {
        for frame in reassembler.feed(data) {
            guard let channelKey,
                  let decoded = FrameCodec.decode(key: channelKey, frame: frame)
            else {
                // Nothing X traffic, or a frame from before K was
                // known. Either way it is not for this link.
                continue
            }
            switch decoded.opcode {
            case FrameCodec.opcodePingReply:
                if decoded.plain.count >= 2 {
                    runningSlot = Int([UInt8](decoded.plain)[1])
                }
                linkReady = true
                publish(.ready(name: displayName, runningSlot: runningSlot))
            case FrameCodec.opcodeMessageAck:
                if let status = decoded.plain.first {
                    onAckLocked(status)
                }
            case FrameCodec.opcodeEvent:
                // Sequence and slot bytes, then the C1 chunk.
                if decoded.plain.count >= 2 {
                    appMessages.send(decoded.plain.dropFirst(2))
                }
            default:
                continue
            }
        }
    }

    private func onShellDataLocked(_ data: Data) {
        guard awaitingSecret else { return }
        shellBuffer.append(data)
        guard let text = String(data: shellBuffer, encoding: .ascii),
              text.contains("OK") else { return }
        awaitingSecret = false
        secretWork?.cancel()
        if let key = Self.parseSecret(shellBuffer) {
            onChannelKeyLocked(key)
        } else if let cached = cachedChannelKey {
            onChannelKeyLocked(cached)
        } else {
            queue.asyncAfter(deadline: .now() + 15) { [weak self] in
                self?.requestSecretLocked()
            }
        }
        shellBuffer.removeAll()
    }
}

// MARK: - CBCentralManagerDelegate

extension WatchLink: CBCentralManagerDelegate {
    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        switch central.state {
        case .poweredOn:
            if wantsConnection {
                connectKnownLocked()
            } else if state.value == .bluetoothOff || state.value == .unauthorised {
                publish(.idle)
            }
        case .poweredOff:
            teardownLocked()
            publish(.bluetoothOff)
        case .unauthorized:
            publish(.unauthorised)
        case .unsupported:
            publish(.unsupported)
        default:
            break
        }
    }

    public func centralManager(
        _ central: CBCentralManager, willRestoreState dict: [String: Any]
    ) {
        // iOS relaunched the app for watch traffic. Take the
        // connection back and carry on; the hello exchange that
        // follows re-establishes the session.
        if let restored = dict[CBCentralManagerRestoredStatePeripheralsKey]
            as? [CBPeripheral], let peripheral = restored.first {
            wantsConnection = true
            knownIdentifier = peripheral.identifier
            knownName = peripheral.name
            seenPeripherals[peripheral.identifier] = peripheral
            self.peripheral = peripheral
            peripheral.delegate = self
            if peripheral.state == .connected {
                peripheral.discoverServices(nil)
            } else {
                beginConnect(peripheral)
            }
        }
    }

    public func centralManager(
        _ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any], rssi RSSI: NSNumber
    ) {
        let name = peripheral.name
            ?? advertisementData[CBAdvertisementDataLocalNameKey] as? String
        guard let name else { return }
        let lower = name.lowercased()
        guard lower.contains("cmf") || lower.contains("watch")
            || lower.contains("nothing") else { return }
        seenPeripherals[peripheral.identifier] = peripheral
        seenWatches[peripheral.identifier] = DiscoveredWatch(
            id: peripheral.identifier, name: name, rssi: RSSI.intValue)
        discovered.send(
            seenWatches.values.sorted { ($0.rssi ?? -999) > ($1.rssi ?? -999) })
    }

    public func centralManager(
        _ central: CBCentralManager, didConnect peripheral: CBPeripheral
    ) {
        reconnectAttempt = 0
        publish(.connected(name: displayName))
        // The service layout is the firmware's business; find the
        // characteristics wherever they live.
        peripheral.discoverServices(nil)
    }

    public func centralManager(
        _ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral,
        error: Error?
    ) {
        publish(.disconnected(reason: "Could not connect to \(displayName). Retrying."))
        scheduleReconnectLocked()
    }

    public func centralManager(
        _ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral,
        error: Error?
    ) {
        let wasWanted = wantsConnection
        teardownLocked()
        if wasWanted {
            publish(.disconnected(reason: "Disconnected from \(displayName). Reconnecting."))
            scheduleReconnectLocked()
        }
    }
}

// MARK: - CBPeripheralDelegate

extension WatchLink: CBPeripheralDelegate {
    public func peripheral(
        _ peripheral: CBPeripheral, didDiscoverServices error: Error?
    ) {
        guard error == nil, let services = peripheral.services else {
            publish(.disconnected(
                reason: "Connected, but the watch services could not be read."))
            return
        }
        for service in services {
            peripheral.discoverCharacteristics(nil, for: service)
        }
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didDiscoverCharacteristicsFor service: CBService, error: Error?
    ) {
        guard error == nil, let characteristics = service.characteristics else { return }
        for characteristic in characteristics {
            switch characteristic.uuid {
            case Self.commandWriteUUID: commandWrite = characteristic
            case Self.commandNotifyUUID: commandNotify = characteristic
            case Self.shellWriteUUID: shellWrite = characteristic
            case Self.shellNotifyUUID: shellNotify = characteristic
            default: break
            }
        }
        guard commandWrite != nil, commandNotify != nil,
              shellWrite != nil, shellNotify != nil else {
            // Characteristics arrive service by service; only the
            // last discovery knows whether all four exist. If they
            // never all turn up, the state stays at connected and
            // the settings view says the channel is still opening,
            // which is the honest version of "patched firmware and
            // loader may not be installed".
            return
        }
        guard !channelSetupStarted else { return }
        channelSetupStarted = true
        if let commandNotify {
            peripheral.setNotifyValue(true, for: commandNotify)
        }
        if let shellNotify {
            peripheral.setNotifyValue(true, for: shellNotify)
        }
        requestSecretLocked()
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateValueFor characteristic: CBCharacteristic, error: Error?
    ) {
        guard error == nil, let value = characteristic.value else { return }
        switch characteristic.uuid {
        case Self.commandNotifyUUID:
            onCommandDataLocked(value)
        case Self.shellNotifyUUID:
            onShellDataLocked(value)
        default:
            break
        }
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateNotificationStateFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        // Nothing to do: if notifications failed, no frames arrive
        // and the ping never answers, which the state shows.
    }
}
