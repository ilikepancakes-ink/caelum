import AVFoundation
import Foundation
import Speech

/// Dictation on the phone, because the watch has no microphone an
/// FMC app can use yet. The watch asks, this listens, and the draft
/// goes back to the watch for the user to send or discard. A draft
/// is never sent by itself: `final` here means "finished listening",
/// not "sent".
///
/// On-device recognition is preferred where the language supports
/// it, so dictation does not send audio to a server. The audio
/// session allows a Bluetooth headset microphone, so connected buds
/// are used when they are there.
///
/// The shell must declare `NSMicrophoneUsageDescription` and
/// `NSSpeechRecognitionUsageDescription`, and ask for both
/// permissions before the first use; `requestAuthorisation` does
/// the asking. In the background, iOS may refuse to start the audio
/// session at all, which surfaces as an error event for the watch
/// to show rather than silence.
public final class WatchDictation {
    public enum Event: Equatable {
        case partial(String)
        case final(String)
        case error(String)
    }

    public var onEvent: ((Event) -> Void)?

    private let locale: Locale
    private let audioEngine = AVAudioEngine()
    private var recogniser: SFSpeechRecognizer?
    private var request: SFSpeechAudioBufferRecognitionRequest?
    private var task: SFSpeechRecognitionTask?
    private var latestText = ""
    private var finished = true
    private var timeoutWork: DispatchWorkItem?

    public private(set) var isListening = false

    public init(locale: Locale = .current) {
        self.locale = locale
    }

    /// Ask for speech and microphone permission, in that order.
    /// The completion runs on the main queue.
    public func requestAuthorisation(completion: @escaping (Bool) -> Void) {
        SFSpeechRecognizer.requestAuthorization { status in
            guard status == .authorized else {
                DispatchQueue.main.async { completion(false) }
                return
            }
            AVAudioSession.sharedInstance().requestRecordPermission { granted in
                DispatchQueue.main.async { completion(granted) }
            }
        }
    }

    public var isAuthorised: Bool {
        SFSpeechRecognizer.authorizationStatus() == .authorized
            && AVAudioSession.sharedInstance().recordPermission == .granted
    }

    /// Start listening. Events arrive on the main queue.
    public func start() {
        cancel()
        guard isAuthorised else {
            emit(.error("Dictation permission is off on the phone"))
            return
        }
        guard let recogniser = SFSpeechRecognizer(locale: locale),
              recogniser.isAvailable else {
            emit(.error("Dictation is not available on the phone"))
            return
        }
        self.recogniser = recogniser

        let session = AVAudioSession.sharedInstance()
        do {
            // playAndRecord with Bluetooth allowed is what lets a
            // headset microphone be the input. voiceChat keeps the
            // routing behaviour of a call, which is the closest
            // match to talking to the watch.
            try session.setCategory(
                .playAndRecord, mode: .voiceChat,
                options: [.allowBluetooth, .duckOthers])
            try session.setActive(true, options: .notifyOthersOnDeactivation)
        } catch {
            emit(.error("The phone microphone could not start"))
            return
        }

        let request = SFSpeechAudioBufferRecognitionRequest()
        request.shouldReportPartialResults = true
        if recogniser.supportsOnDeviceRecognition {
            request.requiresOnDeviceRecognition = true
        }
        self.request = request
        latestText = ""
        finished = false
        isListening = true

        let input = audioEngine.inputNode
        let format = input.outputFormat(forBus: 0)
        input.installTap(onBus: 0, bufferSize: 1024, format: format) { [weak self] buffer, _ in
            self?.request?.append(buffer)
        }
        audioEngine.prepare()
        do {
            try audioEngine.start()
        } catch {
            finish(with: .error("The phone microphone could not start"))
            return
        }

        task = recogniser.recognitionTask(with: request) { [weak self] result, error in
            guard let self, !self.finished else { return }
            if let result {
                let text = result.bestTranscription.formattedString
                self.latestText = text
                if result.isFinal {
                    self.finish(with: text.trimmingCharacters(in: .whitespaces).isEmpty
                        ? .error("Did not catch that")
                        : .final(text))
                } else if !text.isEmpty {
                    self.emit(.partial(text))
                }
            } else if error != nil {
                // A recognition error after some words were heard
                // still leaves a usable draft; with none, it is
                // just an error for the watch to show.
                if self.latestText.trimmingCharacters(in: .whitespaces).isEmpty {
                    self.finish(with: .error("Did not catch that"))
                } else {
                    self.finish(with: .final(self.latestText))
                }
            }
        }

        // Nobody dictates for a minute to a watch. Stopping here
        // produces the final draft from whatever was heard.
        let work = DispatchWorkItem { [weak self] in self?.stop() }
        timeoutWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 60, execute: work)
    }

    /// Stop listening and deliver the draft from what was heard.
    public func stop() {
        guard isListening else { return }
        request?.endAudio()
        // The recognition task answers with a final result once
        // the audio ends. If it does not, the timeout below still
        // delivers the draft rather than leaving the watch waiting.
        let work = DispatchWorkItem { [weak self] in
            guard let self, !self.finished else { return }
            let text = self.latestText.trimmingCharacters(in: .whitespaces)
            self.finish(with: text.isEmpty ? .error("Did not catch that") : .final(text))
        }
        timeoutWork?.cancel()
        timeoutWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 3, execute: work)
    }

    /// Stop listening and throw the draft away.
    public func cancel() {
        timeoutWork?.cancel()
        timeoutWork = nil
        task?.cancel()
        teardown()
        finished = true
        isListening = false
    }

    private func finish(with event: Event) {
        guard !finished else { return }
        finished = true
        timeoutWork?.cancel()
        timeoutWork = nil
        teardown()
        isListening = false
        emit(event)
    }

    private func teardown() {
        if audioEngine.isRunning {
            audioEngine.stop()
        }
        audioEngine.inputNode.removeTap(onBus: 0)
        request = nil
        task = nil
        recogniser = nil
        try? AVAudioSession.sharedInstance().setActive(
            false, options: .notifyOthersOnDeactivation)
    }

    private func emit(_ event: Event) {
        if Thread.isMainThread {
            onEvent?(event)
        } else {
            DispatchQueue.main.async { [weak self] in
                self?.onEvent?(event)
            }
        }
    }
}
