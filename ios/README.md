# CaelumWatch: the iOS companion

The iOS half of Messages on a CMF watch, as
[docs/watch.md](../docs/watch.md) describes the feature. There is no
iOS build of Anemo or Vireo yet (the vendored gpui-mobile copy
leaves its iOS code out), so this folder is the companion only: a
Swift package that speaks the C1 protocol to the watch over
CoreBluetooth, with the settings view a future iOS shell will show.
The phone stays the chat client. It holds the accounts, decrypts
end-to-end encrypted messages, and sends the watch only small
snapshots named by session handles; the watch never sees a room id,
an address, a token or a protocol key.

**Status: uncompiled.** This package was written on a machine with
no Xcode and no Swift toolchain, and nothing in this repository
builds it today. It needs a Mac with Xcode to build, test and run
on a phone next to a real watch. The protocol code is pinned to
test vectors shared with the Rust crate (`crates/caelum-watch`), so
the two implementations cannot drift apart silently once both are
running their tests. The vectors are copied from the crate's
tests; the one exception is the channel K frame vectors, which are
the firmware's framing rather than the crate's.

## What is in the package

| File | What it does |
| --- | --- |
| `Sources/CaelumWatch/FrameCodec.swift` | Channel K framing: AES-128-CBC, CRC-32, reassembly |
| `Sources/CaelumWatch/Protocol.swift` | C1 chunking, fields, message types, snapshots, watch text |
| `Sources/CaelumWatch/Crypto.swift` | X25519 pairing, HKDF long-term key, six-digit code, ChaCha20-Poly1305 session |
| `Sources/CaelumWatch/WatchLink.swift` | CoreBluetooth central, second client next to Nothing X |
| `Sources/CaelumWatch/Dictation.swift` | Speech recognition on the phone, draft back to the watch |
| `Sources/CaelumWatch/KeychainStore.swift` | Long-term key in the Keychain, preferences in UserDefaults |
| `Sources/CaelumWatch/WatchSettingsView.swift` | The settings section, its view model, and the shell protocol |
| `Tests/CaelumWatchTests/` | XCTest vectors and protocol behaviour |

State and messages are published with Combine (`WatchLink.state`,
`appMessages`, `discovered`). The view model is an
`ObservableObject` on the main actor.

## Wiring it into a future iOS shell

1. Add the package, and declare the background mode and usage
   descriptions below.
2. Implement `WatchShellDelegate`: supply the conversation list and
   thread snapshots (handles are yours to assign for the session),
   and act on reply, mark-read and reaction commands. Attachments
   become words (`[photo]`, `[voice message]`) in the snapshots,
   the way a notification does.
3. Create one `WatchSettingsViewModel` at launch and keep it, so a
   background Bluetooth wake finds it ready. It reconnects to the
   chosen watch by itself.
4. Show `WatchSettingsSection` in account settings (or
   `WatchSettingsView` as its own page). Connecting a watch there
   is what opens pairing for a few minutes; the six-digit code is
   compared and confirmed there, and previews default to off.
5. Call `notifyNewMessage` as messages arrive, and
   `refreshConversationList` / `refreshOpenThread` when snapshots
   change under an open watch.

Dictation needs no shell code beyond the permissions: the watch
asks, the companion listens, and the draft returns to the watch for
the user to send or discard. A draft is never sent by itself.

## Permissions and background limits

The shell's `Info.plist` needs:

- `NSBluetoothAlwaysUsageDescription`: connecting to the watch.
- `NSMicrophoneUsageDescription` and
  `NSSpeechRecognitionUsageDescription`: dictation.
- The `bluetooth-central` background mode, so iOS restores the
  connection and wakes the app for watch traffic. The link uses a
  state-restoration identifier for this.

Honest limits, so nobody is surprised later:

- A background wake for Bluetooth traffic lasts roughly ten
  seconds. That is enough to answer a hello, send a snapshot or
  take a reply, but not to hold a long sync open. Work that needs
  longer should finish in the foreground or be resumed on the next
  wake.
- iOS has no list of bonded devices to pick from. A first
  connection comes from scanning (filtered by watch-like names);
  after that the watch is found again by its stored identifier.
- Dictation from the background may be refused by the audio
  session. That surfaces as an error on the watch, not silence.
- Nothing can be pushed to a closed FMC app. New-message alerts on
  the wrist happen while Messages is open on the watch; while it
  is closed, the stock notifications through Nothing X are what
  the watch shows.
- The link runs next to Nothing X as a second GATT client, which
  is how FMC companions work. Whether this firmware, this iOS
  version and Nothing X all get along is a thing only a real phone
  and watch can prove.

## Why the messages are encrypted again

Channel K's secret is readable by any Bluetooth client in range, so
anyone nearby who has read it once can decrypt what crosses the
channel later. Chat text was end-to-end encrypted before the phone
decrypted it, so C1 encrypts again inside the channel: an X25519
pairing with a six-digit code the user confirms on both sides, an
HKDF-SHA256 long-term key kept in the Keychain, and a
ChaCha20-Poly1305 session with a fresh salt per hello and replay
refusal. The constructions are written out in `Crypto.swift` and
must match the Rust crate byte for byte. Only the hello and the
pairing exchange cross in the clear, and they carry no names or
message text. Neither the channel secret nor message contents are
ever logged.

## Building and testing on a Mac

```sh
cd ios
swift build
xcodebuild test -scheme CaelumWatch \
  -destination 'platform=iOS Simulator,name=iPhone 16'
```

The package targets iOS 16 and Swift 5.9 and has no dependencies.
The tests are pure protocol and cryptography; the Bluetooth,
dictation and settings code can only be exercised in a shell on a
real phone, next to a real watch with the FMC loader and the
Messages app installed.
