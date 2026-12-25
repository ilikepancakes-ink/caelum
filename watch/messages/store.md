# Messages

Your Anemo (Matrix) and Vireo (XMPP) chats from your wrist, the way
iMessage works on an Apple Watch: a conversation list with unread
dots, a thread of bubbles, quick replies, tapback reactions, and
dictation the phone does for you.

Pick **Anemo** or **Vireo** when the app opens; only that phone app
answers. Crown scrolls, tap opens. In a thread, **Reply** offers
dictation (on the phone, since FMC apps cannot use the Watch Pro 3
microphone yet), quick replies, and reacting to the last message;
pressing and holding a bubble reacts to that one. New messages
vibrate and show a banner you can tap to open the thread. The widget
card shows how many messages are unread.

## How it works

The phone stays the chat client: it holds the accounts, decrypts
end-to-end encrypted messages, and sends the watch only small
snapshots (conversation names, previews if you turn them on, the
last messages of the open thread). The watch never sees a room id,
an address, a token or a protocol key.

The FMC phone channel's own encryption can be read by any Bluetooth
client in range, so Messages encrypts again inside it. Pairing is an
X25519 exchange with a six-digit code both sides show and you
confirm; after that every message is ChaCha20-Poly1305 under the
pairing key. Message previews on the watch are off until you turn
them on in the phone app's Watch settings.

Nothing can be pushed to a closed FMC app, so new-message alerts on
the wrist happen while Messages is open; while it is closed, the
stock notifications through Nothing X are what the watch shows.

## Requirements

* **Patched FMC firmware & App Loader** on a CMF Watch Pro 3 (or
  Watch Pro 2 — the same package runs on both).
* **Anemo or Vireo** on the phone, with the watch connected in
  **Account settings → Watch**. The watch has no network of its own;
  every message goes through the phone app.
* **Dictation** happens on the phone (its speech recogniser,
  preferring a connected headset's microphone); the draft comes back
  to the watch for you to send or discard. It is never sent by
  itself.
