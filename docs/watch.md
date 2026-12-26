# Messages on a CMF watch

Anemo and Vireo can talk to a **Messages** app on a CMF by Nothing
Watch Pro 3 (and the Watch Pro 2, which runs the same FMC package),
the way iMessage on an Apple Watch talks to the iPhone: a list of
conversations with unread dots, a thread of bubbles, quick replies,
tapback reactions, and dictation that the phone does because the
watch has no microphone an FMC app can use yet. The phone stays the
chat client. It holds the accounts, decrypts end-to-end encrypted
messages, and sends the watch only the small snapshots this page
describes; the watch never sees a Matrix room id, an XMPP address, a
token or a key for either protocol.

One watch app serves both phone apps. Its first screen chooses
**Anemo** or **Vireo**, and only the phone app of that name answers
it, so both phone apps can have the watch connected in their
settings at once. The choice and each pairing are kept on the watch.

## Where the pieces live

| Piece | Where |
| --- | --- |
| The wire protocol and its cryptography, shared by the phone and the watch | `crates/caelum-watch` |
| The watch app (FMC, Rust, native LVGL) | `watch/messages` |
| The conversation snapshots, watch commands and the settings section | `crates/caelum-ui` (`watch.rs`, `settings.rs`) |
| The Android companion: the BLE link next to Nothing X, dictation | `android/app/src/main/java/im/caelum/app/Watch*.java`, `crates/caelum-android/src/watch.rs` |
| The iOS companion: the same link and settings in Swift | `ios/` |

There is no iOS build of Anemo or Vireo yet, so `ios/` is the
companion half only: a Swift package that speaks this protocol over
CoreBluetooth, with the settings view a future iOS shell shows. It
is not compiled by anything in this repository today and needs a
Mac with Xcode to build and test; its protocol code is pinned to the
same test vectors as the Rust crate.

## Why the messages are encrypted again

The FMC phone channel ("channel K") is encrypted with a pairing
secret that any Bluetooth client in range can read from the watch,
so anyone nearby who has read it once can decrypt what crosses the
channel later. Calendar titles and the like stay off that channel
for this reason. Chat messages are more private than calendar
titles, and these ones were end-to-end encrypted before the phone
decrypted them, so Messages adds its own encryption inside the
channel:

- Pairing is an X25519 exchange. The phone has a proper random
  source; the watch has none an app can call, so its pairing screen
  gathers entropy from what the user does there (taps, crown turns,
  motion) and hashes it into its private key. Both sides then show
  the same six-digit code, derived from the shared secret and both
  public keys, and the pairing is kept only when the user confirms
  the code matches on the phone and taps confirm on the watch. A
  passive listener learns nothing; an active one in range during
  that minute would have to make the codes match, which is what
  confirming them checks.
- The long-term key is HKDF-SHA256 over the shared secret. It is
  kept in the watch app's stored blob, and on the phone with the
  other secrets (Android Keystore sealing, iOS Keychain). Forgetting
  the watch in settings deletes it on the phone; forgetting the
  phone on the watch deletes it there.
- Each session, the phone sends a fresh eight-byte salt in its
  hello. Every logical message after that is ChaCha20-Poly1305
  under the long-term key, with a nonce of direction, a counter and
  the salt, so no nonce repeats and a replayed message is refused.
  The sealed form carries its counter in front, four bytes
  big-endian, then the ciphertext and tag, so a dropped message
  does not end the session: gaps are allowed, replays are not.
  Only the hello and the pairing exchange cross in the clear, and
  they carry no names or message text.
- Message previews on the watch are a setting, off until the user
  turns them on. With previews off, a new message still vibrates
  the watch and counts as unread, and the conversation list shows
  no previews either; message text is not sent until the thread is
  opened on the watch.

Nothing can be pushed to a closed FMC app, so new-message alerts on
the wrist happen while Messages is open (or on its page next to the
watch face). While it is closed, the stock notifications through
Nothing X are what the watch shows, as before.

## The wire protocol (C1)

App messages on channel K are at most 128 bytes, in queues four
deep each way, so a logical message is chunked. Each chunk is

```
'C' '1' kind id index total payload…
```

`kind` is `P` for a plain logical message (hello and pairing only)
or `E` for an encrypted one, `id` counts logical messages in each
direction, and `index`/`total` place the chunk. Payload is at most
122 bytes. Chunks of one logical message arrive in order; a receiver
drops a logical message whose chunks do not, and ignores ids it has
already finished.

A logical message is one type byte, then fields. A field is its
length as two bytes big-endian, then that many bytes of UTF-8.
Numbers are decimal ASCII fields, flags are one-character fields
(`1` or `0`), and binary values (public keys, the salt) are fields
of raw bytes. An encrypted logical message encrypts the whole
type-and-fields; the chunking then carries the ciphertext, tag
included.

Conversations and messages are named by handles the phone assigns
for the session, never by room id or JID: a conversation handle is
a small number, stable while the phone app runs, and a message
handle names one message of a thread snapshot so a tapback can find
it. The phone maps handles back; a handle it no longer knows gets
an error, not a guess.

### Watch to phone

| Type | Fields | Meaning |
| --- | --- | --- |
| `h` | flavour (`anemo`/`vireo`), watch app version, key id or empty | Hello. Sent on opening, on choosing a flavour, and every few seconds until answered. The key id is the first eight bytes of the long-term key's SHA-256, hex, so the phone knows which pairing this is without either side sending the key. |
| `p` | flavour, watch public key | Pairing: the watch's half of the exchange. Only while the phone's settings show pairing open. |
| `c` | flavour, `1`/`0` | The user confirmed, or refused, the six-digit code on the watch. |
| `l` | — | Send the conversation list. |
| `t` | conversation handle | Open this thread on the watch: send its last messages and keep them coming while it is open. |
| `o` | conversation handle | Load older messages of the open thread. |
| `x` | — | The thread closed on the watch (back to the list, or the app paused). |
| `r` | conversation handle, text | Send this reply. |
| `k` | conversation handle | Mark it read. |
| `a` | conversation handle, message handle, reaction | Add this tapback reaction (`love`, `like`, `dislike`, `laugh`, `emphasise`, `question`). |
| `d` | conversation handle | Dictate a reply on the phone. |
| `s` | — | Stop dictating. |

### Phone to watch

| Type | Fields | Meaning |
| --- | --- | --- |
| `H` | flavour, app name, account label, session salt, paired `1`/`0` | Hello answer. Starts the encrypted session when paired. The account label is the user's own name or id, shown on the watch's first screen. |
| `P` | flavour, phone public key, six-digit code | Pairing: the phone's half, and the code both sides show. |
| `C` | flavour, `1`/`0` | Pairing kept or refused, after the user confirmed on the phone. |
| `L` | then, per conversation: handle, name, preview, unread, mentions, kind (`d`/`g`), encrypted `1`/`0` | The conversation list, most recent first, at most 30. Names are cut to 48 bytes and previews to 80, on a character boundary. |
| `T` | conversation handle, name, then per message: message handle, own `1`/`0`, sender name, body, time (`HH:MM`), state, reactions | A thread snapshot, oldest first, at most the last 30 messages, trimmed oldest-first to fit one logical message. Bodies are cut to 600 bytes by the phone and stored cut to 192 on the watch. State is `sending`, `sent`, `delivered`, `read`, `failed` or empty; reactions are a short text such as `love x2`. |
| `N` | conversation handle, name, sender, body | A new message, while previews are on. With previews off the body field is empty. |
| `D` | state (`listening`, `draft`, `error`, `done`), text | Dictation moved on. A draft is shown on the watch for the user to send or discard; it is never sent by itself. |
| `S` | text | A status line for the watch to show, such as `Sent` or `Phone is offline`. |
| `E` | text | Something the watch asked for did not work, in words for the user. |

The watch font has ASCII and Cyrillic letters. The phone folds
smart punctuation to ASCII and drops what the font cannot draw,
replacing an attachment with words (`[photo]`, `[voice message]`)
the way a notification does. The watch treats everything it
receives as untrusted text and draws only printable characters,
whatever the phone sent.

## The shared crate

`caelum-watch` is `no_std` with an optional `std` feature, so the
watch app and the phone use the same code:

- `chunk` / `Reassembler`: logical messages to and from C1 chunks.
- `Fields` / `FieldWriter`: the length-prefixed field encoding.
- `Session`: the encrypted session. `Session::new(key, salt, role)`
  seals logical messages with `seal` and opens them with `open`,
  refusing replays. `Role::Phone` and `Role::Watch` set the nonce
  direction byte (`0x50` / `0x57`).
- `pairing`: `Pairing::from_seed(seed)` makes a key pair from 32
  seed bytes the caller gathered, `shared_secret(peer_public)` and
  then `long_term_key(flavour, watch_public, phone_public)` and
  `sas(...)` derive what both sides keep and compare. `key_id(key)`
  is the hello's key id.
- `sanitize`: folding text to what the watch font draws, and
  cutting it to a byte budget on a character boundary.
- `QUICK_REPLIES` and `TAPBACKS`: the reply and reaction choices,
  with the emoji each tapback sends as a reaction.

Test vectors for the field encoding, the chunking, a sealed
message and the pairing derivation live in the crate's tests, and
the iOS package repeats them, so the two implementations cannot
drift apart silently.

## Settings

Account settings gain a **Watch** section on Android (and in the
iOS settings view), for the device rather than one account:

- **Connect a watch**: choose the bonded CMF watch, or scan. The
  link runs next to Nothing X as a second GATT client, which is how
  FMC companions work; Nothing X keeps doing its own things.
- The connection state, the paired watch's name, and **Forget
  watch**.
- While pairing, the six-digit code and **Codes match** / **They
  do not**.
- **Show message previews on the watch**, off by default.

On Android the link lives in the same foreground service that keeps
the accounts connected, so messages reach the watch while the app
is in the background. Dictation uses the phone's speech recogniser
in the background, preferring a connected headset's microphone, and
the draft comes back to the watch to confirm.
