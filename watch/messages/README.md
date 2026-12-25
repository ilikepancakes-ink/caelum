# Messages (watch app)

The FMC app for a CMF Watch Pro 3 (the same package runs on the
Watch Pro 2) that shows Anemo (Matrix) and Vireo (XMPP)
conversations the way iMessage does on an Apple Watch. The design
and the C1 wire protocol are in `../../docs/watch.md`; the protocol
code itself is the shared `../../crates/caelum-watch` crate, built
by both the phone and this app. This directory is only the watch
side: screens, snapshots, persistence and pairing entropy.

```
Cargo.toml    package "messages"; detached from the Caelum workspace
icon.svg      96x96 speech bubble
store.toml    store metadata (custom_ui = "drawing": canvas, not LVGL)
store.md      store page text
src/logic.rs  pure logic + host unit tests: snapshot parsing, field
              encoding of outgoing messages, sanitize/wrap, bubble
              layout, the stored blob, SHA-256, pairing entropy,
              outbox pacing
src/main.rs   device code: `mod device` (Api calls) + empty host main
              so `cargo test` links on the host
```

## Screens and controls

- **Flavour**: Anemo or Vireo, with the account label and paired
  state for each. The choice is kept in the stored blob; with a
  flavour kept, the app opens straight into its conversation list
  and `<` in the list header comes back here. **Forget pairing**
  deletes the kept flavour's long-term key on the watch.
- **Pairing** (when the phone answers unpaired): tap around and turn
  the crown — at least 24 deliberate actions, motion samples add
  entropy but cannot satisfy the minimum alone — then **Pair**. The
  gathered input is hashed (SHA-256, seasoned with clock, battery
  and wall time) into the 32 seed bytes for
  `caelum_watch::Pairing::from_seed`; the watch has no random source
  an app can call, and this is the honest substitute. Then the
  six-digit code: **Match** / **No**. A code the phone sends that
  does not match the derived one is refused without asking.
- **Conversations**: name, preview, unread dot and count, `@` for
  mentions, `*` for end-to-end encrypted. Crown scrolls, tap opens.
- **Thread**: bubbles, own right in blue, others left in grey,
  sender name above other people's bubbles in groups, time and
  reactions under each bubble, and the state (`Sending`/`Sent`/
  `Delivered`/`Read`/`Failed`) under the last own message. Crown
  scrolls; crown-up at the top loads older messages. **Reply** at
  the bottom. Pressing and holding a bubble (600 ms) opens the
  tapback picker for that message; **React to last** on the reply
  screen is the same picker for the last message that is not yours,
  for when a long press is awkward.
- **Reply**: **Dictate** (the phone listens; the draft returns for
  **Send** / **Again** / **Discard** and is never sent by itself),
  **React to last**, and the quick replies from
  `caelum_watch::QUICK_REPLIES`. Crown scrolls them, tap sends.
- **Tapbacks**: the six from `caelum_watch::TAPBACKS`, labelled in
  words because the watch font cannot draw the emoji.
- **New message**: two vibration pulses and a banner (`Ada: see you
  at 6`, or just the name when previews are off) for eight seconds;
  tapping it opens that thread. Nothing arrives while the app is
  closed — FMC apps cannot be pushed to — so stock Nothing X
  notifications cover that, as before.
- **Widget**: `Messages` plus the total unread (`3 unread`,
  `No unread`, `open to connect` before the first list).
- Crown press / back swipe goes back one screen and exits at the
  flavour or list root (`own_back`; on a loader too old for it, the
  press exits as stock). A stock popup (`PAUSE`) stops the motor and
  waits; on `RESUME` the app hellos again for a fresh session and
  refreshes the list or open thread.

## Protocol notes

Implemented exactly as `docs/watch.md`: hello every three seconds
until answered (and on flavour choice and resume), `l` on entering
the list, `t`/`x` on thread open/close, `o` for older, `k` after
the thread snapshot has been drawn, `r` replies, `a` tapbacks,
`d`/`s` dictation. Only `h`/`p`/`c` cross plain; everything else is
sealed with the session from the hello's salt, and plain copies of
sealed types (or sealed copies of plain ones) are ignored. Outgoing
chunked messages are paced through a one-deep queue because the
channel outbox is four deep and answers `-11` when full.

Bounds: at most 30 conversations and 30 messages are kept; bodies
are stored cut to 192 bytes with `...` (the phone sends up to 600),
names to 48, previews to 80. Everything received is re-sanitized to
what the font draws (printable ASCII and Cyrillic) before it is
stored or drawn, whatever the phone already did. The reassembler
(~8.2 KiB), snapshot stores and buffers are statics, not stack.

Persistence is one versioned blob (`CMSG`, flavour, a long-term key
per flavour, CRC-32): corruption or a newer version starts fresh
rather than guessing. Previews are a phone-side setting; the watch
shows what it is sent.

## Building

Host tests, in this checkout (needs only `caelum-watch`):

```sh
cargo test --manifest-path watch/messages/Cargo.toml
```

The `.wp2app` is built in a copy inside the FMC apps workspace,
because `cmf-wp2-app` and the packaging tools live there. The copy
step, exactly as verified:

1. Copy this directory to `apps/messages/` in the FMC apps
   workspace, and copy `crates/caelum-watch` into it as
   `apps/messages/caelum-watch/` (nested, so it is not picked up as
   a workspace member of its own).
2. In the copy's `Cargo.toml`, replace the package fields with the
   workspace's and declare both dependencies:

   ```toml
   [package]
   name = "messages"
   edition.workspace = true
   license.workspace = true
   version.workspace = true

   [dependencies]
   cmf-wp2-app.workspace = true
   caelum-watch = { path = "caelum-watch", default-features = false }
   ```

   (keeping the `[[bin]]` and `[lints.rust]` sections). In the
   nested `caelum-watch/Cargo.toml`, replace its
   `version/edition/license.workspace` lines with explicit values
   and drop `rust-version.workspace`, which that workspace does not
   define.
3. `make test APP=messages` and `make build APP=messages` there
   produce `target/messages.wp2app`.

`cmf-wp2-app` is deliberately not declared in this checkout's
`Cargo.toml`: its path only exists in the FMC workspace, and a path
dependency that does not exist breaks even host `cargo test` here.

Verified 2026-12-25: host tests 20/20 in this checkout;
`make test APP=messages` and `make build APP=messages` in the FMC
apps workspace pass, producing `messages.wp2app` of 109,244 bytes
(image 107,556 of the 131,072 budget, widget feature, wp2+wp3).
The simulator variant (`wp2_sim`) compiles; it was not run (no
display here, and its `minifb` dependency is not in the local cargo
cache). Nothing has been installed on a physical watch.

## Installing

Through the FMC Companion / store flow for `.wp2app` packages, onto
a watch that already has the patched FMC firmware and App Loader.
Then connect the watch in Anemo's or Vireo's **Account settings →
Watch** and pair from the watch app. Installing on a physical watch
is a separate explicit approval from building; no firmware flashing
is part of this app.
