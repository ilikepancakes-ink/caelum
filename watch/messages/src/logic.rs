// Pure logic for the Messages watch app: no Api, no heap, no floats.
// `cargo test` runs this on the host; the device build uses the same code.
//
// The wire protocol is C1 (docs/watch.md in the Caelum repository):
// logical messages are one type byte plus length-prefixed fields,
// chunked into <=128-byte app messages, and everything after the
// hello/pairing exchange is encrypted with ChaCha20-Poly1305 under a
// key paired by X25519. All of that is the shared `caelum-watch`
// crate, the same code the phone builds; this module is the watch
// side's snapshots, layout, persistence and entropy gathering around
// it. Text is re-sanitized here before drawing even though the phone
// sanitizes before sending: the channel is untrusted.

// ---------------------------------------------------------------------
// Flavours: one watch app, two phone apps.

pub use caelum_watch::Flavour;

pub fn flavour_label(flavour: Flavour) -> &'static str {
    match flavour {
        Flavour::Anemo => "Anemo",
        Flavour::Vireo => "Vireo",
    }
}

pub fn flavour_protocol(flavour: Flavour) -> &'static str {
    match flavour {
        Flavour::Anemo => "Matrix",
        Flavour::Vireo => "XMPP",
    }
}

pub fn flavour_index(flavour: Flavour) -> usize {
    match flavour {
        Flavour::Anemo => 0,
        Flavour::Vireo => 1,
    }
}

pub fn flavour_from_wire(field: &[u8]) -> Option<Flavour> {
    core::str::from_utf8(field).ok().and_then(Flavour::named)
}

/// Watch app version sent in the hello. Keep in step with store.toml.
pub const VERSION: &str = "0.1.0";

// ---------------------------------------------------------------------
// Text the watch font can draw: printable ASCII and Cyrillic
// (А-я, Ё, ё), one 16 px cell per character. Everything received is
// untrusted, so it is folded through here before it is stored or drawn,
// whatever the phone already did.

fn drawable(c: char) -> bool {
    matches!(c, ' '..='~' | '\n' | '\u{401}' | '\u{410}'..='\u{44F}' | '\u{451}')
}

/// Number of font cells `bytes` (valid UTF-8, already sanitized) takes.
pub fn char_count(bytes: &[u8]) -> usize {
    core::str::from_utf8(bytes)
        .map(|s| s.chars().count())
        .unwrap_or(bytes.len())
}

/// Byte length of the char starting at `i`, or 1 for a stray byte.
fn char_len_at(bytes: &[u8], i: usize) -> usize {
    match bytes.get(i) {
        Some(b) if *b < 0x80 => 1,
        Some(b) if *b >= 0xF0 => 4,
        Some(b) if *b >= 0xE0 => 3,
        Some(b) if *b >= 0xC0 => 2,
        _ => 1,
    }
}

/// Fold `src` to drawable text into `out`, cutting on a character
/// boundary. Tab becomes a space, anything undrawable (including
/// invalid UTF-8) becomes '?'. Returns (bytes written, was truncated).
/// When truncated and `out` has room, the last three bytes become
/// "..." so the cut is visible.
pub fn sanitize_into(src: &[u8], out: &mut [u8]) -> (usize, bool) {
    let mut written = 0usize;
    let mut truncated = false;
    let mut i = 0usize;
    while i < src.len() {
        let mut step = char_len_at(src, i).min(src.len() - i);
        let piece = &src[i..i + step];
        let decoded = core::str::from_utf8(piece)
            .ok()
            .and_then(|s| s.chars().next())
            .filter(|c| c.len_utf8() == step);
        if decoded.is_none() {
            step = 1; // one '?' per bad byte, never swallow a good one
        }
        let (buf, n): ([u8; 4], usize) = match decoded {
            Some('\t') => ([b' ', 0, 0, 0], 1),
            Some(c) if drawable(c) => {
                let mut b = [0u8; 4];
                c.encode_utf8(&mut b);
                (b, c.len_utf8())
            }
            _ => ([b'?', 0, 0, 0], 1),
        };
        if written + n > out.len() {
            truncated = true;
            break;
        }
        out[written..written + n].copy_from_slice(&buf[..n]);
        written += n;
        i += step;
    }
    if truncated && out.len() >= 3 {
        // Back off to a char boundary at or before len-3, then dots.
        let mut cut = out.len() - 3;
        while cut > 0 && (out[cut] & 0xC0) == 0x80 {
            cut -= 1;
        }
        out[cut..cut + 3].copy_from_slice(b"...");
        written = cut + 3;
    }
    (written, truncated)
}

/// x for centred 16 px text of `chars` chars on the 466 px panel.
pub fn centred_x(chars: usize) -> i16 {
    233 - 8 * chars as i16
}

/// Is point (x, y) inside rect (rx, ry, rw, rh)? Touch hit test.
pub fn hit(x: i16, y: i16, rx: i16, ry: i16, rw: i16, rh: i16) -> bool {
    x >= rx && x < rx + rw && y >= ry && y < ry + rh
}

// ---------------------------------------------------------------------
// Wrapping, in font cells. Byte ranges into the (sanitized) text.

/// Wrap `text` to at most `cols` characters per line, on word
/// boundaries, hard-splitting words longer than a line. '\n' forces a
/// break. Fills `out` with (start, end) byte ranges and returns how
/// many lines were written; empty text is one empty line.
pub fn wrap_lines(text: &[u8], cols: usize, out: &mut [(u16, u16)]) -> usize {
    let cols = cols.max(1);
    let chars = |a: usize, b: usize| char_count(&text[a..b]);
    let mut lines = 0usize;
    let mut i = 0usize;
    while i < text.len() && (text[i] == b' ' || text[i] == b'\n') {
        i += 1;
    }
    if i >= text.len() {
        if !out.is_empty() {
            out[0] = (0, 0);
            return 1;
        }
        return 0;
    }
    while i < text.len() && lines < out.len() {
        let line_start = i;
        let mut line_end = i;
        let mut j = i;
        loop {
            let mut word_end = j;
            while word_end < text.len() && text[word_end] != b' ' && text[word_end] != b'\n' {
                word_end += char_len_at(text, word_end);
            }
            if line_end == line_start {
                if chars(j, word_end) > cols {
                    // Hard-split after `cols` characters.
                    let mut end = j;
                    for _ in 0..cols {
                        end += char_len_at(text, end);
                    }
                    line_end = end;
                    j = end;
                    break;
                }
                line_end = word_end;
            } else if chars(line_start, line_end) + 1 + chars(j, word_end) <= cols {
                line_end = word_end;
            } else {
                break;
            }
            if word_end >= text.len() {
                j = word_end;
                break;
            }
            if text[word_end] == b'\n' {
                j = word_end + 1;
                break;
            }
            j = word_end;
            while j < text.len() && text[j] == b' ' {
                j += 1;
            }
            if j >= text.len() || text[j] == b'\n' {
                if j < text.len() {
                    j += 1;
                }
                break;
            }
        }
        out[lines] = (line_start as u16, line_end as u16);
        lines += 1;
        i = j;
        while i < text.len() && (text[i] == b' ' || text[i] == b'\n') {
            i += 1;
        }
    }
    lines
}

// ---------------------------------------------------------------------
// Fields come from caelum-watch; this is the watch's shorthand for
// "the next field, or the message is malformed".

pub fn next_field<'a>(fields: &mut caelum_watch::Fields<'a>) -> Option<&'a [u8]> {
    fields.next()?.ok()
}

/// Decimal ASCII field to a number, saturating; junk is 0.
pub fn parse_number(field: &[u8]) -> u32 {
    let mut n: u32 = 0;
    for &b in field {
        if !b.is_ascii_digit() {
            return 0;
        }
        n = n.saturating_mul(10).saturating_add((b - b'0') as u32);
    }
    n
}

pub fn parse_flag(field: &[u8]) -> bool {
    field == b"1"
}

// ---------------------------------------------------------------------
// Snapshots the phone sends, stored bounded. The phone caps the list
// at 30 conversations (names 48 B, previews 80 B) and a thread at the
// last 30 messages (bodies 600 B); bodies are stored cut to BODY_CAP
// for display, which is all a 466 px bubble can usefully show.

pub const MAX_CONVS: usize = 30;
pub const MAX_MSGS: usize = 30;
pub const NAME_CAP: usize = 48;
pub const PREVIEW_CAP: usize = 80;
pub const BODY_CAP: usize = 192;
pub const SENDER_CAP: usize = 32;
pub const HANDLE_CAP: usize = 24;
pub const REACTIONS_CAP: usize = 24;
/// Largest logical message, from the protocol crate: the phone keeps
/// snapshots inside it, and the reassembler's fixed buffer is this
/// size.
pub const LOGICAL_CAP: usize = caelum_watch::MAX_LOGICAL;
/// Largest logical message the watch sends (a dictated reply).
pub const OUT_CAP: usize = 1024;
pub const DRAFT_CAP: usize = 600;

#[derive(Clone, Copy)]
pub struct Conv {
    pub handle: [u8; HANDLE_CAP],
    pub handle_len: u8,
    pub name: [u8; NAME_CAP],
    pub name_len: u8,
    pub preview: [u8; PREVIEW_CAP],
    pub preview_len: u8,
    pub unread: u32,
    pub mentions: u32,
    pub group: bool,
    pub encrypted: bool,
}

impl Conv {
    pub const fn new() -> Conv {
        Conv {
            handle: [0; HANDLE_CAP],
            handle_len: 0,
            name: [0; NAME_CAP],
            name_len: 0,
            preview: [0; PREVIEW_CAP],
            preview_len: 0,
            unread: 0,
            mentions: 0,
            group: false,
            encrypted: false,
        }
    }
    pub fn handle(&self) -> &[u8] {
        &self.handle[..self.handle_len as usize]
    }
    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("?")
    }
    pub fn preview(&self) -> &str {
        core::str::from_utf8(&self.preview[..self.preview_len as usize]).unwrap_or("")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MsgState {
    None,
    Sending,
    Sent,
    Delivered,
    Read,
    Failed,
}

impl MsgState {
    pub fn parse(field: &[u8]) -> MsgState {
        match field {
            b"sending" => MsgState::Sending,
            b"sent" => MsgState::Sent,
            b"delivered" => MsgState::Delivered,
            b"read" => MsgState::Read,
            b"failed" => MsgState::Failed,
            _ => MsgState::None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            MsgState::None => "",
            MsgState::Sending => "Sending",
            MsgState::Sent => "Sent",
            MsgState::Delivered => "Delivered",
            MsgState::Read => "Read",
            MsgState::Failed => "Failed",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Msg {
    pub handle: [u8; HANDLE_CAP],
    pub handle_len: u8,
    pub own: bool,
    pub sender: [u8; SENDER_CAP],
    pub sender_len: u8,
    pub body: [u8; BODY_CAP],
    pub body_len: u16,
    pub time: [u8; 5],
    pub time_len: u8,
    pub state: MsgState,
    pub reactions: [u8; REACTIONS_CAP],
    pub reactions_len: u8,
}

impl Msg {
    pub const fn new() -> Msg {
        Msg {
            handle: [0; HANDLE_CAP],
            handle_len: 0,
            own: false,
            sender: [0; SENDER_CAP],
            sender_len: 0,
            body: [0; BODY_CAP],
            body_len: 0,
            time: [0; 5],
            time_len: 0,
            state: MsgState::None,
            reactions: [0; REACTIONS_CAP],
            reactions_len: 0,
        }
    }
    pub fn handle(&self) -> &[u8] {
        &self.handle[..self.handle_len as usize]
    }
    pub fn sender(&self) -> &str {
        core::str::from_utf8(&self.sender[..self.sender_len as usize]).unwrap_or("")
    }
    pub fn body(&self) -> &[u8] {
        &self.body[..self.body_len as usize]
    }
    pub fn time(&self) -> &str {
        core::str::from_utf8(&self.time[..self.time_len as usize]).unwrap_or("")
    }
    pub fn reactions(&self) -> &str {
        core::str::from_utf8(&self.reactions[..self.reactions_len as usize]).unwrap_or("")
    }
}

fn store_text(src: &[u8], out: &mut [u8]) -> usize {
    sanitize_into(src, out).0
}

fn store_raw(src: &[u8], out: &mut [u8]) -> usize {
    let n = src.len().min(out.len());
    out[..n].copy_from_slice(&src[..n]);
    n
}

/// Parse an `L` list into `convs`; returns how many. A malformed tail
/// (fields running out mid-conversation) keeps what parsed whole.
pub fn parse_list(logical: &[u8], convs: &mut [Conv]) -> usize {
    let Ok((_, mut fields)) = caelum_watch::split_message(logical) else {
        return 0;
    };
    let mut count = 0usize;
    while count < convs.len() {
        let Some(handle) = next_field(&mut fields) else {
            break;
        };
        let (Some(name), Some(preview), Some(unread), Some(mentions), Some(kind), Some(enc)) = (
            next_field(&mut fields),
            next_field(&mut fields),
            next_field(&mut fields),
            next_field(&mut fields),
            next_field(&mut fields),
            next_field(&mut fields),
        ) else {
            break;
        };
        let conv = &mut convs[count];
        conv.handle_len = store_raw(handle, &mut conv.handle) as u8;
        conv.name_len = store_text(name, &mut conv.name) as u8;
        conv.preview_len = store_text(preview, &mut conv.preview) as u8;
        conv.unread = parse_number(unread);
        conv.mentions = parse_number(mentions);
        conv.group = kind == b"g";
        conv.encrypted = parse_flag(enc);
        count += 1;
    }
    count
}

/// What a `T` snapshot header said, before its messages.
pub struct ThreadHead {
    pub handle: [u8; HANDLE_CAP],
    pub handle_len: u8,
    pub name: [u8; NAME_CAP],
    pub name_len: u8,
    pub count: usize,
}

impl ThreadHead {
    pub fn handle(&self) -> &[u8] {
        &self.handle[..self.handle_len as usize]
    }
}

/// Parse a `T` thread snapshot into `msgs`, oldest first.
pub fn parse_thread(logical: &[u8], msgs: &mut [Msg]) -> Option<ThreadHead> {
    let (_, mut fields) = caelum_watch::split_message(logical).ok()?;
    let handle = next_field(&mut fields)?;
    let name = next_field(&mut fields)?;
    let mut head = ThreadHead {
        handle: [0; HANDLE_CAP],
        handle_len: 0,
        name: [0; NAME_CAP],
        name_len: 0,
        count: 0,
    };
    head.handle_len = store_raw(handle, &mut head.handle) as u8;
    head.name_len = store_text(name, &mut head.name) as u8;
    while head.count < msgs.len() {
        let Some(mhandle) = next_field(&mut fields) else {
            break;
        };
        let (Some(own), Some(sender), Some(body), Some(time), Some(state), Some(reactions)) = (
            next_field(&mut fields),
            next_field(&mut fields),
            next_field(&mut fields),
            next_field(&mut fields),
            next_field(&mut fields),
            next_field(&mut fields),
        ) else {
            break;
        };
        let msg = &mut msgs[head.count];
        msg.handle_len = store_raw(mhandle, &mut msg.handle) as u8;
        msg.own = parse_flag(own);
        msg.sender_len = store_text(sender, &mut msg.sender) as u8;
        msg.body_len = store_text(body, &mut msg.body) as u16;
        msg.time_len = store_text(time, &mut msg.time) as u8;
        msg.state = MsgState::parse(state);
        msg.reactions_len = store_text(reactions, &mut msg.reactions) as u8;
        head.count += 1;
    }
    Some(head)
}

/// The `H` hello answer.
pub struct Hello<'a> {
    pub flavour: Option<Flavour>,
    pub app_name: &'a [u8],
    pub account: &'a [u8],
    pub salt: [u8; 8],
    pub paired: bool,
}

pub fn parse_hello(logical: &[u8]) -> Option<Hello<'_>> {
    let (_, mut fields) = caelum_watch::split_message(logical).ok()?;
    let flavour = flavour_from_wire(next_field(&mut fields)?);
    let app_name = next_field(&mut fields)?;
    let account = next_field(&mut fields)?;
    let salt_field = next_field(&mut fields)?;
    let paired = parse_flag(next_field(&mut fields)?);
    let mut salt = [0u8; 8];
    if salt_field.len() == 8 {
        salt.copy_from_slice(salt_field);
    } else if paired {
        return None; // a paired session needs its salt
    }
    Some(Hello {
        flavour,
        app_name,
        account,
        salt,
        paired,
    })
}

/// The `P` pairing answer: phone public key and the six-digit code.
pub struct PairAnswer {
    pub flavour: Option<Flavour>,
    pub phone_public: [u8; 32],
    pub code: [u8; 6],
    pub code_len: u8,
}

pub fn parse_pair_answer(logical: &[u8]) -> Option<PairAnswer> {
    let (_, mut fields) = caelum_watch::split_message(logical).ok()?;
    let flavour = flavour_from_wire(next_field(&mut fields)?);
    let public = next_field(&mut fields)?;
    let code = next_field(&mut fields)?;
    if public.len() != 32 {
        return None;
    }
    let mut answer = PairAnswer {
        flavour,
        phone_public: [0; 32],
        code: [0; 6],
        code_len: 0,
    };
    answer.phone_public.copy_from_slice(public);
    answer.code_len = store_raw(code, &mut answer.code) as u8;
    Some(answer)
}

/// The `C` pairing verdict.
pub fn parse_pair_verdict(logical: &[u8]) -> Option<(Option<Flavour>, bool)> {
    let (_, mut fields) = caelum_watch::split_message(logical).ok()?;
    let flavour = flavour_from_wire(next_field(&mut fields)?);
    let kept = parse_flag(next_field(&mut fields)?);
    Some((flavour, kept))
}

/// An `N` new message. Body is empty when previews are off.
pub struct NewMessage<'a> {
    pub handle: &'a [u8],
    pub name: &'a [u8],
    pub sender: &'a [u8],
    pub body: &'a [u8],
}

pub fn parse_new_message(logical: &[u8]) -> Option<NewMessage<'_>> {
    let (_, mut fields) = caelum_watch::split_message(logical).ok()?;
    Some(NewMessage {
        handle: next_field(&mut fields)?,
        name: next_field(&mut fields)?,
        sender: next_field(&mut fields)?,
        body: next_field(&mut fields)?,
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DictationState {
    Listening,
    Draft,
    Error,
    Done,
}

pub fn parse_dictation(logical: &[u8]) -> Option<(DictationState, &[u8])> {
    let (_, mut fields) = caelum_watch::split_message(logical).ok()?;
    let state = match next_field(&mut fields)? {
        b"listening" => DictationState::Listening,
        b"draft" => DictationState::Draft,
        b"error" => DictationState::Error,
        b"done" => DictationState::Done,
        _ => return None,
    };
    Some((state, next_field(&mut fields).unwrap_or(b"")))
}

/// The one text field of an `S` status or `E` error.
pub fn parse_text(logical: &[u8]) -> &[u8] {
    match caelum_watch::split_message(logical) {
        Ok((_, mut fields)) => next_field(&mut fields).unwrap_or(b""),
        Err(_) => b"",
    }
}

// ---------------------------------------------------------------------
// Outgoing logical messages (watch -> phone). Each writes into `out`
// and returns the length, or None if it did not fit.

pub fn encode_hello(out: &mut [u8], flavour: Flavour, key_id_hex: Option<&[u8]>) -> Option<usize> {
    let mut w = caelum_watch::FieldWriter::begin(out, b'h').ok()?;
    w.text(flavour.as_str()).ok()?;
    w.text(VERSION).ok()?;
    w.field(key_id_hex.unwrap_or(b"")).ok()?;
    Some(w.len())
}

pub fn encode_pair(out: &mut [u8], flavour: Flavour, watch_public: &[u8; 32]) -> Option<usize> {
    let mut w = caelum_watch::FieldWriter::begin(out, b'p').ok()?;
    w.text(flavour.as_str()).ok()?;
    w.field(watch_public).ok()?;
    Some(w.len())
}

pub fn encode_confirm(out: &mut [u8], flavour: Flavour, confirmed: bool) -> Option<usize> {
    let mut w = caelum_watch::FieldWriter::begin(out, b'c').ok()?;
    w.text(flavour.as_str()).ok()?;
    w.flag(confirmed).ok()?;
    Some(w.len())
}

/// `l`, `x`, `s`: no fields.
pub fn encode_simple(out: &mut [u8], kind: u8) -> Option<usize> {
    let w = caelum_watch::FieldWriter::begin(out, kind).ok()?;
    Some(w.len())
}

/// `t`, `o`, `k`, `d`: one conversation handle.
pub fn encode_conv(out: &mut [u8], kind: u8, handle: &[u8]) -> Option<usize> {
    let mut w = caelum_watch::FieldWriter::begin(out, kind).ok()?;
    w.field(handle).ok()?;
    Some(w.len())
}

/// `r`: reply text to a conversation.
pub fn encode_reply(out: &mut [u8], handle: &[u8], text: &[u8]) -> Option<usize> {
    let mut w = caelum_watch::FieldWriter::begin(out, b'r').ok()?;
    w.field(handle).ok()?;
    w.field(text).ok()?;
    Some(w.len())
}

/// `a`: a tapback on one message.
pub fn encode_reaction(
    out: &mut [u8],
    handle: &[u8],
    message_handle: &[u8],
    reaction: &str,
) -> Option<usize> {
    let mut w = caelum_watch::FieldWriter::begin(out, b'a').ok()?;
    w.field(handle).ok()?;
    w.field(message_handle).ok()?;
    w.text(reaction).ok()?;
    Some(w.len())
}

/// Quick replies and tapbacks are the protocol crate's lists, so the
/// watch and phone cannot drift apart. Tapback row labels are the
/// watch's, since the emoji each sends cannot be drawn by its font.
pub use caelum_watch::{QUICK_REPLIES, TAPBACKS};

pub fn tapback_label(name: &str) -> &'static str {
    match name {
        "love" => "Love",
        "like" => "Like",
        "dislike" => "Dislike",
        "laugh" => "Laugh",
        "emphasise" => "!!",
        "question" => "?",
        _ => "?",
    }
}

// ---------------------------------------------------------------------
// Bubble layout. The panel is 466x466; bubbles live between x=36 and
// x=430 so their corners stay on the round screen. Text is 16 px
// cells, lines 20 px apart.

pub const BUBBLE_LEFT: i16 = 36;
pub const BUBBLE_RIGHT: i16 = 430;
pub const BUBBLE_COLS: usize = 18; // 18*16 = 288 px of text
pub const LINE_H: i16 = 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bubble {
    pub x: i16,
    pub width: i16,
    /// Whole row height including sender line, meta line and the gap
    /// after the bubble.
    pub height: i16,
    /// Offset of the bubble box itself within the row.
    pub box_y: i16,
    pub box_h: i16,
}

/// Lay out one message row from its wrapped line count and longest
/// line (in characters). `show_sender` adds the group sender name
/// above the bubble; `meta` adds the time/reactions/state line below.
pub fn layout_bubble(
    own: bool,
    lines: usize,
    longest_chars: usize,
    show_sender: bool,
    meta: bool,
) -> Bubble {
    let text_w = (longest_chars.min(BUBBLE_COLS) as i16) * 16;
    let width = (text_w + 24).clamp(64, BUBBLE_RIGHT - BUBBLE_LEFT);
    let x = if own {
        BUBBLE_RIGHT - width
    } else {
        BUBBLE_LEFT
    };
    let sender_h = if show_sender { LINE_H } else { 0 };
    let box_h = 12 + lines.max(1) as i16 * LINE_H;
    let meta_h = if meta { LINE_H } else { 0 };
    Bubble {
        x,
        width,
        height: sender_h + box_h + meta_h + 10,
        box_y: sender_h,
        box_h,
    }
}

/// Clamp a thread scroll offset (pixels from the top) so the viewport
/// never goes past either end. Crown-down increases it.
pub fn clamp_scroll(scroll: i32, total_h: i32, viewport_h: i32) -> i32 {
    let max = (total_h - viewport_h).max(0);
    scroll.clamp(0, max)
}

/// Selection index after a crown detent, wrapping at both ends.
pub fn move_selection(sel: usize, delta: i16, count: usize) -> usize {
    if count == 0 {
        return 0;
    }
    let n = count as i32;
    let s = sel as i32 + delta as i32;
    (((s % n) + n) % n) as usize
}

/// Total unread across the list, for the widget and titles.
pub fn total_unread(convs: &[Conv]) -> u32 {
    convs.iter().map(|c| c.unread).sum()
}

/// Widget card value: "3 unread" / "No unread" / a status word.
pub fn widget_value(unread: Option<u32>, buf: &mut [u8; 24]) -> &str {
    let text: &[u8] = match unread {
        None => b"open to connect",
        Some(0) => b"No unread",
        Some(_) => b"",
    };
    if !text.is_empty() {
        buf[..text.len()].copy_from_slice(text);
        return core::str::from_utf8(&buf[..text.len()]).unwrap_or("");
    }
    let n = unread.unwrap_or(0).min(999);
    let mut tmp = [0u8; 3];
    let mut digits = 0usize;
    let mut v = n;
    loop {
        tmp[digits] = b'0' + (v % 10) as u8;
        digits += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let mut len = 0usize;
    for i in (0..digits).rev() {
        buf[len] = tmp[i];
        len += 1;
    }
    buf[len..len + 7].copy_from_slice(b" unread");
    core::str::from_utf8(&buf[..len + 7]).unwrap_or("")
}

// ---------------------------------------------------------------------
// Screens and back navigation. BUTTON (crown press / back swipe) pops
// one screen; at a root it exits the app.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Screen {
    Flavour,
    Pairing, // gathering entropy, then waiting for the phone's half
    Sas,     // six-digit code: confirm or refuse
    List,
    Thread,
    Reply,   // dictate + quick replies (+ react to last)
    Tapback, // pick a reaction for one message
    Dictate, // listening on the phone
    Draft,   // dictated text: send, discard, again
}

impl Screen {
    /// Where back goes, or None to exit the app.
    pub fn back(self) -> Option<Screen> {
        match self {
            Screen::Flavour | Screen::List => None,
            Screen::Pairing | Screen::Sas => Some(Screen::Flavour),
            Screen::Thread => Some(Screen::List),
            Screen::Reply | Screen::Tapback => Some(Screen::Thread),
            Screen::Dictate | Screen::Draft => Some(Screen::Reply),
        }
    }
}

// ---------------------------------------------------------------------
// Persistence: one blob (Api::load/save, <=4096 B).
//   "CMSG" ver=1 flavour(0 none,1 anemo,2 vireo)
//   per flavour: present(0/1) key[32] when present
//   crc32 (4 B LE) over everything before it
// Corruption or a newer version starts fresh rather than guessing.

pub const BLOB_CAP: usize = 4 + 1 + 1 + 2 * (1 + 32) + 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stored {
    pub flavour: Option<Flavour>,
    pub keys: [Option<[u8; 32]>; 2],
}

impl Stored {
    pub const fn fresh() -> Stored {
        Stored {
            flavour: None,
            keys: [None, None],
        }
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (0u32).wrapping_sub(crc & 1));
        }
    }
    !crc
}

pub fn encode_blob(stored: &Stored, out: &mut [u8; BLOB_CAP]) -> usize {
    out[..4].copy_from_slice(b"CMSG");
    out[4] = 1;
    out[5] = match stored.flavour {
        None => 0,
        Some(Flavour::Anemo) => 1,
        Some(Flavour::Vireo) => 2,
    };
    let mut pos = 6usize;
    for key in &stored.keys {
        match key {
            Some(key) => {
                out[pos] = 1;
                out[pos + 1..pos + 33].copy_from_slice(key);
                pos += 33;
            }
            None => {
                out[pos] = 0;
                pos += 1;
            }
        }
    }
    let crc = crc32(&out[..pos]);
    out[pos..pos + 4].copy_from_slice(&crc.to_le_bytes());
    pos + 4
}

pub fn decode_blob(bytes: &[u8]) -> Stored {
    let fresh = Stored::fresh();
    if bytes.len() < 6 + 2 + 4 || &bytes[..4] != b"CMSG" || bytes[4] != 1 {
        return fresh;
    }
    let (body, crc_bytes) = bytes.split_at(bytes.len() - 4);
    if crc32(body) != u32::from_le_bytes([crc_bytes[0], crc_bytes[1], crc_bytes[2], crc_bytes[3]]) {
        return fresh;
    }
    let flavour = match body[5] {
        0 => None,
        1 => Some(Flavour::Anemo),
        2 => Some(Flavour::Vireo),
        _ => return fresh,
    };
    let mut keys = [None, None];
    let mut pos = 6usize;
    for slot in &mut keys {
        match body.get(pos) {
            Some(0) => pos += 1,
            Some(1) => {
                if pos + 33 > body.len() {
                    return fresh;
                }
                let mut key = [0u8; 32];
                key.copy_from_slice(&body[pos + 1..pos + 33]);
                *slot = Some(key);
                pos += 33;
            }
            _ => return fresh,
        }
    }
    if pos != body.len() {
        return fresh;
    }
    Stored { flavour, keys }
}

// ---------------------------------------------------------------------
// SHA-256, for the pairing seed hash. (The session/pairing
// cryptography proper is caelum-watch's.)

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub fn new() -> Sha256 {
        Sha256 {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            block: [0; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
            state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
        );
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let block = self.block;
                Self::compress(&mut self.state, &block);
                self.block_len = 0;
            }
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.block_len != 56 {
            self.update(&[0]);
        }
        // Length appended by hand so total_len bookkeeping stays out.
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.block;
        Self::compress(&mut self.state, &block);
        let mut out = [0u8; 32];
        for (i, s) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&s.to_be_bytes());
        }
        out
    }
}

#[cfg(test)]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Six-digit pairing code as "123 456" for display.
pub fn sas_display(code: &[u8], out: &mut [u8; 7]) -> usize {
    if code.len() != 6 || !code.iter().all(|b| b.is_ascii_digit()) {
        out[..7].copy_from_slice(b"--- ---");
        return 7;
    }
    out[..3].copy_from_slice(&code[..3]);
    out[3] = b' ';
    out[4..7].copy_from_slice(&code[3..]);
    7
}

// ---------------------------------------------------------------------
// Pairing entropy. The watch has no random source an app can call, so
// the pairing screen feeds everything the user does (tap position and
// timing, crown detents, motion samples) plus the clock and battery
// into a SHA-256; the digest is the 32 seed bytes for
// `caelum_watch::Pairing::from_seed`. A minimum number of deliberate
// user actions is required before pairing can proceed, so a still
// watch on a table cannot pair with predictable input.

pub const ENTROPY_ACTIONS_NEEDED: u32 = 24;

pub struct Entropy {
    hash: Sha256,
    pub actions: u32,
    last_motion: [i16; 3],
}

impl Entropy {
    pub fn new() -> Entropy {
        let mut hash = Sha256::new();
        hash.update(b"caelum-messages-pairing-v1");
        Entropy {
            hash,
            actions: 0,
            last_motion: [0; 3],
        }
    }

    fn feed(&mut self, tag: u8, values: &[i32], now_ms: u32) {
        self.hash.update(&[tag]);
        self.hash.update(&now_ms.to_le_bytes());
        for v in values {
            self.hash.update(&v.to_le_bytes());
        }
    }

    pub fn tap(&mut self, x: i16, y: i16, now_ms: u32) {
        self.feed(b't', &[x as i32, y as i32], now_ms);
        self.actions += 1;
    }

    pub fn crown(&mut self, delta: i16, now_ms: u32) {
        self.feed(b'c', &[delta as i32], now_ms);
        self.actions += 1;
    }

    /// Motion samples count only when the watch actually moved since
    /// the last batch, and never as deliberate actions: they add
    /// entropy but cannot satisfy the minimum on their own.
    pub fn motion(&mut self, accel_mg: [i16; 3], now_ms: u32) {
        let moved = (0..3).any(|i| (accel_mg[i] as i32 - self.last_motion[i] as i32).abs() > 40);
        if moved {
            self.feed(
                b'm',
                &[accel_mg[0] as i32, accel_mg[1] as i32, accel_mg[2] as i32],
                now_ms,
            );
            self.last_motion = accel_mg;
        }
    }

    /// Clock, battery and wall time: seasoning, not actions.
    pub fn season(&mut self, now_ms: u32, battery_percent: u8, time_fields: &[u8]) {
        self.feed(b's', &[battery_percent as i32], now_ms);
        self.hash.update(time_fields);
    }

    pub fn ready(&self) -> bool {
        self.actions >= ENTROPY_ACTIONS_NEEDED
    }

    /// 0..=100 progress for the pairing screen bar.
    pub fn progress_percent(&self) -> u32 {
        (self.actions * 100 / ENTROPY_ACTIONS_NEEDED).min(100)
    }

    pub fn seed(&self) -> [u8; 32] {
        self.hash.clone().finalize()
    }
}

// ---------------------------------------------------------------------
// Outgoing pacing. The channel queues four messages each way and
// `send` answers -11 when the outbox is full, so a chunked logical
// message is pumped a chunk at a time as room allows.

pub struct Outbox {
    pub kind: caelum_watch::Kind,
    pub id: u8,
    pub len: usize,
    pub next_index: u8,
    pub total: u8,
    pub active: bool,
}

impl Outbox {
    pub const fn new() -> Outbox {
        Outbox {
            kind: caelum_watch::Kind::Plain,
            id: 0,
            len: 0,
            next_index: 0,
            total: 0,
            active: false,
        }
    }

    pub fn begin(&mut self, kind: caelum_watch::Kind, id: u8, len: usize) {
        self.kind = kind;
        self.id = id;
        self.len = len;
        self.next_index = 0;
        self.total = len.div_ceil(caelum_watch::MAX_CHUNK_PAYLOAD).max(1) as u8;
        self.active = len > 0;
    }

    /// The next chunk to send, written into `out`; None when done.
    /// Call `sent()` only after the channel accepted it.
    pub fn next_chunk(
        &self,
        logical: &[u8],
        out: &mut [u8; caelum_watch::MAX_CHUNK],
    ) -> Option<usize> {
        if !self.active {
            return None;
        }
        let chunk = caelum_watch::chunk(self.kind, self.id, &logical[..self.len])
            .ok()?
            .nth(self.next_index as usize)?;
        let bytes = chunk.as_slice();
        out[..bytes.len()].copy_from_slice(bytes);
        Some(bytes.len())
    }

    pub fn sent(&mut self) {
        self.next_index += 1;
        if self.next_index >= self.total {
            self.active = false;
        }
    }
}


// ---------------------------------------------------------------------
// Screen signatures for the LVGL layer: a cheap FNV-1a hash of
// everything a screen shows, so the device code can rebuild a page
// only when what it would show has actually changed and otherwise
// send dirty-property updates (progress, status, banner) alone.

/// Fold `bytes` into a running FNV-1a hash. Start from
/// `SIGNATURE_SEED`; equal inputs in equal order give equal hashes.
pub const SIGNATURE_SEED: u64 = 0xcbf2_9ce4_8422_2325;

pub fn signature_fold(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // A separator, so ("ab", "c") and ("a", "bc") differ.
    hash ^= 0xff;
    hash.wrapping_mul(0x0000_0100_0000_01b3)
}

pub fn signature_u32(hash: u64, value: u32) -> u64 {
    signature_fold(hash, &value.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn logical(kind: u8, fields: &[&[u8]]) -> ([u8; 4096], usize) {
        let mut buf = [0u8; 4096];
        let mut w = caelum_watch::FieldWriter::begin(&mut buf, kind).unwrap();
        for f in fields {
            w.field(f).unwrap();
        }
        let len = w.len();
        (buf, len)
    }

    #[test]
    fn sanitize_keeps_ascii_and_cyrillic() {
        let mut out = [0u8; 64];
        let (n, truncated) = sanitize_into("Hi\tПривет 😀\u{1}!".as_bytes(), &mut out);
        assert!(!truncated);
        assert_eq!(&out[..n], "Hi Привет ??!".as_bytes());
    }

    #[test]
    fn sanitize_truncates_with_dots_on_char_boundary() {
        let mut out = [0u8; 8];
        let (n, truncated) = sanitize_into("Привет мир".as_bytes(), &mut out);
        assert!(truncated);
        assert_eq!(&out[..n], "Пр...".as_bytes());
        assert!(core::str::from_utf8(&out[..n]).is_ok());
    }

    #[test]
    fn sanitize_invalid_utf8_becomes_question_marks() {
        let mut out = [0u8; 16];
        let (n, _) = sanitize_into(&[b'a', 0xFF, 0xC3, b'b'], &mut out);
        assert_eq!(&out[..n], b"a??b");
    }

    #[test]
    fn wrap_counts_characters_not_bytes() {
        // 10 Cyrillic chars = 20 bytes, still one 10-cell line.
        let text = "Приветмир!".as_bytes();
        let mut lines = [(0u16, 0u16); 4];
        assert_eq!(wrap_lines(text, 10, &mut lines), 1);
        assert_eq!(wrap_lines(text, 5, &mut lines), 2);
        let (s, e) = lines[0];
        assert_eq!(char_count(&text[s as usize..e as usize]), 5);
    }

    #[test]
    fn wrap_on_word_boundaries_and_newlines() {
        let text = b"the quick brown\nfox jumps over";
        let mut lines = [(0u16, 0u16); 8];
        let n = wrap_lines(text, 10, &mut lines);
        assert_eq!(n, 4);
        let line = |i: usize| &text[lines[i].0 as usize..lines[i].1 as usize];
        assert_eq!(line(0), b"the quick");
        assert_eq!(line(1), b"brown");
        assert_eq!(line(2), b"fox jumps");
        assert_eq!(line(3), b"over");
    }

    #[test]
    fn parse_list_snapshot() {
        let (buf, len) = logical(
            b'L',
            &[
                b"1",
                "Ada".as_bytes(),
                b"see you at 6",
                b"2",
                b"1",
                b"d",
                b"1",
                b"2",
                "Team".as_bytes(),
                b"Bob: hi",
                b"0",
                b"0",
                b"g",
                b"0",
            ],
        );
        let mut convs = [Conv::new(); MAX_CONVS];
        assert_eq!(parse_list(&buf[..len], &mut convs), 2);
        assert_eq!(convs[0].name(), "Ada");
        assert_eq!(convs[0].preview(), "see you at 6");
        assert_eq!(convs[0].unread, 2);
        assert_eq!(convs[0].mentions, 1);
        assert!(!convs[0].group && convs[0].encrypted);
        assert_eq!(convs[1].name(), "Team");
        assert!(convs[1].group && !convs[1].encrypted);
        assert_eq!(total_unread(&convs[..2]), 2);
    }

    #[test]
    fn parse_list_keeps_whole_prefix_of_malformed_tail() {
        let (buf, len) = logical(
            b'L',
            &[b"1", b"Ada", b"hi", b"1", b"0", b"d", b"1", b"2", b"Bob"],
        );
        let mut convs = [Conv::new(); MAX_CONVS];
        assert_eq!(parse_list(&buf[..len], &mut convs), 1);
        assert_eq!(parse_list(b"", &mut convs), 0);
        assert_eq!(parse_list(b"L", &mut convs), 0);
    }

    #[test]
    fn parse_thread_snapshot() {
        let (buf, len) = logical(
            b'T',
            &[
                b"7",
                b"Team",
                b"101",
                b"0",
                b"Ada",
                b"hello there",
                b"09:41",
                b"",
                b"love x2",
                b"102",
                b"1",
                b"",
                b"hi!",
                b"09:42",
                b"read",
                b"",
            ],
        );
        let mut msgs = [Msg::new(); MAX_MSGS];
        let head = parse_thread(&buf[..len], &mut msgs).unwrap();
        assert_eq!(head.handle(), b"7");
        assert_eq!(&head.name[..head.name_len as usize], b"Team");
        assert_eq!(head.count, 2);
        assert!(!msgs[0].own);
        assert_eq!(msgs[0].sender(), "Ada");
        assert_eq!(msgs[0].body(), b"hello there");
        assert_eq!(msgs[0].time(), "09:41");
        assert_eq!(msgs[0].reactions(), "love x2");
        assert!(msgs[1].own);
        assert_eq!(msgs[1].state, MsgState::Read);
        assert_eq!(msgs[1].handle(), b"102");
    }

    #[test]
    fn parse_hello_pairing_and_dictation() {
        let (buf, len) = logical(
            b'H',
            &[b"vireo", b"Vireo", b"vel@example.org", &[7u8; 8], b"1"],
        );
        let hello = parse_hello(&buf[..len]).unwrap();
        assert_eq!(hello.flavour, Some(Flavour::Vireo));
        assert_eq!(hello.account, b"vel@example.org");
        assert_eq!(hello.salt, [7u8; 8]);
        assert!(hello.paired);

        // Paired without an 8-byte salt is refused.
        let (buf, len) = logical(b'H', &[b"anemo", b"Anemo", b"", b"short", b"1"]);
        assert!(parse_hello(&buf[..len]).is_none());

        let (buf, len) = logical(b'P', &[b"anemo", &[9u8; 32], b"012345"]);
        let answer = parse_pair_answer(&buf[..len]).unwrap();
        assert_eq!(answer.phone_public, [9u8; 32]);
        assert_eq!(&answer.code[..answer.code_len as usize], b"012345");

        let (buf, len) = logical(b'C', &[b"anemo", b"1"]);
        assert_eq!(
            parse_pair_verdict(&buf[..len]),
            Some((Some(Flavour::Anemo), true))
        );

        let (buf, len) = logical(b'D', &[b"draft", b"hello watch"]);
        let (state, text) = parse_dictation(&buf[..len]).unwrap();
        assert_eq!(state, DictationState::Draft);
        assert_eq!(text, b"hello watch");

        let (buf, len) = logical(b'N', &[b"3", b"Ada", b"Ada", b""]);
        let new = parse_new_message(&buf[..len]).unwrap();
        assert_eq!(new.handle, b"3");
        assert!(new.body.is_empty()); // previews off
    }

    #[test]
    fn encode_outgoing_round_trips() {
        let mut out = [0u8; 256];
        let n = encode_hello(&mut out, Flavour::Anemo, Some(b"0123456789abcdef")).unwrap();
        let (kind, mut fields) = caelum_watch::split_message(&out[..n]).unwrap();
        assert_eq!(kind, b'h');
        assert_eq!(next_field(&mut fields), Some(&b"anemo"[..]));
        assert_eq!(next_field(&mut fields), Some(VERSION.as_bytes()));
        assert_eq!(next_field(&mut fields), Some(&b"0123456789abcdef"[..]));

        let n = encode_reply(&mut out, b"7", b"on my way").unwrap();
        let (kind, mut fields) = caelum_watch::split_message(&out[..n]).unwrap();
        assert_eq!(kind, b'r');
        assert_eq!(next_field(&mut fields), Some(&b"7"[..]));
        assert_eq!(next_field(&mut fields), Some(&b"on my way"[..]));

        let n = encode_reaction(&mut out, b"7", b"101", "love").unwrap();
        let (kind, mut fields) = caelum_watch::split_message(&out[..n]).unwrap();
        assert_eq!(kind, b'a');
        assert_eq!(next_field(&mut fields), Some(&b"7"[..]));
        assert_eq!(next_field(&mut fields), Some(&b"101"[..]));
        assert_eq!(next_field(&mut fields), Some(&b"love"[..]));

        assert_eq!(encode_simple(&mut out, b'l'), Some(1));
        assert_eq!(out[0], b'l');
    }

    #[test]
    fn bubble_layout_own_right_other_left() {
        let own = layout_bubble(true, 2, 10, false, true);
        assert_eq!(own.x + own.width, BUBBLE_RIGHT);
        assert_eq!(own.width, 10 * 16 + 24);
        assert_eq!(own.height, 12 + 2 * LINE_H + LINE_H + 10);
        let other = layout_bubble(false, 1, 3, true, true);
        assert_eq!(other.x, BUBBLE_LEFT);
        assert_eq!(other.width, 72); // 3 chars + padding
        assert_eq!(other.box_y, LINE_H); // sender line above
        let wide = layout_bubble(false, 4, 40, false, false);
        assert_eq!(wide.width, BUBBLE_COLS as i16 * 16 + 24);
    }

    #[test]
    fn scroll_and_selection_clamp() {
        assert_eq!(clamp_scroll(-5, 1000, 300), 0);
        assert_eq!(clamp_scroll(900, 1000, 300), 700);
        assert_eq!(clamp_scroll(50, 200, 300), 0);
        assert_eq!(move_selection(0, -1, 8), 7);
        assert_eq!(move_selection(7, 1, 8), 0);
    }

    #[test]
    fn blob_round_trips_and_rejects_corruption() {
        let stored = Stored {
            flavour: Some(Flavour::Vireo),
            keys: [Some([1u8; 32]), None],
        };
        let mut blob = [0u8; BLOB_CAP];
        let n = encode_blob(&stored, &mut blob);
        assert!(n <= 4096);
        assert_eq!(decode_blob(&blob[..n]), stored);

        let both = Stored {
            flavour: Some(Flavour::Anemo),
            keys: [Some([2u8; 32]), Some([3u8; 32])],
        };
        let n = encode_blob(&both, &mut blob);
        assert_eq!(decode_blob(&blob[..n]), both);

        blob[10] ^= 0xFF;
        assert_eq!(decode_blob(&blob[..n]), Stored::fresh());
        assert_eq!(decode_blob(b""), Stored::fresh());
        assert_eq!(decode_blob(b"CMSG\x02"), Stored::fresh());
    }

    #[test]
    fn sha256_known_vectors() {
        // FIPS 180-4 examples.
        let empty = sha256(b"");
        assert_eq!(
            &empty[..8],
            &[0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14]
        );
        let abc = sha256(b"abc");
        assert_eq!(&abc[..8], &[0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea]);
        // Incremental updates agree with one shot, across blocks.
        let mut data = std::vec::Vec::new();
        for _ in 0..100 {
            data.extend_from_slice(b"0123456789");
        }
        let mut h = Sha256::new();
        for chunk in data.chunks(7) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), sha256(&data));
    }

    #[test]
    fn entropy_needs_deliberate_actions() {
        let mut e = Entropy::new();
        e.season(1000, 80, b"2026-12-25 16:30:00");
        for i in 0..50 {
            e.motion([i * 100, 0, 1000], 1000 + i as u32);
        }
        assert!(!e.ready(), "motion alone must not satisfy the minimum");
        for i in 0..ENTROPY_ACTIONS_NEEDED {
            if i % 2 == 0 {
                e.tap(100 + i as i16, 200, 2000 + i);
            } else {
                e.crown(1, 2000 + i);
            }
        }
        assert!(e.ready());
        assert_eq!(e.progress_percent(), 100);
        // Different action streams give different seeds.
        let mut other = Entropy::new();
        for i in 0..ENTROPY_ACTIONS_NEEDED {
            other.tap(300, 100 + i as i16, 3000 + i);
        }
        assert_ne!(e.seed(), other.seed());
    }

    #[test]
    fn sas_display_groups_digits() {
        let mut out = [0u8; 7];
        assert_eq!(sas_display(b"012345", &mut out), 7);
        assert_eq!(&out, b"012 345");
        sas_display(b"nope", &mut out);
        assert_eq!(&out, b"--- ---");
    }

    #[test]
    fn widget_value_text() {
        let mut buf = [0u8; 24];
        assert_eq!(widget_value(None, &mut buf), "open to connect");
        assert_eq!(widget_value(Some(0), &mut buf), "No unread");
        assert_eq!(widget_value(Some(3), &mut buf), "3 unread");
        assert_eq!(widget_value(Some(12345), &mut buf), "999 unread");
    }

    #[test]
    fn screens_back_navigation() {
        assert_eq!(Screen::Flavour.back(), None);
        assert_eq!(Screen::List.back(), None);
        assert_eq!(Screen::Thread.back(), Some(Screen::List));
        assert_eq!(Screen::Reply.back(), Some(Screen::Thread));
        assert_eq!(Screen::Draft.back(), Some(Screen::Reply));
        assert_eq!(Screen::Sas.back(), Some(Screen::Flavour));
    }

    #[test]
    fn outbox_paces_chunks() {
        let logical = [b'x'; 300];
        let mut outbox = Outbox::new();
        outbox.begin(caelum_watch::Kind::Encrypted, 9, logical.len());
        assert_eq!(outbox.total, 3);
        let mut chunk = [0u8; caelum_watch::MAX_CHUNK];
        let mut seen = std::vec::Vec::new();
        while let Some(n) = outbox.next_chunk(&logical, &mut chunk) {
            seen.extend_from_slice(&chunk[..n]);
            outbox.sent();
        }
        assert!(!outbox.active);
        // Reassembling the paced chunks gives the logical message back.
        let mut reassembler = caelum_watch::Reassembler::new();
        let mut complete = None;
        let mut at = 0;
        // Chunk lengths: 128, 128, 300-244+6=62.
        for len in [128usize, 128, 62] {
            if let Ok(Some(done)) = reassembler.push(&seen[at..at + len]) {
                complete = Some((done.kind, done.id, done.data.len()));
            }
            at += len;
        }
        assert_eq!(complete, Some((caelum_watch::Kind::Encrypted, 9, 300)));
    }

    #[test]
    fn quick_replies_and_tapbacks_fit_the_font() {
        for reply in QUICK_REPLIES {
            assert!(reply.is_ascii() && reply.len() <= 22);
        }
        for tapback in TAPBACKS {
            assert!(!tapback_label(tapback.name).is_empty());
        }
    }

    #[test]
    fn signature_is_stable_and_order_sensitive() {
        let a = signature_fold(signature_fold(SIGNATURE_SEED, b"ab"), b"c");
        let b = signature_fold(signature_fold(SIGNATURE_SEED, b"a"), b"bc");
        assert_ne!(a, b);
        assert_eq!(a, signature_fold(signature_fold(SIGNATURE_SEED, b"ab"), b"c"));
        assert_ne!(signature_u32(SIGNATURE_SEED, 1), signature_u32(SIGNATURE_SEED, 2));
    }
}
