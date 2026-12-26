//! The phone side of Messages on a CMF watch (`docs/watch.md`): the
//! session logic between the platform's Bluetooth link
//! ([`crate::WatchHooks`]) and the chat state. The platform moves C1
//! chunks and does the dictation; everything that knows what a chunk
//! means lives here, so Android and a future iOS shell share it.
//!
//! Conversations and messages cross by handles this module assigns,
//! never by room id or JID. After pairing, everything but the hello
//! and the pairing exchange is sealed, because the watch channel's own
//! encryption can be read by anyone in Bluetooth range. A plain
//! message that is not a hello or pairing is refused, however
//! well-formed: that is what stops a nearby stranger who read the
//! channel key from sending replies as the user.

use std::collections::HashMap;

use caelum_core::{
    AccountId, AttachmentKind, BackendEvent, Conversation, ConversationCommand, ConversationId,
    ConversationKind, Message, MessageCommand, MessageKind, MessageState, Notification, RoomEvent,
    TimelineEvent,
};
use caelum_watch::{
    Fields, Flavour, Kind, MAX_LOGICAL, Pairing, Reassembler, Role, Session, VecFieldWriter, chunk,
    key_id, long_term_key, sanitize, sas, split_message,
};
use gpui::Context;

use crate::state::ChatState;
use crate::{WatchHooks, WatchLink, WatchState, WatchTransportEvent};

/// The most conversations a list snapshot holds, and the most messages
/// a thread snapshot holds, as the protocol says.
const LIST_LIMIT: usize = 30;
const THREAD_LIMIT: usize = 30;
/// The byte budgets the protocol gives the text fields.
const NAME_BYTES: usize = 48;
const PREVIEW_BYTES: usize = 80;
const BODY_BYTES: usize = 600;
/// A new message's body in an `N`, shorter than a thread body because
/// it is a banner, not the thread.
const NOTIFY_BYTES: usize = 240;
/// How long pairing stays open after the user asks to connect a watch.
/// Long enough to find the watch and compare codes, short enough that
/// a forgotten settings page does not leave pairing open all day.
const PAIRING_OPEN_FOR: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// A pairing between the watch asking and both sides confirming the
/// code. The key is derived at once and kept only once both sides
/// confirm; until then it lives here and nowhere else.
struct PendingPairing {
    key: [u8; 32],
    code: String,
    phone_confirmed: bool,
    watch_confirmed: bool,
}

impl Drop for PendingPairing {
    fn drop(&mut self) {
        // A refused pairing's key should not linger in freed memory.
        self.key.fill(0);
        std::hint::black_box(&self.key);
    }
}

/// The watch session, owned by [`ChatState`]. It is there whether or
/// not the platform has a watch link, so the state code can ask it
/// things without checking first; without hooks it does nothing.
pub(crate) struct WatchSession {
    hooks: Option<WatchHooks>,
    reassembler: Reassembler,
    /// Counts logical messages to the watch, wrapping as the protocol
    /// allows.
    next_chunk_id: u8,
    /// The encrypted session, from a paired hello until the link goes
    /// away or the watch is forgotten.
    session: Option<Session>,
    /// A sealed message from the watch has opened in this session, so
    /// the session is known to work and a repeated hello is stale (or
    /// a stranger's) rather than a sign the answer was lost.
    session_proven: bool,
    /// The user asked to connect a watch that is not paired, and
    /// pairing has not finished or run out of time yet.
    pairing_open: bool,
    /// Which opening of pairing the timer belongs to, so an old timer
    /// does not close a newer opening.
    pairing_generation: u64,
    pairing: Option<PendingPairing>,
    /// The last hello came from a watch whose pairing this phone does
    /// not hold, so connecting again may pair it afresh instead of
    /// only reconnecting.
    hello_unpaired: bool,
    /// The thread open on the watch, which the backend keeps updated
    /// whether or not the phone shows it.
    open: Option<(AccountId, ConversationId)>,
    /// How many of the open thread's newest messages the watch has
    /// scrolled back past, in pages of [`THREAD_LIMIT`]. Zero is the
    /// end of the thread, where new messages arrive.
    open_offset: usize,
    /// Conversation handles, stable while the app runs, and the way
    /// back from them.
    handles: HashMap<(AccountId, ConversationId), u64>,
    by_handle: HashMap<u64, (AccountId, ConversationId)>,
    next_handle: u64,
    /// Message handles of the open thread, by message id and back.
    /// They stay put across snapshots while the thread is open, so a
    /// tapback tapped as a new snapshot lands still finds its message.
    message_handles: HashMap<String, u64>,
    by_message_handle: HashMap<u64, String>,
    next_message_handle: u64,
    /// The conversation a dictation is for, while one runs.
    dictating_for: Option<(AccountId, ConversationId)>,
    /// The last list and thread snapshots sent, so an event that
    /// changes nothing the watch shows does not spend Bluetooth on
    /// sending them again. An explicit request always sends.
    last_list: Option<Vec<u8>>,
    last_thread: Option<Vec<u8>>,
    /// What last went wrong here, for the settings, where the platform
    /// has nothing to say about it.
    error: Option<String>,
}

impl Default for WatchSession {
    fn default() -> Self {
        Self {
            hooks: None,
            reassembler: Reassembler::new(),
            next_chunk_id: 0,
            session: None,
            session_proven: false,
            pairing_open: false,
            pairing_generation: 0,
            pairing: None,
            hello_unpaired: false,
            open: None,
            open_offset: 0,
            handles: HashMap::new(),
            by_handle: HashMap::new(),
            next_handle: 1,
            message_handles: HashMap::new(),
            by_message_handle: HashMap::new(),
            next_message_handle: 1,
            dictating_for: None,
            last_list: None,
            last_thread: None,
            error: None,
        }
    }
}

impl WatchSession {
    /// Whether the watch is reading this conversation, so closing it
    /// on the phone must not close it at the backend.
    pub(crate) fn is_open(&self, account: &AccountId, conversation: &ConversationId) -> bool {
        self.open
            .as_ref()
            .is_some_and(|(a, c)| a == account && c == conversation)
    }

    fn handle_for(&mut self, account: &AccountId, conversation: &ConversationId) -> u64 {
        if let Some(handle) = self.handles.get(&(account.clone(), conversation.clone())) {
            return *handle;
        }
        let handle = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        self.handles
            .insert((account.clone(), conversation.clone()), handle);
        self.by_handle
            .insert(handle, (account.clone(), conversation.clone()));
        handle
    }

    fn resolve(&self, handle: u64) -> Option<(AccountId, ConversationId)> {
        self.by_handle.get(&handle).cloned()
    }

    fn message_handle_for(&mut self, message_id: &str) -> u64 {
        if let Some(handle) = self.message_handles.get(message_id) {
            return *handle;
        }
        let handle = self.next_message_handle;
        self.next_message_handle = self.next_message_handle.wrapping_add(1).max(1);
        self.message_handles.insert(message_id.to_owned(), handle);
        self.by_message_handle.insert(handle, message_id.to_owned());
        handle
    }

    /// Whether new messages show their text on the watch. The platform
    /// keeps the choice; it is read as each snapshot is built, so
    /// turning it off takes effect on the next message, not the next
    /// connection.
    fn previews(&self) -> bool {
        self.hooks
            .as_ref()
            .is_some_and(|hooks| (hooks.state)().previews)
    }

    fn enabled(&self) -> bool {
        self.hooks
            .as_ref()
            .is_some_and(|hooks| (hooks.state)().enabled)
    }

    /// Sends one logical message in the clear. Only the hello answer
    /// and the pairing exchange may go this way.
    fn send_plain(&mut self, logical: &[u8]) {
        self.send_chunks(Kind::Plain, logical);
    }

    /// Seals one logical message and sends it. Answers whether it
    /// went: without a session there is nobody to seal it for.
    fn send_sealed(&mut self, logical: &[u8]) -> bool {
        let Some(session) = &mut self.session else {
            return false;
        };
        match session.seal_vec(logical) {
            Ok(sealed) => {
                self.send_chunks(Kind::Encrypted, &sealed);
                true
            }
            Err(e) => {
                log::warn!("cannot seal a message for the watch: {e}");
                false
            }
        }
    }

    fn send_chunks(&mut self, kind: Kind, logical: &[u8]) {
        let Some(hooks) = &self.hooks else {
            return;
        };
        let id = self.next_chunk_id;
        self.next_chunk_id = self.next_chunk_id.wrapping_add(1);
        match chunk(kind, id, logical) {
            Ok(chunks) => {
                for chunk in chunks {
                    (hooks.send)(chunk.as_slice().to_vec());
                }
            }
            Err(e) => log::warn!("cannot chunk a message for the watch: {e}"),
        }
    }

    /// Ends the encrypted session and everything that belonged to it.
    /// The thread open on the watch is the caller's to close at the
    /// backend, because only the chat state knows whether the phone
    /// is showing it too.
    fn end_session(&mut self) {
        self.session = None;
        self.session_proven = false;
        self.dictating_for = None;
        self.last_list = None;
        self.last_thread = None;
        self.reassembler.reset();
    }
}

/// What a backend event means for the watch, noted before the event is
/// taken apart. See [`ChatState::watch_after_event`].
pub(crate) enum WatchUpdate {
    None,
    List,
    Thread(ConversationId),
    Notify(Notification),
}

impl WatchUpdate {
    pub(crate) fn of(event: &BackendEvent) -> Self {
        match event {
            BackendEvent::Room(
                RoomEvent::ConversationsReset(_)
                | RoomEvent::ConversationUpserted(_)
                | RoomEvent::ConversationRemoved(_),
            )
            | BackendEvent::LoggedIn { .. } => Self::List,
            BackendEvent::Timeline(
                TimelineEvent::TimelineReset { conversation, .. }
                | TimelineEvent::MessagesUpserted { conversation, .. }
                | TimelineEvent::Receipt { conversation, .. }
                | TimelineEvent::HistoryExhausted(conversation),
            ) => Self::Thread(conversation.clone()),
            BackendEvent::Timeline(TimelineEvent::HistoryPageFinished {
                conversation,
                thread: None,
                ..
            }) => Self::Thread(conversation.clone()),
            BackendEvent::Notify(notification) => Self::Notify(notification.clone()),
            _ => Self::None,
        }
    }
}

/// The flavour this app answers to on the watch.
fn flavour() -> Flavour {
    Flavour::named(caelum_core::app().slug).unwrap_or(Flavour::Anemo)
}

/// Whether a hello or pairing message is for this app. The other app
/// may have the watch connected too, and only the named one answers,
/// so the other stays silent rather than refusing.
fn for_this_app(name: &str) -> bool {
    name == caelum_core::app().slug
}

/// Randomness from the system, as the pairing exchange and the
/// session salt need. The watch has none an app can call, which is
/// why the phone chooses the salt and why pairing gathers entropy
/// from the user there.
fn random<const N: usize>() -> Option<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes)
}

/// The next text field, owned, or nothing where the message ends or
/// the field is not text. A message that does not hold what it should
/// is dropped by its caller, not guessed at.
fn text_field(fields: &mut Fields<'_>) -> Option<String> {
    fields.next_text().ok().flatten().map(str::to_owned)
}

fn number_field(fields: &mut Fields<'_>) -> Option<u64> {
    fields.next_number().ok().flatten()
}

fn flag_field(fields: &mut Fields<'_>) -> Option<bool> {
    fields.next_flag().ok().flatten()
}

fn bytes_field(fields: &mut Fields<'_>) -> Option<Vec<u8>> {
    fields.next()?.ok().map(<[u8]>::to_vec)
}

/// A logical message with its fields written, or nothing where a
/// field was too long to say, which the budgets here prevent.
fn logical(kind: u8, write: impl FnOnce(&mut VecFieldWriter)) -> Vec<u8> {
    let mut writer = VecFieldWriter::begin(kind);
    write(&mut writer);
    writer.finish()
}

/// One conversation of a list snapshot, ready to write.
struct ListRow {
    handle: u64,
    name: String,
    preview: String,
    unread: u64,
    mentions: u64,
    kind: &'static str,
    encrypted: bool,
}

fn list_row(handle: u64, conversation: &Conversation, previews: bool) -> ListRow {
    // With previews off the preview is empty, as a new message's body
    // is: the text is not sent until the thread is opened on the
    // watch. The name and the counts still are, or the list would say
    // nothing at all.
    let preview = if !previews {
        String::new()
    } else if conversation.invite.is_some() {
        "Invitation".to_owned()
    } else if conversation.contact_request {
        "Contact request".to_owned()
    } else {
        sanitize(
            conversation.last_message.as_deref().unwrap_or_default(),
            PREVIEW_BYTES,
        )
    };
    ListRow {
        handle,
        name: sanitize(&conversation.name, NAME_BYTES),
        preview,
        // Marked unread counts as unread on the watch, whose dot is
        // all it has to say so with.
        unread: conversation
            .unread
            .max(u64::from(conversation.marked_unread)),
        mentions: conversation.mentions,
        kind: match conversation.kind {
            ConversationKind::Direct => "d",
            ConversationKind::Group => "g",
        },
        encrypted: conversation.encrypted,
    }
}

fn list_message(rows: &[ListRow]) -> Vec<u8> {
    // Thirty names and previews fit one logical message as the
    // budgets stand, but the snapshot is trimmed from the end all
    // the same, so a budget change cannot make it unsendable. The
    // most recent conversations are the ones that stay.
    let mut count = rows.len();
    loop {
        let message = logical(b'L', |writer| {
            for row in &rows[..count] {
                let _ = writer.number(row.handle);
                let _ = writer.text(&row.name);
                let _ = writer.text(&row.preview);
                let _ = writer.number(row.unread);
                let _ = writer.number(row.mentions);
                let _ = writer.text(row.kind);
                let _ = writer.flag(row.encrypted);
            }
        });
        if message.len() + 64 <= MAX_LOGICAL || count <= 1 {
            return message;
        }
        count -= 1;
    }
}

/// What a message says on the watch. An attachment, a poll or a call
/// becomes words, the way a notification says it, because the watch
/// draws text and nothing else.
fn message_body(message: &Message) -> String {
    let body = message.body.trim();
    let text = match message.kind {
        MessageKind::Undecryptable => "[encrypted message]".to_owned(),
        MessageKind::Redacted => "[deleted message]".to_owned(),
        MessageKind::Call(_) => {
            if body.is_empty() {
                "[call]".to_owned()
            } else {
                format!("[call] {body}")
            }
        }
        _ if message.poll.is_some() => {
            let question = message
                .poll
                .as_ref()
                .map(|poll| poll.question.trim())
                .unwrap_or_default();
            if question.is_empty() {
                "[poll]".to_owned()
            } else {
                format!("[poll] {question}")
            }
        }
        _ if message.attachment.is_some() => {
            let attachment = message.attachment.as_ref().expect("checked above");
            let what = if attachment.voice {
                "[voice message]"
            } else if attachment.sticker {
                "[sticker]"
            } else {
                match attachment.kind {
                    AttachmentKind::Image => "[photo]",
                    AttachmentKind::Video => "[video]",
                    AttachmentKind::Audio => "[audio]",
                    AttachmentKind::File => "[file]",
                }
            };
            let more = message.more_files.len();
            let mut text = what.to_owned();
            if more > 0 {
                text.push_str(&format!(" +{more} more"));
            }
            if !body.is_empty() {
                text.push(' ');
                text.push_str(body);
            }
            text
        }
        _ if message.place().is_some() => {
            // The body of a shared place is its geo: address, which
            // says nothing on a watch.
            if body.is_empty() || body.starts_with("geo:") {
                "[place]".to_owned()
            } else {
                format!("[place] {body}")
            }
        }
        MessageKind::Emote => format!("* {body}"),
        _ => body.to_owned(),
    };
    let mut text = text;
    if message.edited && !text.is_empty() {
        text.push_str(" (edited)");
    }
    if let Some(thread) = &message.thread
        && thread.replies > 0
    {
        text.push_str(&format!(" [{} replies]", thread.replies));
    }
    sanitize(&text, BODY_BYTES)
}

/// The reactions on a message, as short text: `love x2, like`. A
/// tapback's emoji goes back to its name; any other reaction is just
/// a reaction, because the watch font cannot draw the emoji itself.
fn reactions_text(message: &Message) -> String {
    let parts: Vec<String> = message
        .reactions
        .iter()
        .map(|reaction| {
            let key = reaction.key.trim_end_matches('\u{fe0f}');
            let name = caelum_watch::TAPBACKS
                .iter()
                .find(|tapback| tapback.emoji.trim_end_matches('\u{fe0f}') == key)
                .map(|tapback| tapback.name)
                .unwrap_or("reaction");
            if reaction.count > 1 {
                format!("{name} x{}", reaction.count)
            } else {
                name.to_owned()
            }
        })
        .collect();
    sanitize(&parts.join(", "), NAME_BYTES)
}

/// How far an own message got, in the protocol's words. Someone
/// else's message has no state to show.
fn state_text(message: &Message) -> &'static str {
    if !message.own {
        return "";
    }
    match message.state {
        MessageState::Sending => "sending",
        MessageState::Sent => "sent",
        MessageState::Delivered => "delivered",
        MessageState::Read => "read",
        MessageState::Failed => "failed",
    }
}

/// "14:05" in local time, as the timeline shows it.
fn time_text(timestamp_ms: i64) -> String {
    use chrono::TimeZone as _;
    chrono::Local
        .timestamp_millis_opt(timestamp_ms)
        .single()
        .map(|t| t.format("%H:%M").to_string())
        .unwrap_or_default()
}

/// One message of a thread snapshot, ready to write.
struct ThreadRow {
    handle: u64,
    own: bool,
    sender: String,
    body: String,
    time: String,
    state: &'static str,
    reactions: String,
}

fn thread_row(handle: u64, message: &Message) -> ThreadRow {
    ThreadRow {
        handle,
        own: message.own,
        sender: sanitize(
            if message.own && message.sender_name.trim().is_empty() {
                "You"
            } else {
                &message.sender_name
            },
            NAME_BYTES,
        ),
        body: message_body(message),
        time: time_text(message.timestamp_ms),
        state: state_text(message),
        reactions: reactions_text(message),
    }
}

fn thread_message(handle: u64, name: &str, rows: &[ThreadRow]) -> Vec<u8> {
    // Thirty bodies of 600 bytes do not fit one logical message, so
    // the oldest go first until it fits. The newest are what the
    // watch is opened for; a thread of long messages shows fewer of
    // them rather than none.
    let mut first = 0;
    loop {
        let message = logical(b'T', |writer| {
            let _ = writer.number(handle);
            let _ = writer.text(&sanitize(name, NAME_BYTES));
            for row in &rows[first..] {
                let _ = writer.number(row.handle);
                let _ = writer.flag(row.own);
                let _ = writer.text(&row.sender);
                let _ = writer.text(&row.body);
                let _ = writer.text(&row.time);
                let _ = writer.text(row.state);
                let _ = writer.text(&row.reactions);
            }
        });
        if message.len() + 64 <= MAX_LOGICAL || first + 1 >= rows.len() {
            return message;
        }
        first += 1;
    }
}

impl ChatState {
    /// Has the platform's watch link, and follows what arrives from
    /// it. The pump lives here rather than in the window, as the
    /// notification pump does in the app view, because messages must
    /// reach the watch while no window is open.
    pub(crate) fn set_watch_hooks(&mut self, hooks: Option<WatchHooks>, cx: &mut Context<Self>) {
        self._watch_pump = hooks.as_ref().map(|hooks| {
            let incoming = hooks.incoming.clone();
            cx.spawn(async move |this, cx| {
                while let Ok(event) = incoming.recv().await {
                    let alive = this.update(cx, |chat, cx| {
                        chat.watch_transport_event(event, cx);
                    });
                    if alive.is_err() {
                        break;
                    }
                }
            })
        });
        self.watch.hooks = hooks;
    }

    /// How the watch stands, for the settings: the platform's state,
    /// with the pairing code and pairing standing the session logic
    /// knows added.
    pub(crate) fn watch_state(&self, hooks: &WatchHooks) -> WatchState {
        let mut state = (hooks.state)();
        state.pairing_code = self
            .watch
            .pairing
            .as_ref()
            .map(|pairing| pairing.code.clone());
        state.paired = state.paired || self.watch.session.is_some();
        if state.error.is_none() {
            state.error = self.watch.error.clone();
        }
        state
    }

    /// The user asked to connect a watch in the settings. Pairing
    /// opens with it where this phone holds no pairing for the watch
    /// that last said hello, so a watch that is not paired yet can
    /// pair while the settings show it; a paired watch only
    /// reconnects, and pairing a different one starts by forgetting
    /// the old one, so a stranger in range cannot replace the pairing
    /// while the user merely reconnects.
    pub(crate) fn watch_connect(&mut self, cx: &mut Context<Self>) {
        let Some(hooks) = self.watch.hooks.clone() else {
            return;
        };
        self.watch.error = None;
        if (hooks.key)().is_none() || self.watch.hello_unpaired {
            self.watch.pairing_open = true;
            self.watch.pairing_generation += 1;
            let generation = self.watch.pairing_generation;
            cx.spawn(async move |this, cx| {
                cx.background_executor().timer(PAIRING_OPEN_FOR).await;
                let _ = this.update(cx, |chat, cx| {
                    if chat.watch.pairing_generation == generation && chat.watch.pairing_open {
                        chat.watch.pairing_open = false;
                        chat.watch.pairing = None;
                        cx.notify();
                    }
                });
            })
            .detach();
        }
        (hooks.connect)();
        cx.notify();
    }

    pub(crate) fn watch_set_enabled(&mut self, enabled: bool, cx: &mut Context<Self>) {
        let Some(hooks) = self.watch.hooks.clone() else {
            return;
        };
        if !enabled {
            self.watch_close_thread(cx);
            self.watch.end_session();
            self.watch.pairing_open = false;
            self.watch.pairing = None;
        }
        (hooks.set_enabled)(enabled);
        cx.notify();
    }

    pub(crate) fn watch_set_previews(&mut self, previews: bool, cx: &mut Context<Self>) {
        let Some(hooks) = self.watch.hooks.clone() else {
            return;
        };
        (hooks.set_previews)(previews);
        // The list the watch shows changes with the choice, so it is
        // sent again rather than waiting for the next message.
        self.watch.last_list = None;
        self.watch_push_list(false);
        cx.notify();
    }

    /// The user forgot the watch. The key goes first, so nothing can
    /// be sealed for it from here on; the watch still holds its half
    /// until it is forgotten there, and its next hello is answered as
    /// unpaired, which is how it finds out.
    pub(crate) fn watch_forget(&mut self, cx: &mut Context<Self>) {
        let Some(hooks) = self.watch.hooks.clone() else {
            return;
        };
        self.watch_close_thread(cx);
        self.watch.end_session();
        self.watch.pairing_open = false;
        self.watch.pairing = None;
        self.watch.hello_unpaired = false;
        self.watch.error = None;
        (hooks.persist_key)(None);
        (hooks.forget)();
        cx.notify();
    }

    /// The user compared the pairing code in the settings. The
    /// pairing is kept only when the watch confirms too, whichever
    /// side confirms second finishes it.
    pub(crate) fn watch_confirm_pairing(&mut self, matches: bool, cx: &mut Context<Self>) {
        let Some(hooks) = self.watch.hooks.clone() else {
            return;
        };
        if !matches {
            self.watch_refuse_pairing();
        } else if let Some(pairing) = &mut self.watch.pairing {
            pairing.phone_confirmed = true;
            if pairing.watch_confirmed {
                self.watch_finish_pairing();
            }
        }
        (hooks.confirm_pairing)(matches);
        cx.notify();
    }

    /// Keeps a pairing both sides confirmed: the key goes to the
    /// platform to seal, and the watch is told. The encrypted session
    /// starts at the watch's next hello, which carries the key id.
    fn watch_finish_pairing(&mut self) {
        let Some(pairing) = self.watch.pairing.take() else {
            return;
        };
        self.watch.pairing_open = false;
        self.watch.hello_unpaired = false;
        self.watch.error = None;
        if let Some(hooks) = &self.watch.hooks {
            (hooks.persist_key)(Some(pairing.key));
        }
        let answer = logical(b'C', |writer| {
            let _ = writer.text(caelum_core::app().slug);
            let _ = writer.flag(true);
        });
        self.watch.send_plain(&answer);
    }

    /// Drops a pairing that is under way, and tells the watch.
    fn watch_refuse_pairing(&mut self) {
        if self.watch.pairing.take().is_none() && !self.watch.pairing_open {
            return;
        }
        self.watch.pairing_open = false;
        let answer = logical(b'C', |writer| {
            let _ = writer.text(caelum_core::app().slug);
            let _ = writer.flag(false);
        });
        self.watch.send_plain(&answer);
    }
}

impl ChatState {
    /// What arrived from the platform: a chunk, a link change, or
    /// dictation moving on.
    pub(crate) fn watch_transport_event(
        &mut self,
        event: WatchTransportEvent,
        cx: &mut Context<Self>,
    ) {
        match event {
            WatchTransportEvent::Chunk(bytes) => {
                // The channel also carries other apps' messages, and
                // those are not ours to judge: a chunk that is not a
                // C1 chunk is simply dropped.
                let complete = match self.watch.reassembler.push(&bytes) {
                    Ok(Some(complete)) => Some((complete.kind, complete.data.to_vec())),
                    Ok(None) => None,
                    Err(e) => {
                        log::debug!("dropping a chunk from the watch: {e}");
                        None
                    }
                };
                if let Some((kind, data)) = complete {
                    self.watch_logical(kind, &data, cx);
                }
            }
            WatchTransportEvent::LinkState(link) => {
                if link != WatchLink::Connected {
                    // The session belongs to the connection. The watch
                    // says hello again when it comes back, with a new
                    // salt, so no counter or replay survives the gap.
                    self.watch_close_thread(cx);
                    self.watch.end_session();
                }
                cx.notify();
            }
            WatchTransportEvent::Dictation { state, text } => {
                if self.watch.dictating_for.is_some() {
                    let draft = logical(b'D', |writer| {
                        let _ = writer.text(state.as_str());
                        let _ = writer.text(&sanitize(&text, BODY_BYTES));
                    });
                    self.watch.send_sealed(&draft);
                    if matches!(
                        state,
                        crate::WatchDictation::Done | crate::WatchDictation::Error
                    ) {
                        self.watch.dictating_for = None;
                    }
                }
            }
        }
    }

    /// One logical message from the watch, whole.
    fn watch_logical(&mut self, kind: Kind, data: &[u8], cx: &mut Context<Self>) {
        match kind {
            Kind::Plain => {
                let Ok((message, mut fields)) = split_message(data) else {
                    return;
                };
                match message {
                    b'h' => self.watch_hello(&mut fields, cx),
                    b'p' => self.watch_pairing_offer(&mut fields, cx),
                    b'c' => self.watch_pairing_confirmed(&mut fields, cx),
                    // Everything else crosses sealed, or not at all.
                    _ => log::debug!("refusing a plain watch message of type {}", message as char),
                }
            }
            Kind::Encrypted => {
                let Some(session) = &mut self.watch.session else {
                    log::debug!("dropping a sealed watch message with no session");
                    return;
                };
                let opened = match session.open_vec(data) {
                    Ok(opened) => opened,
                    Err(e) => {
                        log::debug!("dropping a sealed watch message: {e}");
                        return;
                    }
                };
                self.watch.session_proven = true;
                let Ok((message, mut fields)) = split_message(&opened) else {
                    return;
                };
                self.watch_command(message, &mut fields, cx);
            }
        }
    }

    /// The watch opened Messages, or chose this app there, and says
    /// hello until it is answered. The answer starts the encrypted
    /// session where a pairing is held, with a fresh salt every time,
    /// so a hello repeated because the answer was lost still works
    /// and a replayed sealed message never does.
    fn watch_hello(&mut self, fields: &mut Fields<'_>, cx: &mut Context<Self>) {
        let Some(name) = text_field(fields) else {
            return;
        };
        if !for_this_app(&name) {
            return;
        }
        let _version = text_field(fields);
        let claimed = text_field(fields).unwrap_or_default();
        if !self.watch.enabled() {
            return;
        }
        let key = self.watch.hooks.as_ref().and_then(|hooks| (hooks.key)());
        let paired_key =
            key.filter(|key| std::str::from_utf8(&key_id(key)).is_ok_and(|id| id == claimed));
        if paired_key.is_some() && self.watch.session.is_some() && self.watch.session_proven {
            // The session is known to work, so this hello is the tail
            // of the watch's retries, or a stranger's. Answering it
            // would restart a working session for either.
            return;
        }
        let Some(salt) = random::<8>() else {
            self.watch.error =
                Some("This phone could not get randomness for the watch link.".to_owned());
            cx.notify();
            return;
        };
        self.watch.hello_unpaired = paired_key.is_none();
        let label = self
            .active()
            .map(|account| {
                account
                    .display_name
                    .clone()
                    .unwrap_or_else(|| account.user_id.clone())
            })
            .unwrap_or_default();
        let answer = logical(b'H', |writer| {
            let _ = writer.text(caelum_core::app().slug);
            let _ = writer.text(caelum_core::app().name);
            let _ = writer.text(&sanitize(&label, NAME_BYTES));
            let _ = writer.field(&salt);
            let _ = writer.flag(paired_key.is_some());
        });
        // A new hello is a new session, and the thread the watch had
        // open belongs to the old one.
        self.watch_close_thread(cx);
        self.watch.end_session();
        if let Some(key) = paired_key {
            self.watch.session = Some(Session::new(key, salt, Role::Phone));
        }
        self.watch.send_plain(&answer);
        if self.watch.session.is_some() {
            // The list at once, so the watch's first screen is the
            // conversations rather than a wait. It asks again with
            // `l` where this did not arrive.
            self.watch_push_list(true);
        }
        cx.notify();
    }

    /// The watch's half of a pairing exchange. It is taken only while
    /// the settings show pairing open, which the user opened by
    /// asking to connect a watch; at any other time a stranger in
    /// range could otherwise start one.
    fn watch_pairing_offer(&mut self, fields: &mut Fields<'_>, cx: &mut Context<Self>) {
        let Some(name) = text_field(fields) else {
            return;
        };
        if !for_this_app(&name) || !self.watch.pairing_open || !self.watch.enabled() {
            return;
        }
        let Some(watch_public) =
            bytes_field(fields).and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
        else {
            return;
        };
        let Some(seed) = random::<32>() else {
            self.watch.error =
                Some("This phone could not get randomness to pair the watch.".to_owned());
            cx.notify();
            return;
        };
        let pairing = Pairing::from_seed(seed);
        let phone_public = pairing.public_key();
        let shared = match pairing.shared_secret(&watch_public) {
            Ok(shared) => shared,
            Err(e) => {
                log::warn!("refusing a watch pairing key: {e}");
                self.watch.error = Some(
                    "The watch offered a pairing key that cannot be trusted, so pairing \
                     stopped."
                        .to_owned(),
                );
                self.watch_refuse_pairing();
                cx.notify();
                return;
            }
        };
        let key = long_term_key(&shared, flavour(), &watch_public, &phone_public);
        let code = String::from_utf8_lossy(&sas(&shared, flavour(), &watch_public, &phone_public))
            .into_owned();
        self.watch.pairing = Some(PendingPairing {
            key,
            code: code.clone(),
            phone_confirmed: false,
            watch_confirmed: false,
        });
        self.watch.error = None;
        let answer = logical(b'P', |writer| {
            let _ = writer.text(caelum_core::app().slug);
            let _ = writer.field(&phone_public);
            let _ = writer.text(&code);
        });
        self.watch.send_plain(&answer);
        cx.notify();
    }

    /// The user confirmed, or refused, the code on the watch.
    fn watch_pairing_confirmed(&mut self, fields: &mut Fields<'_>, cx: &mut Context<Self>) {
        let Some(name) = text_field(fields) else {
            return;
        };
        if !for_this_app(&name) {
            return;
        }
        let Some(confirmed) = flag_field(fields) else {
            return;
        };
        if !confirmed {
            self.watch_refuse_pairing();
            cx.notify();
            return;
        }
        if let Some(pairing) = &mut self.watch.pairing {
            pairing.watch_confirmed = true;
            if pairing.phone_confirmed {
                self.watch_finish_pairing();
            }
        }
        cx.notify();
    }
}

impl ChatState {
    /// One sealed command from the watch. Handles it no longer knows
    /// get an error in words for the user, not a guess.
    fn watch_command(&mut self, message: u8, fields: &mut Fields<'_>, cx: &mut Context<Self>) {
        match message {
            b'l' => self.watch_push_list(true),
            b't' => {
                let Some(place) = number_field(fields).and_then(|h| self.watch.resolve(h)) else {
                    self.watch_send_error("That conversation is no longer there.");
                    return;
                };
                self.watch_open_thread(place.0, place.1, cx);
            }
            b'o' => {
                let Some(place) = number_field(fields).and_then(|h| self.watch.resolve(h)) else {
                    self.watch_send_error("That conversation is no longer there.");
                    return;
                };
                if self.watch.open.as_ref() != Some(&place) {
                    self.watch_open_thread(place.0, place.1, cx);
                    return;
                }
                // A page further back. The backend loads older history
                // and the thread is sent again as it arrives; what is
                // already here goes at once, so the watch is not left
                // waiting on a page that turns out to be the start.
                self.watch.open_offset += THREAD_LIMIT;
                if let Some(account) = self.account_mut(&place.0) {
                    let timeline = account.timelines.entry(place.1.clone());
                    if !timeline.at_start {
                        timeline.loading_older = true;
                        account.send(ConversationCommand::LoadOlder(place.1.clone()));
                    }
                }
                self.watch_push_thread(true);
            }
            b'x' => {
                self.watch_close_thread(cx);
                if self.watch.dictating_for.take().is_some()
                    && let Some(hooks) = &self.watch.hooks
                {
                    (hooks.stop_dictate)();
                }
            }
            b'r' => {
                let Some(place) = number_field(fields).and_then(|h| self.watch.resolve(h)) else {
                    self.watch_send_error("That conversation is no longer there.");
                    return;
                };
                let Some(text) = text_field(fields) else {
                    return;
                };
                if text.trim().is_empty() {
                    self.watch_send_error("Nothing to send.");
                    return;
                }
                let Some(account) = self.account(&place.0) else {
                    self.watch_send_error("That account is no longer signed in.");
                    return;
                };
                // A plain send, not a notification reply: the watch
                // answers conversations whether or not a notification
                // for them is still active, and the notification path
                // refuses when none is. Marking read is separate, as
                // answering from the watch should.
                account.send(MessageCommand::SendText {
                    conversation: place.1.clone(),
                    body: text.trim().to_owned(),
                    reply_to: None,
                    mentions: Vec::new(),
                    thread: None,
                });
                account.send(ConversationCommand::MarkRead(place.1));
                self.watch_send_status("Sent");
            }
            b'k' => {
                let Some(place) = number_field(fields).and_then(|h| self.watch.resolve(h)) else {
                    self.watch_send_error("That conversation is no longer there.");
                    return;
                };
                self.notification_mark_read(place.0, place.1, None, cx);
            }
            b'a' => {
                let Some(place) = number_field(fields).and_then(|h| self.watch.resolve(h)) else {
                    self.watch_send_error("That conversation is no longer there.");
                    return;
                };
                let Some(message_id) = number_field(fields)
                    .and_then(|h| self.watch.by_message_handle.get(&h).cloned())
                else {
                    self.watch_send_error("That message is no longer there.");
                    return;
                };
                let Some(reaction) = text_field(fields) else {
                    return;
                };
                let Some(tapback) = caelum_watch::tapback(&reaction) else {
                    self.watch_send_error("That reaction is not one the phone knows.");
                    return;
                };
                if let Some(account) = self.account(&place.0) {
                    account.send(MessageCommand::ToggleReaction {
                        conversation: place.1,
                        message_id,
                        key: tapback.emoji.to_owned(),
                    });
                }
            }
            b'd' => {
                let Some(place) = number_field(fields).and_then(|h| self.watch.resolve(h)) else {
                    self.watch_send_error("That conversation is no longer there.");
                    return;
                };
                // The phone dictates, because the watch has no
                // microphone an FMC app can use. The draft comes back
                // for the user to send or discard; it is never sent
                // by itself.
                self.watch.dictating_for = Some(place);
                if let Some(hooks) = &self.watch.hooks {
                    (hooks.dictate)();
                }
            }
            b's' => {
                if let Some(hooks) = &self.watch.hooks {
                    (hooks.stop_dictate)();
                }
            }
            _ => log::debug!("ignoring a watch command of type {}", message as char),
        }
        cx.notify();
    }

    fn watch_send_status(&mut self, text: &str) {
        let status = logical(b'S', |writer| {
            let _ = writer.text(&sanitize(text, PREVIEW_BYTES));
        });
        self.watch.send_sealed(&status);
    }

    fn watch_send_error(&mut self, text: &str) {
        let error = logical(b'E', |writer| {
            let _ = writer.text(&sanitize(text, PREVIEW_BYTES));
        });
        self.watch.send_sealed(&error);
    }

    /// Opens a thread on the watch: the backend keeps it updated, and
    /// its last messages go over. The phone's own open conversation
    /// does not move.
    fn watch_open_thread(
        &mut self,
        account_id: AccountId,
        conversation: ConversationId,
        cx: &mut Context<Self>,
    ) {
        if self.watch.is_open(&account_id, &conversation) {
            self.watch.open_offset = 0;
            self.watch_push_thread(true);
            return;
        }
        self.watch_close_thread(cx);
        let Some(account) = self.account_mut(&account_id) else {
            self.watch_send_error("That account is no longer signed in.");
            return;
        };
        account.send(ConversationCommand::OpenConversation(conversation.clone()));
        if account.protocol.capabilities().fresh_timelines {
            // As opening on the phone does: a fresh Matrix timeline
            // starts with only what sync delivered, so a page of
            // history is asked for or the thread looks nearly empty.
            let timeline = account.timelines.entry(conversation.clone());
            timeline.at_start = false;
            timeline.loading_older = true;
            account.send(ConversationCommand::LoadOlder(conversation.clone()));
        }
        self.watch.open = Some((account_id, conversation));
        self.watch.open_offset = 0;
        self.watch.last_thread = None;
        self.watch_push_thread(true);
    }

    /// The thread closed on the watch, or the session ended. The
    /// backend stops updating it unless the phone is showing it too.
    fn watch_close_thread(&mut self, _cx: &mut Context<Self>) {
        let Some((account_id, conversation)) = self.watch.open.take() else {
            return;
        };
        self.watch.open_offset = 0;
        self.watch.message_handles.clear();
        self.watch.by_message_handle.clear();
        self.watch.last_thread = None;
        if !self.is_open(&account_id, &conversation)
            && let Some(account) = self.account(&account_id)
        {
            account.send(ConversationCommand::CloseConversation(conversation));
        }
    }

    /// The active account changed on the phone, and the watch lists
    /// the active account's conversations.
    pub(crate) fn watch_account_switched(&mut self, cx: &mut Context<Self>) {
        if let Some((account_id, _)) = &self.watch.open
            && Some(account_id) != self.active_account.as_ref()
        {
            self.watch_close_thread(cx);
        }
        self.watch_push_list(false);
    }

    /// An account is going away. Its handles go with it, so a reply
    /// from the watch cannot find its way to a conversation of an
    /// account that is no longer there.
    pub(crate) fn watch_account_removed(&mut self, id: &AccountId, cx: &mut Context<Self>) {
        if self
            .watch
            .open
            .as_ref()
            .is_some_and(|(account_id, _)| account_id == id)
        {
            self.watch_close_thread(cx);
        }
        self.watch
            .handles
            .retain(|(account_id, _), _| account_id != id);
        self.watch
            .by_handle
            .retain(|_, (account_id, _)| account_id != id);
    }

    /// What a backend event means for the watch, once the event is in
    /// the state. Only the active account is listed on the watch, so
    /// another account's changes stay on the phone.
    pub(crate) fn watch_after_event(
        &mut self,
        account_id: &AccountId,
        update: WatchUpdate,
        cx: &mut Context<Self>,
    ) {
        if self.watch.session.is_none() {
            return;
        }
        match update {
            WatchUpdate::None => {}
            WatchUpdate::List => {
                if self.active_account.as_ref() == Some(account_id) {
                    self.watch_push_list(false);
                }
            }
            WatchUpdate::Thread(conversation) => {
                if self.watch.is_open(account_id, &conversation) {
                    // Scrolled back, the watch keeps the page it is
                    // reading; new messages wait at the end of the
                    // thread rather than moving it under the user.
                    if self.watch.open_offset == 0 {
                        self.watch_push_thread(false);
                    }
                }
                if self.active_account.as_ref() == Some(account_id) {
                    self.watch_push_list(false);
                }
            }
            WatchUpdate::Notify(notification) => {
                self.watch_notify(account_id, &notification);
                if self.active_account.as_ref() == Some(account_id) {
                    self.watch_push_list(false);
                }
            }
        }
        let _ = cx;
    }

    /// A new message, as a banner on the watch. With previews off its
    /// body is empty: it still counts as unread there, and its text
    /// is not sent until the thread is opened.
    fn watch_notify(&mut self, account_id: &AccountId, notification: &Notification) {
        if self.active_account.as_ref() != Some(account_id)
            || notification.call
            || notification.actionable
            || self.watch.is_open(account_id, &notification.conversation)
        {
            // Calls and invitations are the stock notifications' and
            // the list's business; a message in the thread the watch
            // is reading arrives in the thread itself.
            return;
        }
        let handle = self
            .watch
            .handle_for(account_id, &notification.conversation);
        let body = if self.watch.previews() {
            sanitize(&notification.text, NOTIFY_BYTES)
        } else {
            String::new()
        };
        let banner = logical(b'N', |writer| {
            let _ = writer.number(handle);
            let _ = writer.text(&sanitize(&notification.title, NAME_BYTES));
            let _ = writer.text(&sanitize(
                notification.sender.as_deref().unwrap_or_default(),
                NAME_BYTES,
            ));
            let _ = writer.text(&body);
        });
        self.watch.send_sealed(&banner);
    }

    /// Sends the conversation list, unless the watch already has this
    /// exact one and did not ask for it again.
    fn watch_push_list(&mut self, force: bool) {
        if self.watch.session.is_none() {
            return;
        }
        let Some(account_id) = self.active_account.clone() else {
            return;
        };
        let previews = self.watch.previews();
        let conversations: Vec<Conversation> = self.listed().take(LIST_LIMIT).cloned().collect();
        let rows: Vec<ListRow> = conversations
            .iter()
            .map(|conversation| {
                let handle = self.watch.handle_for(&account_id, &conversation.id);
                list_row(handle, conversation, previews)
            })
            .collect();
        let message = list_message(&rows);
        if !force && self.watch.last_list.as_ref() == Some(&message) {
            return;
        }
        if self.watch.send_sealed(&message) {
            self.watch.last_list = Some(message);
        }
    }

    /// Sends the thread open on the watch, unless it already has this
    /// exact snapshot and did not ask for it again.
    fn watch_push_thread(&mut self, force: bool) {
        if self.watch.session.is_none() {
            return;
        }
        let Some((account_id, conversation)) = self.watch.open.clone() else {
            return;
        };
        let Some(account) = self.account(&account_id) else {
            return;
        };
        let name = account
            .conversations
            .get(&conversation)
            .map(|c| c.name.clone())
            .unwrap_or_default();
        let messages: Vec<Message> = account
            .timelines
            .get(&conversation)
            .map(|timeline| {
                let all = timeline.messages();
                let end = all.len().saturating_sub(self.watch.open_offset);
                let start = end.saturating_sub(THREAD_LIMIT);
                all[start..end].to_vec()
            })
            .unwrap_or_default();
        let handle = self.watch.handle_for(&account_id, &conversation);
        let rows: Vec<ThreadRow> = messages
            .iter()
            .map(|message| {
                let handle = self.watch.message_handle_for(&message.id);
                thread_row(handle, message)
            })
            .collect();
        let message = thread_message(handle, &name, &rows);
        if !force && self.watch.last_thread.as_ref() == Some(&message) {
            return;
        }
        if self.watch.send_sealed(&message) {
            self.watch.last_thread = Some(message);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caelum_core::{Attachment, ConversationKind, Poll, Reaction, Storage};
    use gpui::{AppContext as _, TestAppContext};
    use std::sync::{Arc, Mutex};

    fn conversation(name: &str, preview: &str) -> Conversation {
        let mut conversation =
            Conversation::new(name.to_lowercase(), name, ConversationKind::Direct);
        conversation.last_message = Some(preview.to_owned());
        conversation.unread = 2;
        conversation.mentions = 1;
        conversation.encrypted = true;
        conversation
    }

    /// The fields of a logical message, as text, for reading a
    /// snapshot back the way the watch does.
    fn fields_of(message: &[u8]) -> (u8, Vec<String>) {
        let (kind, fields) = split_message(message).unwrap();
        let fields = fields
            .map(|field| String::from_utf8_lossy(field.unwrap()).into_owned())
            .collect();
        (kind, fields)
    }

    #[test]
    fn a_list_snapshot_names_conversations_by_handle() {
        let rows = [list_row(
            7,
            &conversation("Juliet", "see you at eight"),
            true,
        )];
        let (kind, fields) = fields_of(&list_message(&rows));
        assert_eq!(kind, b'L');
        assert_eq!(
            fields,
            ["7", "Juliet", "see you at eight", "2", "1", "d", "1"]
        );
    }

    #[test]
    fn previews_off_empties_the_list_preview() {
        let row = list_row(1, &conversation("Juliet", "see you at eight"), false);
        assert_eq!(row.preview, "");
        // The name and the counts still cross, or the list says
        // nothing at all.
        assert_eq!(row.name, "Juliet");
        assert_eq!(row.unread, 2);
    }

    #[test]
    fn a_thread_snapshot_carries_bubbles_and_state() {
        let mut theirs = Message::text("m1", "juliet@example.net", "hello “there”", 0);
        theirs.sender_name = "Juliet".into();
        theirs.reactions = vec![Reaction {
            key: "❤️".into(),
            count: 2,
            own: false,
        }];
        let mut own = Message::text("m2", "me@example.net", "on my way", 60_000);
        own.own = true;
        own.state = MessageState::Read;
        let rows = [thread_row(1, &theirs), thread_row(2, &own)];
        let (kind, fields) = fields_of(&thread_message(9, "Juliet", &rows));
        assert_eq!(kind, b'T');
        assert_eq!(fields[0], "9");
        assert_eq!(fields[1], "Juliet");
        // Smart punctuation is folded to what the watch font draws.
        assert_eq!(fields[5], "hello \"there\"");
        assert_eq!(fields[8], "love x2");
        assert_eq!(fields[10], "1");
        assert_eq!(fields[14], "read");
    }

    #[test]
    fn attachments_and_polls_become_words() {
        let mut photo = Message::text("m1", "a@example.net", "look", 0);
        photo.attachment = Some(Attachment {
            kind: AttachmentKind::Image,
            ..Default::default()
        });
        assert_eq!(message_body(&photo), "[photo] look");

        let mut voice = Message::text("m2", "a@example.net", "", 0);
        voice.attachment = Some(Attachment {
            kind: AttachmentKind::Audio,
            voice: true,
            ..Default::default()
        });
        assert_eq!(message_body(&voice), "[voice message]");

        let mut poll = Message::text("m3", "a@example.net", "", 0);
        poll.poll = Some(Poll {
            question: "Tea or coffee?".into(),
            answers: Vec::new(),
            max_selections: 1,
            disclosed: false,
            ended: false,
            voters: 0,
        });
        assert_eq!(message_body(&poll), "[poll] Tea or coffee?");

        let mut hidden = Message::text("m4", "a@example.net", "secret", 0);
        hidden.kind = MessageKind::Undecryptable;
        assert_eq!(message_body(&hidden), "[encrypted message]");
    }

    #[test]
    fn a_long_thread_snapshot_still_fits_one_logical_message() {
        let rows: Vec<ThreadRow> = (0..THREAD_LIMIT)
            .map(|n| {
                let message =
                    Message::text(format!("m{n}"), "a@example.net", "x".repeat(600), n as i64);
                thread_row(n as u64 + 1, &message)
            })
            .collect();
        let message = thread_message(1, "Juliet", &rows);
        assert!(message.len() + 64 <= MAX_LOGICAL);
        // The newest message is the one that stays.
        let (_, fields) = fields_of(&message);
        assert!(fields.iter().any(|field| field == "30"));
    }

    #[test]
    fn handles_are_stable_and_unknown_ones_resolve_to_nothing() {
        let mut session = WatchSession::default();
        let account = AccountId("local".into());
        let juliet = ConversationId("juliet@example.net".into());
        let romeo = ConversationId("romeo@example.net".into());
        let first = session.handle_for(&account, &juliet);
        assert_eq!(session.handle_for(&account, &juliet), first);
        assert_ne!(session.handle_for(&account, &romeo), first);
        assert_eq!(session.resolve(first), Some((account, juliet)));
        assert_eq!(session.resolve(999), None);
        let message = session.message_handle_for("m1");
        assert_eq!(session.message_handle_for("m1"), message);
    }

    #[test]
    fn only_this_app_answers_its_hello() {
        // Tests start no app, so this is Anemo.
        assert!(for_this_app("anemo"));
        assert!(!for_this_app("vireo"));
        assert!(!for_this_app(""));
    }

    /// Hooks that record what the phone sends, with a pairing already
    /// kept, as the platform would hold it.
    fn fake_hooks(
        key: [u8; 32],
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    ) -> (WatchHooks, async_channel::Sender<WatchTransportEvent>) {
        let (incoming_tx, incoming) = async_channel::unbounded();
        let hooks = WatchHooks {
            state: Arc::new(|| WatchState {
                enabled: true,
                link: WatchLink::Connected,
                watch_name: Some("CMF Watch Pro 3".into()),
                paired: true,
                pairing_code: None,
                previews: false,
                error: None,
            }),
            set_enabled: Arc::new(|_| {}),
            connect: Arc::new(|| {}),
            forget: Arc::new(|| {}),
            set_previews: Arc::new(|_| {}),
            confirm_pairing: Arc::new(|_| {}),
            dictate: Arc::new(|| {}),
            stop_dictate: Arc::new(|| {}),
            send: Arc::new(move |chunk| sent.lock().unwrap().push(chunk)),
            key: Arc::new(move || Some(key)),
            persist_key: Arc::new(|_| {}),
            incoming,
        };
        (hooks, incoming_tx)
    }

    fn chunks_of(kind: Kind, id: u8, logical: &[u8]) -> Vec<Vec<u8>> {
        chunk(kind, id, logical)
            .unwrap()
            .map(|chunk| chunk.as_slice().to_vec())
            .collect()
    }

    /// The logical messages the phone sent, reassembled, in order.
    fn sent_messages(sent: &Arc<Mutex<Vec<Vec<u8>>>>) -> Vec<(Kind, Vec<u8>)> {
        let mut reassembler = Reassembler::new();
        let mut messages = Vec::new();
        for bytes in sent.lock().unwrap().iter() {
            if let Ok(Some(complete)) = reassembler.push(bytes) {
                messages.push((complete.kind, complete.data.to_vec()));
            }
        }
        messages
    }

    #[gpui::test]
    fn a_paired_hello_lists_conversations_and_a_reply_sends(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new(dir.path(), false).unwrap();
        let chat = cx.new(|cx| ChatState::new(storage, cx));
        let key = [7u8; 32];
        let sent = Arc::new(Mutex::new(Vec::new()));
        let (hooks, _incoming) = fake_hooks(key, sent.clone());
        let commands = chat.update(cx, |chat, cx| {
            chat.set_watch_hooks(Some(hooks), cx);
            let juliet = conversation("Juliet", "see you at eight");
            let (_id, commands) = chat.add_offline_account(
                caelum_core::Protocol::Matrix,
                "@me:example.org",
                vec![BackendEvent::Room(RoomEvent::ConversationsReset(vec![
                    juliet,
                ]))],
                cx,
            );
            commands
        });

        // The watch says hello for this app, naming the pairing.
        let hello = logical(b'h', |writer| {
            let _ = writer.text("anemo");
            let _ = writer.text("0.1.0");
            let _ = writer.text(std::str::from_utf8(&key_id(&key)).unwrap());
        });
        chat.update(cx, |chat, cx| {
            for bytes in chunks_of(Kind::Plain, 0, &hello) {
                chat.watch_transport_event(WatchTransportEvent::Chunk(bytes), cx);
            }
        });

        // The answer is plain and says paired; the list after it is
        // sealed, and opens with the watch's half of the session.
        let messages = sent_messages(&sent);
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].0, Kind::Plain);
        let (kind, fields) = fields_of(&messages[0].1);
        assert_eq!(kind, b'H');
        assert_eq!(fields[0], "anemo");
        assert_eq!(fields[4], "1");
        let salt: [u8; 8] = {
            let (_, mut raw) = split_message(&messages[0].1).unwrap();
            let _ = text_field(&mut raw);
            let _ = text_field(&mut raw);
            let _ = text_field(&mut raw);
            bytes_field(&mut raw).unwrap().try_into().unwrap()
        };
        let mut watch_side = Session::new(key, salt, Role::Watch);
        assert_eq!(messages[1].0, Kind::Encrypted);
        let list = watch_side.open_vec(&messages[1].1).unwrap();
        let (kind, fields) = fields_of(&list);
        assert_eq!(kind, b'L');
        assert_eq!(fields[1], "Juliet");
        // Previews are off, so the preview does not cross.
        assert_eq!(fields[2], "");
        let handle: u64 = fields[0].parse().unwrap();

        // A reply crosses sealed and is sent as a plain message, not
        // a notification reply, so it works with the conversation
        // closed on the phone and no notification active.
        let reply = logical(b'r', |writer| {
            let _ = writer.number(handle);
            let _ = writer.text("on my way");
        });
        let sealed = watch_side.seal_vec(&reply).unwrap();
        chat.update(cx, |chat, cx| {
            for bytes in chunks_of(Kind::Encrypted, 0, &sealed) {
                chat.watch_transport_event(WatchTransportEvent::Chunk(bytes), cx);
            }
        });
        let sent_commands: Vec<_> = std::iter::from_fn(|| commands.try_recv().ok()).collect();
        assert!(
            sent_commands.iter().any(|command| matches!(
                command,
                caelum_core::BackendCommand::Message(
                    MessageCommand::SendText { body, .. }
                ) if body == "on my way"
            )),
            "commands: {sent_commands:?}"
        );

        // The same reply in the clear is refused: a stranger who read
        // the channel key must not be able to send as the user.
        chat.update(cx, |chat, cx| {
            for bytes in chunks_of(Kind::Plain, 1, &reply) {
                chat.watch_transport_event(WatchTransportEvent::Chunk(bytes), cx);
            }
        });
        assert!(matches!(
            commands.try_recv(),
            Err(async_channel::TryRecvError::Empty)
        ));

        // And a hello for the other app is ignored in silence.
        let before = sent.lock().unwrap().len();
        let other = logical(b'h', |writer| {
            let _ = writer.text("vireo");
            let _ = writer.text("0.1.0");
            let _ = writer.text("");
        });
        chat.update(cx, |chat, cx| {
            for bytes in chunks_of(Kind::Plain, 2, &other) {
                chat.watch_transport_event(WatchTransportEvent::Chunk(bytes), cx);
            }
        });
        assert_eq!(sent.lock().unwrap().len(), before);
    }
}
