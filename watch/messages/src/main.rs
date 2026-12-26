// Messages on the wrist: Anemo (Matrix) and Vireo (XMPP) conversations
// the way iMessage works on an Apple Watch, with the phone app as the
// companion. The phone holds the accounts and the end-to-end
// encryption; this app shows the snapshots it is sent over the C1
// protocol (docs/watch.md), encrypted again inside the FMC channel
// because that channel's key is readable in Bluetooth range.
//
// Layout follows the app guide: pure logic in `mod logic` (host
// tests), everything that touches `Api` in `mod device`, compiled
// only for the watch (and the simulator). Native LVGL widgets
// through ABI 1.2, in the stock look; no canvas drawing.

// wp2_sim: the same device code runs in the host simulator.
#![cfg_attr(
    any(target_os = "none", wp2_sim),
    no_main,
    cfg_attr(target_os = "none", no_std)
)]

#[cfg_attr(not(target_os = "none"), allow(dead_code))]
mod logic;

#[cfg(not(any(target_os = "none", wp2_sim)))]
fn main() {}

#[cfg(any(target_os = "none", wp2_sim))]
mod device {
    use crate::logic::{
        decode_blob, encode_blob, encode_confirm, encode_conv, encode_hello, encode_pair,
        encode_reaction, encode_reply, encode_simple, flavour_index, flavour_label,
        flavour_protocol, parse_dictation, parse_hello, parse_list, parse_new_message,
        parse_pair_answer, parse_pair_verdict, parse_text, parse_thread, sanitize_into,
        sas_display, total_unread, widget_value, Conv, DictationState, Entropy, Flavour, Msg,
        Outbox, Screen, Stored, BLOB_CAP, DRAFT_CAP, HANDLE_CAP, LOGICAL_CAP, MAX_CONVS,
        MAX_MSGS, NAME_CAP, OUT_CAP, QUICK_REPLIES, TAPBACKS,
    };
    use cmf_wp2_app::{Api, BUTTON, CROWN, LV, MESSAGE, MOTION, MSG_MAX, PAUSE, RESUME};

    cmf_wp2_app::entry!(main);
    cmf_wp2_app::bitmaps!(); // bitmaps/*.png, generated src/bitmaps.gen.rs
    cmf_wp2_app::app_icon!(); // needs icon.svg next to Cargo.toml
    cmf_wp2_app::app_features!(cmf_wp2_app::WIDGET);

    const HZ: u16 = 31; // the stock motor PWM frequency

    // Bounded stores live in statics, not on the 8 KiB stack: the
    // reassembler alone is ~8.2 KiB, the plaintext snapshot buffer
    // another 8 KiB. Single app thread, so the unsafe accessors
    // below never race.
    static mut CONVS: [Conv; MAX_CONVS] = [Conv::new(); MAX_CONVS];
    static mut MSGS: [Msg; MAX_MSGS] = [Msg::new(); MAX_MSGS];
    // Reassembler::new is not const, so it is made on first use.
    static mut REASSEMBLER: Option<caelum_watch::Reassembler> = None;
    static mut PLAIN_IN: [u8; LOGICAL_CAP] = [0; LOGICAL_CAP];
    static mut OUT_LOGICAL: [u8; OUT_CAP] = [0; OUT_CAP];
    static mut OUT_WIRE: [u8; OUT_CAP + 20] = [0; OUT_CAP + 20];
    static mut PEND_LOGICAL: [u8; OUT_CAP] = [0; OUT_CAP];
    static mut DRAFT: [u8; DRAFT_CAP] = [0; DRAFT_CAP];
    static mut DRAFT_DISP: [u8; DRAFT_CAP] = [0; DRAFT_CAP];
    static mut LADDER: Option<caelum_watch::Ladder> = None;

    fn convs() -> &'static mut [Conv; MAX_CONVS] {
        unsafe { &mut *core::ptr::addr_of_mut!(CONVS) }
    }
    fn msgs() -> &'static mut [Msg; MAX_MSGS] {
        unsafe { &mut *core::ptr::addr_of_mut!(MSGS) }
    }
    fn reassembler() -> &'static mut caelum_watch::Reassembler {
        let slot = unsafe { &mut *core::ptr::addr_of_mut!(REASSEMBLER) };
        slot.get_or_insert_with(caelum_watch::Reassembler::new)
    }
    fn plain_in() -> &'static mut [u8; LOGICAL_CAP] {
        unsafe { &mut *core::ptr::addr_of_mut!(PLAIN_IN) }
    }
    fn out_logical() -> &'static mut [u8; OUT_CAP] {
        unsafe { &mut *core::ptr::addr_of_mut!(OUT_LOGICAL) }
    }
    fn out_wire() -> &'static mut [u8; OUT_CAP + 20] {
        unsafe { &mut *core::ptr::addr_of_mut!(OUT_WIRE) }
    }
    fn pend_logical() -> &'static mut [u8; OUT_CAP] {
        unsafe { &mut *core::ptr::addr_of_mut!(PEND_LOGICAL) }
    }
    fn draft_buf() -> &'static mut [u8; DRAFT_CAP] {
        unsafe { &mut *core::ptr::addr_of_mut!(DRAFT) }
    }
    fn draft_disp() -> &'static mut [u8; DRAFT_CAP] {
        unsafe { &mut *core::ptr::addr_of_mut!(DRAFT_DISP) }
    }
    fn ladder() -> &'static mut Option<caelum_watch::Ladder> {
        unsafe { &mut *core::ptr::addr_of_mut!(LADDER) }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum PairStage {
        Gathering,
        // The key exchange is computed a few bits per frame: one
        // whole scalar multiplication blocks the event loop for
        // seconds on this watch, and the system kills the app.
        ComputingPublic,
        WaitingPhone,   // p sent, P not yet here
        ComputingShared,
        WaitingVerdict, // c sent, C not yet here
    }

    struct App {
        screen: Screen,
        stored: Stored,
        flavour: Option<Flavour>,
        session: Option<caelum_watch::Session>,
        hello_answered: bool,
        account: [[u8; 48]; 2],
        account_len: [u8; 2],
        app_name: [[u8; 24]; 2],
        app_name_len: [u8; 2],
        suppress_pairing: bool,
        // Conversation list
        conv_count: usize,
        list_loaded: bool,
        // Open thread
        thread_handle: [u8; HANDLE_CAP],
        thread_handle_len: u8,
        thread_name: [u8; NAME_CAP],
        thread_name_len: u8,
        thread_group: bool,
        msg_count: usize,
        thread_loaded: bool,
        mark_read_pending: bool,
        loading_older: bool,
        last_older_req: u32,
        // Reply / tapback
        tapback_handle: [u8; HANDLE_CAP],
        tapback_handle_len: u8,
        // Dictation draft (raw text in DRAFT, display copy in DRAFT_DISP)
        draft_len: usize,
        draft_disp_len: usize,
        // Pairing
        entropy: Entropy,
        pair_stage: PairStage,
        pair_seed: Option<[u8; 32]>,
        phone_public: [u8; 32],
        phone_code: [u8; 6],
        phone_code_len: u8,
        watch_public: [u8; 32],
        pending_key: Option<[u8; 32]>,
        sas_code: [u8; 6],
        pair_sent_at: u32,
        // Banner (new message) and status line
        banner: [u8; 96],
        banner_len: usize,
        banner_until: u32,
        banner_handle: [u8; HANDLE_CAP],
        banner_handle_len: u8,
        status: [u8; 96],
        status_len: usize,
        status_until: u32,
        status_error: bool,
        // Link plumbing
        outbox: Outbox,
        out_id: u8,
        pend_len: usize,
        pend_plain: bool,
        pend_active: bool,
        last_hello: u32,
        // Vibrate pattern, keep-screen, widget
        vib_stage: u8,
        vib_pulses_left: u8,
        vib_deadline: Option<u32>,
        keep_until: Option<u32>,
        widget_buf: [u8; 24],
        widget_len: usize,
        dirty: bool,
    }

    impl App {
        fn new(stored: Stored) -> App {
            App {
                screen: if stored.flavour.is_some() {
                    Screen::List
                } else {
                    Screen::Flavour
                },
                flavour: stored.flavour,
                stored,
                session: None,
                hello_answered: false,
                account: [[0; 48]; 2],
                account_len: [0; 2],
                app_name: [[0; 24]; 2],
                app_name_len: [0; 2],
                suppress_pairing: false,
                conv_count: 0,
                list_loaded: false,
                thread_handle: [0; HANDLE_CAP],
                thread_handle_len: 0,
                thread_name: [0; NAME_CAP],
                thread_name_len: 0,
                thread_group: false,
                msg_count: 0,
                thread_loaded: false,
                mark_read_pending: false,
                loading_older: false,
                last_older_req: 0,
                tapback_handle: [0; HANDLE_CAP],
                tapback_handle_len: 0,
                draft_len: 0,
                draft_disp_len: 0,
                entropy: Entropy::new(),
                pair_stage: PairStage::Gathering,
                pair_seed: None,
                phone_public: [0; 32],
                phone_code: [b'0'; 6],
                phone_code_len: 0,
                watch_public: [0; 32],
                pending_key: None,
                sas_code: [b'0'; 6],
                pair_sent_at: 0,
                banner: [0; 96],
                banner_len: 0,
                banner_until: 0,
                banner_handle: [0; HANDLE_CAP],
                banner_handle_len: 0,
                status: [0; 96],
                status_len: 0,
                status_until: 0,
                status_error: false,
                outbox: Outbox::new(),
                out_id: 0,
                pend_len: 0,
                pend_plain: true,
                pend_active: false,
                last_hello: 0,
                vib_stage: 0,
                vib_pulses_left: 0,
                vib_deadline: None,
                keep_until: None,
                widget_buf: [0; 24],
                widget_len: 0,
                dirty: true,
            }
        }

        fn thread_handle(&self) -> &[u8] {
            &self.thread_handle[..self.thread_handle_len as usize]
        }

        fn save_blob(&self, api: &Api) {
            let mut blob = [0u8; BLOB_CAP];
            let n = encode_blob(&self.stored, &mut blob);
            api.save(&blob[..n]);
        }

        fn set_status(&mut self, api: &Api, text: &[u8], error: bool, ms: u32) {
            let (n, _) = sanitize_into(text, &mut self.status);
            self.status_len = n;
            self.status_error = error;
            self.status_until = api.now().wrapping_add(ms);
            self.dirty = true;
        }

        fn keep_screen(&mut self, api: &Api) {
            api.keep_screen_on(true);
            self.keep_until = Some(api.now().wrapping_add(60_000));
        }

        // ---- sending -------------------------------------------------

        /// Send the logical message already encoded in OUT_LOGICAL.
        /// Plain for hello/pairing, sealed for everything else. If a
        /// chunked message is still going out, this one queues behind
        /// it (one deep; user-paced commands never need more).
        fn send_logical(&mut self, api: &Api, plain: bool, len: usize) {
            if len == 0 || len > OUT_CAP {
                return;
            }
            if self.outbox.active {
                pend_logical()[..len].copy_from_slice(&out_logical()[..len]);
                self.pend_len = len;
                self.pend_plain = plain;
                self.pend_active = true;
                return;
            }
            self.start_send(api, plain, len);
        }

        fn start_send(&mut self, api: &Api, plain: bool, len: usize) {
            let wire_len = if plain {
                out_wire()[..len].copy_from_slice(&out_logical()[..len]);
                len
            } else {
                let Some(session) = &mut self.session else {
                    self.set_status(api, b"Not connected to phone", true, 4000);
                    return;
                };
                // Seal from a copy: seal reads the message while
                // writing the wire buffer.
                let mut plain_copy = [0u8; OUT_CAP];
                plain_copy[..len].copy_from_slice(&out_logical()[..len]);
                match session.seal(&plain_copy[..len], out_wire()) {
                    Ok(n) => n,
                    Err(_) => {
                        // Counter exhausted or a broken session: a
                        // fresh hello brings a fresh salt.
                        self.session = None;
                        self.hello_answered = false;
                        self.last_hello = api.now().wrapping_sub(3000);
                        self.set_status(api, b"Reconnecting to phone", true, 4000);
                        return;
                    }
                }
            };
            self.out_id = self.out_id.wrapping_add(1);
            let kind = if plain {
                caelum_watch::Kind::Plain
            } else {
                caelum_watch::Kind::Encrypted
            };
            self.outbox.begin(kind, self.out_id, wire_len);
            self.pump(api);
        }

        /// Push queued chunks out as the channel takes them. -11 is
        /// outbox-full (retry on the next tick); -107 is no host,
        /// which the hello retry already covers, so drop quietly.
        fn pump(&mut self, api: &Api) {
            while self.outbox.active {
                let mut chunk = [0u8; MSG_MAX];
                let Some(n) = self.outbox.next_chunk(out_wire(), &mut chunk) else {
                    self.outbox.active = false;
                    break;
                };
                match api.send(&chunk[..n]) {
                    0 => self.outbox.sent(),
                    -11 => break,
                    _ => {
                        self.outbox.active = false;
                        break;
                    }
                }
            }
            if !self.outbox.active && self.pend_active {
                self.pend_active = false;
                let len = self.pend_len;
                let plain = self.pend_plain;
                out_logical()[..len].copy_from_slice(&pend_logical()[..len]);
                self.start_send(api, plain, len);
            }
        }

        fn send_hello(&mut self, api: &Api) {
            let Some(flavour) = self.flavour else { return };
            if self.outbox.active {
                return; // retry tick will come back for it
            }
            self.last_hello = api.now();
            let key_id = self.stored.keys[flavour_index(flavour)]
                .as_ref()
                .map(|key| caelum_watch::key_id(key));
            if let Some(len) =
                encode_hello(out_logical(), flavour, key_id.as_ref().map(|id| &id[..]))
            {
                self.send_logical(api, true, len);
            }
        }

        fn send_simple(&mut self, api: &Api, kind: u8) {
            if let Some(len) = encode_simple(out_logical(), kind) {
                self.send_logical(api, false, len);
            }
        }

        fn send_conv(&mut self, api: &Api, kind: u8, handle: &[u8]) {
            let mut handle_copy = [0u8; HANDLE_CAP];
            let n = handle.len().min(HANDLE_CAP);
            handle_copy[..n].copy_from_slice(&handle[..n]);
            if let Some(len) = encode_conv(out_logical(), kind, &handle_copy[..n]) {
                self.send_logical(api, false, len);
            }
        }

        fn request_list(&mut self, api: &Api) {
            if self.session.is_some() {
                self.send_simple(api, b'l');
            }
        }

        // ---- flavour / pairing --------------------------------------

        fn choose_flavour(&mut self, api: &Api, flavour: Flavour) {
            if self.flavour != Some(flavour) {
                self.session = None;
                self.hello_answered = false;
                self.list_loaded = false;
                self.conv_count = 0;
                reassembler().reset();
            }
            self.flavour = Some(flavour);
            self.suppress_pairing = false;
            if self.stored.flavour != Some(flavour) {
                self.stored.flavour = Some(flavour);
                self.save_blob(api);
            }
            self.screen = Screen::List;
            self.dirty = true;
            self.send_hello(api);
        }

        fn forget_pairing(&mut self, api: &Api) {
            let Some(flavour) = self.flavour else { return };
            self.stored.keys[flavour_index(flavour)] = None;
            self.session = None;
            self.hello_answered = false;
            self.suppress_pairing = true;
            self.save_blob(api);
            self.set_status(api, b"Pairing forgotten on watch", false, 4000);
            self.dirty = true;
        }

        fn enter_pairing(&mut self, api: &Api) {
            self.screen = Screen::Pairing;
            self.pair_stage = PairStage::Gathering;
            self.pair_seed = None;
            self.pending_key = None;
            api.accelerometer(true);
            self.keep_screen(api);
            self.dirty = true;
        }

        fn leave_pairing(&mut self, api: &Api) {
            api.accelerometer(false);
        }

        fn start_pairing(&mut self, api: &Api) {
            let Some(flavour) = self.flavour else { return };
            if !self.entropy.ready() || self.pair_stage != PairStage::Gathering {
                return;
            }
            // Season with clock/battery/wall time at the last moment.
            let battery = api.battery().map(|b| b.percent).unwrap_or(0);
            let mut time_fields = [0u8; 16];
            if let Some(t) = api.time() {
                time_fields[..2].copy_from_slice(&t.year.to_le_bytes());
                time_fields[2] = t.month;
                time_fields[3] = t.day;
                time_fields[4] = t.hour;
                time_fields[5] = t.minute;
                time_fields[6] = t.second;
                time_fields[7..9].copy_from_slice(&t.millis.to_le_bytes());
            }
            self.entropy.season(api.now(), battery, &time_fields);
            let seed = self.entropy.seed();
            self.pair_seed = Some(seed);
            *ladder() = Some(caelum_watch::Ladder::public_key(seed));
            self.pair_stage = PairStage::ComputingPublic;
            self.pair_sent_at = api.now();
            self.set_status(api, b"Making the pairing key", false, 60_000);
            self.dirty = true;
            let _ = flavour;
        }

        /// One slice of pairing computation, called every frame while
        /// a ladder is running. Four bits a frame keeps each slice
        /// short; the whole exchange takes a second or two of frames
        /// with the progress bar moving, instead of one long block.
        fn pair_step(&mut self, api: &Api) {
            let Some(running) = ladder().as_mut() else { return };
            if !running.step(4) {
                self.dirty = true;
                return;
            }
            let Some(result) = ladder().take().and_then(|done| done.finish()) else {
                return;
            };
            let Some(flavour) = self.flavour else { return };
            match self.pair_stage {
                PairStage::ComputingPublic => {
                    self.watch_public = result;
                    self.pair_stage = PairStage::WaitingPhone;
                    self.pair_sent_at = api.now();
                    if let Some(len) =
                        encode_pair(out_logical(), flavour, &self.watch_public)
                    {
                        self.send_logical(api, true, len);
                    }
                    self.set_status(
                        api,
                        b"Open Watch settings on the phone",
                        false,
                        10_000,
                    );
                }
                PairStage::ComputingShared => {
                    if result == [0u8; 32] {
                        self.refuse_pairing(api, b"Pairing refused: bad phone key");
                        return;
                    }
                    let code = caelum_watch::sas(
                        &result,
                        flavour,
                        &self.watch_public,
                        &self.phone_public,
                    );
                    if code[..] != self.phone_code[..self.phone_code_len as usize] {
                        // The code the phone sent is not the code this
                        // exchange derives: someone is in the middle, or
                        // the phone is broken. Refuse without asking.
                        self.refuse_pairing(api, b"Codes did not match - refused");
                        self.start_vibrate(api, 2);
                        return;
                    }
                    self.sas_code = code;
                    self.pending_key = Some(caelum_watch::long_term_key(
                        &result,
                        flavour,
                        &self.watch_public,
                        &self.phone_public,
                    ));
                    self.pair_stage = PairStage::Gathering;
                    self.screen = Screen::Sas;
                    self.keep_screen(api);
                }
                _ => {}
            }
            self.dirty = true;
        }

        fn refuse_pairing(&mut self, api: &Api, why: &[u8]) {
            if let Some(flavour) = self.flavour {
                if let Some(len) = encode_confirm(out_logical(), flavour, false) {
                    self.send_logical(api, true, len);
                }
            }
            self.pair_seed = None;
            self.pending_key = None;
            self.leave_pairing(api);
            self.screen = Screen::Flavour;
            self.set_status(api, why, true, 6000);
            self.dirty = true;
        }

        fn confirm_pairing(&mut self, api: &Api) {
            let Some(flavour) = self.flavour else { return };
            self.pair_stage = PairStage::WaitingVerdict;
            self.pair_sent_at = api.now();
            if let Some(len) = encode_confirm(out_logical(), flavour, true) {
                self.send_logical(api, true, len);
            }
            self.set_status(api, b"Confirm on the phone too", false, 15_000);
            self.dirty = true;
        }

        // ---- thread actions ------------------------------------------

        fn open_thread(&mut self, api: &Api, handle: &[u8], name: &[u8], group: bool) {
            let n = handle.len().min(HANDLE_CAP);
            self.thread_handle[..n].copy_from_slice(&handle[..n]);
            self.thread_handle_len = n as u8;
            let (name_len, _) = sanitize_into(name, &mut self.thread_name);
            self.thread_name_len = name_len as u8;
            self.thread_group = group;
            self.msg_count = 0;
            self.thread_loaded = false;
            self.mark_read_pending = true;
            self.loading_older = false;
            self.screen = Screen::Thread;
            self.banner_len = 0;
            self.keep_screen(api);
            self.dirty = true;
            let handle_copy = self.thread_handle;
            let handle_len = self.thread_handle_len as usize;
            self.send_conv(api, b't', &handle_copy[..handle_len]);
        }

        fn close_thread(&mut self, api: &Api) {
            self.send_simple(api, b'x');
            self.screen = Screen::List;
            self.dirty = true;
            self.request_list(api);
        }

        fn send_reply(&mut self, api: &Api, text: &[u8]) {
            let mut text_copy = [0u8; DRAFT_CAP];
            let n = text.len().min(DRAFT_CAP);
            text_copy[..n].copy_from_slice(&text[..n]);
            let handle = self.thread_handle;
            let handle_len = self.thread_handle_len as usize;
            if let Some(len) = encode_reply(out_logical(), &handle[..handle_len], &text_copy[..n]) {
                self.send_logical(api, false, len);
            }
            self.screen = Screen::Thread;
            self.dirty = true;
        }

        fn send_reaction(&mut self, api: &Api, name: &str) {
            let handle = self.thread_handle;
            let handle_len = self.thread_handle_len as usize;
            let msg_handle = self.tapback_handle;
            let msg_len = self.tapback_handle_len as usize;
            if let Some(len) = encode_reaction(
                out_logical(),
                &handle[..handle_len],
                &msg_handle[..msg_len],
                name,
            ) {
                self.send_logical(api, false, len);
            }
            self.screen = Screen::Thread;
            self.set_status(api, b"Reaction sent", false, 3000);
            self.dirty = true;
        }

        fn start_dictation(&mut self, api: &Api) {
            let handle = self.thread_handle;
            let handle_len = self.thread_handle_len as usize;
            self.send_conv(api, b'd', &handle[..handle_len]);
            self.screen = Screen::Dictate;
            self.keep_screen(api);
            self.dirty = true;
        }

        // ---- vibrate --------------------------------------------------

        fn start_vibrate(&mut self, api: &Api, pulses: u8) {
            self.vib_pulses_left = pulses;
            self.pulse_on(api);
        }

        fn pulse_on(&mut self, api: &Api) {
            if api.vibrate(650, HZ) == 0 {
                self.vib_stage = 1;
                self.vib_deadline = Some(api.now().wrapping_add(120));
            } else {
                api.vibrate(0, HZ);
                self.vib_stage = 0;
                self.vib_deadline = None;
            }
        }

        fn vib_tick(&mut self, api: &Api) {
            match self.vib_stage {
                1 => {
                    api.vibrate(0, HZ);
                    self.vib_pulses_left = self.vib_pulses_left.saturating_sub(1);
                    if self.vib_pulses_left > 0 {
                        self.vib_stage = 2;
                        self.vib_deadline = Some(api.now().wrapping_add(120));
                    } else {
                        self.vib_stage = 0;
                        self.vib_deadline = None;
                    }
                }
                2 => self.pulse_on(api),
                _ => self.vib_deadline = None,
            }
        }

        fn stop_vibrate(&mut self, api: &Api) {
            api.vibrate(0, HZ);
            self.vib_stage = 0;
            self.vib_pulses_left = 0;
            self.vib_deadline = None;
        }

        fn update_widget(&mut self, api: &Api) {
            let unread = if self.list_loaded {
                Some(total_unread(&convs()[..self.conv_count]))
            } else {
                None
            };
            let mut tmp = [0u8; 24];
            let value = widget_value(unread, &mut tmp);
            if value.as_bytes() == &self.widget_buf[..self.widget_len] {
                return;
            }
            let n = value.len();
            let mut store = [0u8; 24];
            store[..n].copy_from_slice(value.as_bytes());
            if let Ok(text) = core::str::from_utf8(&store[..n]) {
                api.widget("Messages", text);
            }
            self.widget_buf = store;
            self.widget_len = n;
        }
    }

    impl App {
        // ---- incoming -------------------------------------------------

        fn drain(&mut self, api: &Api) {
            loop {
                let mut copy = [0u8; MSG_MAX];
                let n = {
                    let mut buf = [0u8; MSG_MAX];
                    match api.recv(&mut buf) {
                        Some(m) => {
                            copy[..m.len()].copy_from_slice(m);
                            m.len()
                        }
                        None => break,
                    }
                };
                // A Complete borrows the reassembler's buffer, so the
                // logical message is copied (plain) or opened
                // (sealed) into PLAIN_IN while the borrow lasts,
                // before the next chunk can overwrite it.
                let mut plain_len: Option<usize> = None;
                let mut was_encrypted = false;
                match reassembler().push(&copy[..n]) {
                    Ok(Some(complete)) => match complete.kind {
                        caelum_watch::Kind::Plain => {
                            let len = complete.data.len();
                            plain_in()[..len].copy_from_slice(complete.data);
                            plain_len = Some(len);
                        }
                        caelum_watch::Kind::Encrypted => {
                            was_encrypted = true;
                            if let Some(session) = &mut self.session {
                                if let Ok(len) = session.open(complete.data, plain_in()) {
                                    plain_len = Some(len);
                                }
                            }
                        }
                    },
                    _ => {}
                }
                if let Some(len) = plain_len {
                    self.handle_logical(api, was_encrypted, len);
                }
            }
        }

        fn handle_logical(&mut self, api: &Api, encrypted: bool, len: usize) {
            if len == 0 {
                return;
            }
            let kind = plain_in()[0];
            // Only the hello and pairing exchange cross in the clear;
            // anything else plain, and any of those sealed, is not
            // from a companion that speaks C1: ignore it.
            match (encrypted, kind) {
                (false, b'H') => self.on_hello(api, len),
                (false, b'P') => self.on_pair_answer(api, len),
                (false, b'C') => self.on_pair_verdict(api, len),
                (true, b'L') => {
                    self.conv_count = parse_list(&plain_in()[..len], convs());
                    self.list_loaded = true;
                    self.dirty = true;
                }
                (true, b'T') => self.on_thread(api, len),
                (true, b'N') => self.on_new_message(api, len),
                (true, b'D') => self.on_dictation(api, len),
                (true, b'S') => {
                    let text = parse_text(&plain_in()[..len]).to_vec_small();
                    self.set_status(api, &text, false, 4000);
                }
                (true, b'E') => {
                    let text = parse_text(&plain_in()[..len]).to_vec_small();
                    self.set_status(api, &text, true, 6000);
                    self.start_vibrate(api, 1);
                    if self.pair_stage == PairStage::WaitingPhone {
                        // e.g. pairing is not open in phone settings.
                        self.pair_stage = PairStage::Gathering;
                        self.pair_seed = None;
                    }
                }
                _ => {}
            }
            self.update_widget(api);
        }

        fn on_hello(&mut self, api: &Api, len: usize) {
            let Some(hello) = parse_hello(&plain_in()[..len]) else {
                return;
            };
            let Some(flavour) = self.flavour else { return };
            if hello.flavour != Some(flavour) {
                return; // the other phone app answering; not ours
            }
            let idx = flavour_index(flavour);
            let (account_len, _) = sanitize_into(hello.account, &mut self.account[idx]);
            self.account_len[idx] = account_len as u8;
            let (app_name_len, _) = sanitize_into(hello.app_name, &mut self.app_name[idx]);
            self.app_name_len[idx] = app_name_len as u8;
            self.hello_answered = true;
            let key = self.stored.keys[idx];
            if hello.paired {
                if let Some(key) = key {
                    self.session = Some(caelum_watch::Session::new(
                        key,
                        hello.salt,
                        caelum_watch::Role::Watch,
                    ));
                    if matches!(self.screen, Screen::Flavour | Screen::Pairing | Screen::Sas) {
                        self.leave_pairing(api);
                        self.screen = Screen::List;
                    }
                    self.dirty = true;
                    // Fresh session: refresh what is on screen.
                    if self.screen == Screen::Thread && self.thread_handle_len > 0 {
                        let handle = self.thread_handle;
                        let handle_len = self.thread_handle_len as usize;
                        self.send_conv(api, b't', &handle[..handle_len]);
                    } else {
                        self.request_list(api);
                    }
                    return;
                }
            }
            // Not paired (or the phone thinks we are and we have no
            // key): pairing is the way forward.
            self.session = None;
            if self.suppress_pairing {
                self.screen = Screen::Flavour;
                self.dirty = true;
            } else if self.screen != Screen::Sas {
                self.enter_pairing(api);
            }
        }

        fn on_pair_answer(&mut self, api: &Api, len: usize) {
            if self.pair_stage != PairStage::WaitingPhone {
                return;
            }
            let Some(answer) = parse_pair_answer(&plain_in()[..len]) else {
                return;
            };
            let Some(flavour) = self.flavour else { return };
            if answer.flavour != Some(flavour) {
                return;
            }
            let Some(seed) = self.pair_seed else { return };
            self.phone_public = answer.phone_public;
            self.phone_code = [b'0'; 6];
            let code_len = (answer.code_len as usize).min(6);
            self.phone_code[..code_len].copy_from_slice(&answer.code[..code_len]);
            self.phone_code_len = code_len as u8;
            *ladder() = Some(caelum_watch::Ladder::shared_secret(
                seed,
                answer.phone_public,
            ));
            self.pair_stage = PairStage::ComputingShared;
            self.pair_sent_at = api.now();
            self.set_status(api, b"Checking the phone key", false, 60_000);
            self.dirty = true;
        }

        fn on_pair_verdict(&mut self, api: &Api, len: usize) {
            let Some((flavour, kept)) = parse_pair_verdict(&plain_in()[..len]) else {
                return;
            };
            if flavour != self.flavour || self.pair_stage != PairStage::WaitingVerdict {
                return;
            }
            self.leave_pairing(api);
            self.pair_seed = None;
            self.pair_stage = PairStage::Gathering;
            if kept {
                if let (Some(flavour), Some(key)) = (self.flavour, self.pending_key.take()) {
                    self.stored.keys[flavour_index(flavour)] = Some(key);
                    self.stored.flavour = Some(flavour);
                    self.save_blob(api);
                }
                self.session = None;
                self.hello_answered = false;
                self.entropy = Entropy::new();
                self.screen = Screen::List;
                self.set_status(api, b"Paired", false, 4000);
                self.send_hello(api);
            } else {
                self.pending_key = None;
                self.screen = Screen::Flavour;
                self.set_status(api, b"Pairing refused on phone", true, 6000);
            }
            self.dirty = true;
        }

        fn on_thread(&mut self, api: &Api, len: usize) {
            let was_loaded = self.thread_loaded;
            let Some(head) = parse_thread(&plain_in()[..len], msgs()) else {
                return;
            };
            if head.handle() != self.thread_handle() {
                return; // a thread we have already left
            }
            self.msg_count = head.count;
            self.thread_name = head.name;
            self.thread_name_len = head.name_len;
            self.thread_loaded = true;
            let _ = was_loaded;
            self.loading_older = false;
            // The conversation is read now that its snapshot is here;
            // k goes out after the draw that shows it (see the loop).
            self.mark_read_pending = true;
            for conv in convs()[..self.conv_count].iter_mut() {
                if conv.handle() == head.handle() {
                    conv.unread = 0;
                    conv.mentions = 0;
                }
            }
            self.dirty = true;
            let _ = api;
        }

        fn on_new_message(&mut self, api: &Api, len: usize) {
            let Some(new) = parse_new_message(&plain_in()[..len]) else {
                return;
            };
            let handle = new.handle.to_vec_small();
            let name = new.name.to_vec_small();
            let sender = new.sender.to_vec_small();
            let body = new.body.to_vec_small();
            if matches!(self.screen, Screen::Pairing | Screen::Sas) {
                return; // do not interrupt pairing; list refreshes after
            }
            if self.screen == Screen::Thread && handle.as_slice() == self.thread_handle() {
                // Already looking at it; the thread snapshot follows.
                // Mark read once it lands (on_thread does).
                return;
            }
            self.start_vibrate(api, 2);
            self.keep_screen(api);
            // Banner: "Ada: see you at 6", or just the name when
            // previews are off and the body is empty.
            let mut banner = [0u8; 96];
            let mut at = 0usize;
            let who = if sender.is_empty() { &name } else { &sender };
            let (n, _) = sanitize_into(who, &mut banner[at..]);
            at += n;
            if !body.is_empty() && at + 2 < banner.len() {
                banner[at..at + 2].copy_from_slice(b": ");
                at += 2;
                let (n, _) = sanitize_into(&body, &mut banner[at..]);
                at += n;
            }
            self.banner = banner;
            self.banner_len = at;
            self.banner_until = api.now().wrapping_add(8000);
            let hn = handle.len().min(HANDLE_CAP);
            self.banner_handle[..hn].copy_from_slice(&handle[..hn]);
            self.banner_handle_len = hn as u8;
            self.dirty = true;
            if self.screen == Screen::List {
                self.request_list(api);
            }
        }

        fn on_dictation(&mut self, api: &Api, len: usize) {
            let Some((state, text)) = parse_dictation(&plain_in()[..len]) else {
                return;
            };
            let text = text.to_vec_small();
            match state {
                DictationState::Listening => {
                    if matches!(self.screen, Screen::Dictate | Screen::Reply) {
                        self.screen = Screen::Dictate;
                    }
                    self.keep_screen(api);
                }
                DictationState::Draft => {
                    let n = text.len().min(DRAFT_CAP);
                    draft_buf()[..n].copy_from_slice(&text[..n]);
                    self.draft_len = n;
                    let (disp_len, _) = sanitize_into(&draft_buf()[..n], draft_disp());
                    self.draft_disp_len = disp_len;
                    if matches!(self.screen, Screen::Dictate | Screen::Reply | Screen::Draft) {
                        self.screen = Screen::Draft;
                        self.keep_screen(api);
                        self.start_vibrate(api, 1);
                    }
                }
                DictationState::Error => {
                    let why: &[u8] = if text.is_empty() {
                        b"Dictation failed on phone"
                    } else {
                        &text
                    };
                    self.set_status(api, why, true, 6000);
                    if self.screen == Screen::Dictate {
                        self.screen = Screen::Reply;
                    }
                }
                DictationState::Done => {
                    if self.screen == Screen::Dictate {
                        self.screen = Screen::Thread;
                    }
                }
            }
            self.dirty = true;
        }
    }

    /// Small owned copy of a field, for values that must outlive the
    /// PLAIN_IN buffer while other state changes. Bounded: fields
    /// longer than the buffer are cut, which only affects banner and
    /// status text (handles and names are far shorter).
    struct SmallVec {
        buf: [u8; 256],
        len: usize,
    }

    impl SmallVec {
        fn as_slice(&self) -> &[u8] {
            &self.buf[..self.len]
        }
        fn is_empty(&self) -> bool {
            self.len == 0
        }
    }

    impl core::ops::Deref for SmallVec {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            self.as_slice()
        }
    }

    trait ToVecSmall {
        fn to_vec_small(&self) -> SmallVec;
    }

    impl ToVecSmall for [u8] {
        fn to_vec_small(&self) -> SmallVec {
            let mut out = SmallVec {
                buf: [0; 256],
                len: 0,
            };
            out.len = self.len().min(256);
            out.buf[..out.len].copy_from_slice(&self[..out.len]);
            out
        }
    }

    impl App {
        fn banner_active(&self, api: &Api) -> bool {
            self.banner_len > 0 && (self.banner_until.wrapping_sub(api.now()) as i32) > 0
        }

        /// BUTTON: back one screen, or exit at a root. Returns true
        /// when the app should exit.
        fn on_back(&mut self, api: &Api) -> bool {
            match self.screen {
                Screen::Flavour | Screen::List => true,
                Screen::Thread => {
                    self.close_thread(api);
                    false
                }
                Screen::Dictate => {
                    self.send_simple(api, b's');
                    self.screen = Screen::Reply;
                    self.dirty = true;
                    false
                }
                Screen::Pairing | Screen::Sas => {
                    if self.screen == Screen::Sas && self.pair_stage != PairStage::WaitingVerdict {
                        self.refuse_pairing(api, b"Pairing refused");
                    } else {
                        self.leave_pairing(api);
                        self.screen = Screen::Flavour;
                        self.dirty = true;
                    }
                    false
                }
                screen => {
                    if let Some(back) = screen.back() {
                        self.screen = back;
                        self.dirty = true;
                    }
                    false
                }
            }
        }
    }


    /// Join three byte pieces into a small buffer. Avoids formatting
    /// machinery for the few composed lines.
    fn alloc_free_join(a: &[u8], b: &[u8], c: &[u8]) -> SmallVec {
        let mut out = SmallVec { buf: [0; 256], len: 0 };
        for piece in [a, b, c] {
            let n = piece.len().min(256 - out.len);
            out.buf[out.len..out.len + n].copy_from_slice(&piece[..n]);
            out.len += n;
        }
        out
    }

    // ---- LVGL user interface ---------------------------------------
    //
    // Native widgets through ABI 1.2 (cmf_wp2_app::lv and ::stock),
    // in the stock look ui-gallery shows: pill cards on pure black,
    // the round scroll bar on scrollable pages, centred titles clear
    // of the corners, and the user's watch-face accent colour for
    // primary actions, own bubbles and unread marks.
    //
    // A page is rebuilt only when its signature changes (what the
    // screen would show). Progress, entropy, status and the banner
    // are dirty-property updates on objects that already exist, so
    // the pairing ladder and tap gathering never rebuild a screen.

    use cmf_wp2_app::lv::{
        Align, Batch, Class, Ev, Flag, FlexAlign, Flow, LongMode, Lv, Obj, Prop, StockFont, ROOT,
    };
    use cmf_wp2_app::stock;

    const SURFACE: i32 = 0x18C3; // #181818 in RGB565
    const SURFACE_2: i32 = 0x2104; // #222222
    const PRESSED_BG: i32 = 0x31A6; // a step lighter, for pressed pills
    const GREY: i32 = stock::GREY;
    const WHITE_I: i32 = stock::WHITE;
    const AMBER_I: i32 = 0xFD20;
    const RED_I: i32 = 0xF800;
    const CARD_W: i32 = 418; // rows inside the circle, x 24..442
    const EDGE_PAD: i32 = 64; // top/bottom scroll padding (point 7)
    const FONT_TITLE: u8 = 0; // font32M, the system font
    const FONT_SMALL: u8 = 1; // font24M
    const FONT_BODY: u8 = 2; // font28M
    const FONT_BIG: u8 = 3; // font48M, the pairing code

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Action {
        None,
        Flavour(u8),
        Forget,
        ToFlavour,
        Conv(u8),
        Reply,
        Older,
        Bubble(u8),
        Dictate,
        ReactLast,
        Quick(u8),
        Tapback(u8),
        Pair,
        NotNow,
        Match,
        No,
        Stop,
        Send,
        Again,
        Discard,
        Banner,
        PageTap,
    }

    struct Ui {
        page: Obj,
        actions: [(Obj, Action); 96],
        action_count: usize,
        built_screen: Option<Screen>,
        built_sig: u64,
        accent: i32,
        // Overlay objects, recreated after each page so they stay on
        // top; updated in place between rebuilds.
        banner_card: Obj,
        banner_label: Obj,
        status_card: Obj,
        status_label: Obj,
        shown_banner: u64,
        shown_status: u64,
        // Pairing progress/entropy widgets on the current page.
        progress_bar: Obj,
        progress_label: Obj,
        shown_progress: i32,
        shown_entropy: u32,
    }

    impl Ui {
        fn new(accent: i32) -> Ui {
            Ui {
                page: ROOT,
                actions: [(ROOT, Action::None); 96],
                action_count: 0,
                built_screen: None,
                built_sig: 0,
                accent,
                banner_card: ROOT,
                banner_label: ROOT,
                status_card: ROOT,
                status_label: ROOT,
                shown_banner: 0,
                shown_status: 0,
                progress_bar: ROOT,
                progress_label: ROOT,
                shown_progress: -1,
                shown_entropy: u32::MAX,
            }
        }

        fn bind(&mut self, obj: Obj, action: Action) {
            if self.action_count < self.actions.len() {
                self.actions[self.action_count] = (obj, action);
                self.action_count += 1;
            }
        }

        fn action_for(&self, obj: Obj) -> Action {
            self.actions[..self.action_count]
                .iter()
                .find(|(o, _)| *o == obj)
                .map(|(_, a)| *a)
                .unwrap_or(Action::None)
        }
    }

    /// Submit when the batch is getting full, so no screen build can
    /// pass the 2048-byte batch limit however many rows it has.
    fn flush(b: &mut Batch, lv: &Lv) {
        if b.bytes().len() > 1400 {
            let _ = b.submit(lv);
        }
    }

    fn submit(b: &mut Batch, lv: &Lv) {
        let _ = b.submit(lv);
    }

    /// Label text is capped at 128 bytes by the loader; cut on a
    /// character boundary well inside that.
    fn cut(text: &str) -> &str {
        if text.len() <= 120 {
            return text;
        }
        let mut end = 120;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    }

    fn style_plain(b: &mut Batch, obj: Obj) {
        for p in [
            Prop::PadTop,
            Prop::PadBottom,
            Prop::PadLeft,
            Prop::PadRight,
            Prop::BorderWidth,
        ] {
            let _ = b.style(obj, p, 0, 0);
        }
        let _ = b.flags(obj, &[], &[Flag::Scrollable]);
    }

    fn label(
        b: &mut Batch,
        parent: Obj,
        text: &str,
        font: u8,
        colour: i32,
        width: i32,
        centred: bool,
    ) -> Obj {
        let Ok(l) = b.create(Class::Label, parent) else {
            return ROOT;
        };
        let _ = b.size(l, width, cmf_wp2_app::lv::CONTENT);
        let _ = b.style(l, Prop::TextFont, 0, i32::from(font));
        let _ = b.style(l, Prop::TextColor, 0, colour);
        if centred {
            let _ = b.style(l, Prop::TextAlign, 0, 2);
        }
        let _ = b.long_mode(l, LongMode::Wrap);
        let _ = b.text(l, cut(text));
        let _ = b.flags(l, &[], &[Flag::Clickable, Flag::Scrollable]);
        l
    }

    fn note(b: &mut Batch, parent: Obj, text: &str) {
        label(b, parent, text, FONT_SMALL, GREY, 360, true);
    }

    fn title(b: &mut Batch, parent: Obj, text: &str, accent: i32) {
        label(b, parent, text, FONT_TITLE, accent, 360, true);
    }

    /// A pill-shaped surface card. Clickable ones report clicks and
    /// lighten while pressed, like the stock rows.
    fn pill(b: &mut Batch, parent: Obj, height: i32, bg: i32, clickable: bool) -> Obj {
        let Ok(card) = b.create(Class::Obj, parent) else {
            return ROOT;
        };
        let _ = b.size(card, CARD_W, height);
        style_plain(b, card);
        let _ = b.style(card, Prop::BgColor, 0, bg);
        let _ = b.style(card, Prop::BgOpa, 0, 255);
        let _ = b.style(card, Prop::Radius, 0, (height / 2).min(44));
        if clickable {
            let _ = b.style(card, Prop::BgColor, stock::PRESSED, PRESSED_BG);
            let _ = b.events(card, &[Ev::Clicked]);
        } else {
            let _ = b.flags(card, &[], &[Flag::Clickable]);
        }
        card
    }

    fn button(
        ui: &mut Ui,
        b: &mut Batch,
        parent: Obj,
        text: &str,
        primary: bool,
        action: Action,
    ) -> Obj {
        let bg = if primary { ui.accent } else { SURFACE };
        let card = pill(b, parent, 88, bg, true);
        let fg = if primary {
            cmf_wp2_app::accent::on_accent(ui.accent as u16)
        } else {
            WHITE_I
        };
        let l = label(b, card, text, FONT_BODY, fg, 360, true);
        let _ = b.align(l, Align::Center, 0, 0);
        ui.bind(card, action);
        card
    }

    /// A pre-rendered bitmap icon, centred in its card at `x`.
    fn icon(b: &mut Batch, parent: Obj, bmp: &cmf_wp2_app::Bitmap, x: i16) {
        if let Ok(img) = b.image(parent) {
            let _ = b.set_image(img, bmp.px, bmp.w, bmp.h);
            let _ = b.size(img, i32::from(bmp.w), i32::from(bmp.h));
            let _ = b.align(img, Align::LeftMid, x, 0);
            let _ = b.flags(img, &[], &[Flag::Clickable, Flag::Scrollable]);
        }
    }

    /// A scrollable page: stock page (round scroll bar, crown knob)
    /// with the edge padding widened so first and last items can
    /// scroll to the centre, on pure black.
    fn scroll_page(b: &mut Batch) -> Obj {
        let Ok((page, _bar)) = stock::page(b) else {
            return ROOT;
        };
        let _ = b.style(page, Prop::BgColor, 0, stock::BLACK);
        let _ = b.style(page, Prop::BgOpa, 0, 255);
        let _ = b.style(page, Prop::PadTop, 0, EDGE_PAD);
        let _ = b.style(page, Prop::PadBottom, 0, EDGE_PAD);
        let _ = b.style(page, Prop::PadLeft, 0, 24);
        let _ = b.style(page, Prop::PadRight, 0, 24);
        let _ = b.style(page, Prop::PadRow, 0, 10);
        page
    }

    /// A fixed page for screens that do not scroll. No scroll bar and
    /// no knob, so the crown still sends events (pairing entropy).
    fn fixed_page(b: &mut Batch) -> Obj {
        let Ok(page) = b.create(Class::Obj, ROOT) else {
            return ROOT;
        };
        let _ = b.size(page, 466, 466);
        style_plain(b, page);
        let _ = b.style(page, Prop::BgColor, 0, stock::BLACK);
        let _ = b.style(page, Prop::BgOpa, 0, 255);
        let _ = b.style(page, Prop::Radius, 0, 0);
        let _ = b.style(page, Prop::PadTop, 0, EDGE_PAD);
        let _ = b.style(page, Prop::PadLeft, 0, 24);
        let _ = b.style(page, Prop::PadRight, 0, 24);
        let _ = b.style(page, Prop::PadRow, 0, 10);
        let _ = b.flex(
            page,
            Flow::Column,
            FlexAlign::Start,
            FlexAlign::Center,
            FlexAlign::Start,
        );
        page
    }

    fn progress_widgets(ui: &mut Ui, b: &mut Batch, page: Obj) {
        if let Ok(bar) = b.create(Class::Bar, page) {
            let _ = b.size(bar, 300, 14);
            let _ = b.range(bar, 0, 100);
            let _ = b.value(bar, 0, false);
            for (part, colour) in [(0, SURFACE_2), (stock::INDICATOR, ui.accent)] {
                let _ = b.style(bar, Prop::BgColor, part, colour);
                let _ = b.style(bar, Prop::BgOpa, part, 255);
                let _ = b.style(bar, Prop::Radius, part, stock::CIRCLE);
            }
            let _ = b.flags(bar, &[], &[Flag::Clickable, Flag::Scrollable]);
            ui.progress_bar = bar;
        }
        ui.progress_label = label(b, page, "", FONT_SMALL, GREY, 360, true);
        ui.shown_progress = -1;
        ui.shown_entropy = u32::MAX;
    }

    fn build_screen(ui: &mut Ui, b: &mut Batch, lv: &Lv, app: &App) {
        // The old page and overlays go first; the scroll bar goes
        // with its page.
        if ui.page != ROOT {
            let _ = b.del(ui.page);
        }
        for obj in [ui.banner_card, ui.status_card] {
            if obj != ROOT {
                let _ = b.del(obj);
            }
        }
        ui.action_count = 0;
        ui.progress_bar = ROOT;
        ui.progress_label = ROOT;
        ui.shown_banner = 0;
        ui.shown_status = 0;
        let accent = ui.accent;
        let page = match app.screen {
            Screen::List | Screen::Thread | Screen::Reply | Screen::Tapback => scroll_page(b),
            _ => fixed_page(b),
        };
        ui.page = page;
        match app.screen {
            Screen::Flavour => {
                title(b, page, "Messages", accent);
                note(b, page, "which app on the phone?");
                for (i, flavour) in [Flavour::Anemo, Flavour::Vireo].iter().enumerate() {
                    let selected = app.flavour == Some(*flavour);
                    let card = pill(b, page, 112, SURFACE, true);
                    if selected {
                        let _ = b.style(card, Prop::BgColor, 0, SURFACE_2);
                    }
                    // Letter circle in the accent, stock row style.
                    if let Ok(circle) = b.create(Class::Obj, card) {
                        let _ = b.size(circle, 72, 72);
                        let _ = b.align(circle, Align::LeftMid, 20, 0);
                        style_plain(b, circle);
                        let _ = b.style(circle, Prop::BgColor, 0, accent);
                        let _ = b.style(circle, Prop::BgOpa, 0, 255);
                        let _ = b.style(circle, Prop::Radius, 0, stock::CIRCLE);
                        let _ = b.flags(circle, &[], &[Flag::Clickable]);
                        let letter = &flavour_label(*flavour)[..1];
                        let l = label(
                            b,
                            circle,
                            letter,
                            FONT_TITLE,
                            cmf_wp2_app::accent::on_accent(accent as u16),
                            72,
                            true,
                        );
                        let _ = b.align(l, Align::Center, 0, 0);
                    }
                    let name = label(b, card, flavour_label(*flavour), FONT_TITLE, WHITE_I, 280, false);
                    let _ = b.align(name, Align::LeftMid, 116, -22);
                    let account_len = app.account_len[i] as usize;
                    let detail = if account_len > 0 {
                        core::str::from_utf8(&app.account[i][..account_len]).unwrap_or("")
                    } else if app.stored.keys[i].is_some() {
                        "paired"
                    } else {
                        flavour_protocol(*flavour)
                    };
                    let d = label(b, card, detail, FONT_SMALL, GREY, 280, false);
                    let _ = b.align(d, Align::LeftMid, 116, 24);
                    ui.bind(card, Action::Flavour(i as u8));
                    flush(b, lv);
                }
                if let Some(flavour) = app.flavour {
                    if app.stored.keys[flavour_index(flavour)].is_some() {
                        button(ui, b, page, "Forget pairing", false, Action::Forget);
                    }
                }
                note(b, page, "tap an app to connect");
            }
            Screen::List => {
                let flavour = app.flavour.unwrap_or(Flavour::Anemo);
                let idx = flavour_index(flavour);
                let account =
                    core::str::from_utf8(&app.account[idx][..app.account_len[idx] as usize])
                        .unwrap_or("");
                let app_name =
                    core::str::from_utf8(&app.app_name[idx][..app.app_name_len[idx] as usize])
                        .unwrap_or("");
                title(
                    b,
                    page,
                    if app_name.is_empty() {
                        flavour_label(flavour)
                    } else {
                        app_name
                    },
                    accent,
                );
                if !account.is_empty() {
                    note(b, page, account);
                }
                button(ui, b, page, "Apps", false, Action::ToFlavour);
                if !app.hello_answered {
                    note(b, page, "Connecting...");
                    let joined =
                        alloc_free_join(b"Open ", flavour_label(flavour).as_bytes(), b" on phone");
                    note(b, page, core::str::from_utf8(&joined).unwrap_or(""));
                } else if !app.list_loaded {
                    note(b, page, "Loading chats...");
                } else if app.conv_count == 0 {
                    note(b, page, "No conversations");
                } else {
                    // At most eight image objects may live at once, so
                    // only the first encrypted rows get the lock
                    // bitmap; the rest keep the old marker.
                    let mut locks = 0usize;
                    for i in 0..app.conv_count {
                        let conv = convs()[i];
                        let card = pill(b, page, 104, SURFACE, true);
                        let name =
                            label(b, card, conv.name(), FONT_TITLE, WHITE_I, 300, false);
                        let _ = b.long_mode(name, LongMode::Dot);
                        let _ = b.align(name, Align::LeftMid, 36, -22);
                        let preview =
                            label(b, card, conv.preview(), FONT_SMALL, GREY, 300, false);
                        let _ = b.long_mode(preview, LongMode::Dot);
                        let _ = b.align(preview, Align::LeftMid, 36, 26);
                        if conv.unread > 0 || conv.mentions > 0 {
                            // One label for both marks: thirty rows
                            // of separate dots, counts and mentions
                            // would pass the 192-object budget.
                            let mut num = [0u8; 24];
                            let text = widget_value(Some(conv.unread), &mut num);
                            let digits = text.split(' ').next().unwrap_or("");
                            let mut mark = [0u8; 16];
                            let mut at = 0usize;
                            if conv.mentions > 0 {
                                mark[at] = b'@';
                                at += 1;
                            }
                            if conv.unread > 0 {
                                let n = digits.len().min(mark.len() - at);
                                mark[at..at + n].copy_from_slice(&digits.as_bytes()[..n]);
                                at += n;
                            }
                            let colour = if conv.mentions > 0 { AMBER_I } else { accent };
                            let count = label(
                                b,
                                card,
                                core::str::from_utf8(&mark[..at]).unwrap_or(""),
                                FONT_SMALL,
                                colour,
                                70,
                                false,
                            );
                            let _ = b.align(count, Align::RightMid, -28, 26);
                        }
                        if conv.encrypted {
                            if locks < 6 {
                                locks += 1;
                                if let Ok(img) = b.image(card) {
                                    let _ = b.set_image(
                                        img,
                                        bitmaps::LOCK.px,
                                        bitmaps::LOCK.w,
                                        bitmaps::LOCK.h,
                                    );
                                    let _ = b.size(img, 40, 40);
                                    let _ = b.align(img, Align::RightMid, -24, -22);
                                    let _ =
                                        b.flags(img, &[], &[Flag::Clickable, Flag::Scrollable]);
                                }
                            } else {
                                let star = label(b, card, "*", FONT_SMALL, accent, 30, false);
                                let _ = b.align(star, Align::RightMid, -28, -22);
                            }
                        }
                        ui.bind(card, Action::Conv(i as u8));
                        flush(b, lv);
                    }
                }
            }
            Screen::Thread => {
                let name =
                    core::str::from_utf8(&app.thread_name[..app.thread_name_len as usize])
                        .unwrap_or("Chat");
                title(b, page, name, accent);
                let reply = button(ui, b, page, "Reply", true, Action::Reply);
                icon(b, reply, &bitmaps::REPLY, 36);
                if !app.thread_loaded {
                    note(b, page, "Loading...");
                } else if app.msg_count == 0 {
                    note(b, page, "No messages yet");
                } else {
                    // Newest first: LVGL gives no scroll-to-bottom
                    // record, so the latest message sits at the top
                    // under Reply and older ones scroll below it.
                    let last_own = (0..app.msg_count).rev().find(|&i| msgs()[i].own);
                    for i in (0..app.msg_count).rev() {
                        let msg = msgs()[i];
                        if app.thread_group && !msg.own {
                            let sender =
                                label(b, page, msg.sender(), FONT_SMALL, GREY, 360, false);
                            let _ = b.long_mode(sender, LongMode::Dot);
                        }
                        // A full-width row aligns the bubble left or
                        // right; the bubble itself is a pill card.
                        let Ok(row) = b.create(Class::Obj, page) else {
                            continue;
                        };
                        let _ = b.size(row, CARD_W, cmf_wp2_app::lv::CONTENT);
                        style_plain(b, row);
                        let _ = b.style(row, Prop::BgOpa, 0, 0);
                        let _ = b.flags(row, &[], &[Flag::Clickable]);
                        let _ = b.flex(
                            row,
                            Flow::Row,
                            if msg.own {
                                FlexAlign::End
                            } else {
                                FlexAlign::Start
                            },
                            FlexAlign::Start,
                            FlexAlign::Start,
                        );
                        let bubble = pill(
                            b,
                            row,
                            64,
                            if msg.own { accent } else { SURFACE_2 },
                            false,
                        );
                        let _ = b.size(bubble, 330, cmf_wp2_app::lv::CONTENT);
                        let _ = b.style(bubble, Prop::Radius, 0, 32);
                        for (prop, value) in [
                            (Prop::PadLeft, 22),
                            (Prop::PadRight, 22),
                            (Prop::PadTop, 14),
                            (Prop::PadBottom, 14),
                        ] {
                            let _ = b.style(bubble, prop, 0, value);
                        }
                        let _ = b.events(bubble, &[Ev::LongPressed]);
                        let fg = if msg.own {
                            cmf_wp2_app::accent::on_accent(accent as u16)
                        } else {
                            WHITE_I
                        };
                        let body = msg.body().to_vec_small();
                        label(
                            b,
                            bubble,
                            core::str::from_utf8(&body).unwrap_or("?"),
                            FONT_BODY,
                            fg,
                            286,
                            false,
                        );
                        ui.bind(bubble, Action::Bubble(i as u8));
                        // Meta line: time, reactions, state of the
                        // last own message.
                        let mut meta = SmallVec { buf: [0; 256], len: 0 };
                        let mut push = |piece: &[u8]| {
                            if meta.len > 0 && !piece.is_empty() {
                                meta.buf[meta.len] = b' ';
                                meta.len += 1;
                            }
                            let n = piece.len().min(256 - meta.len);
                            meta.buf[meta.len..meta.len + n].copy_from_slice(&piece[..n]);
                            meta.len += n;
                        };
                        push(msg.time().as_bytes());
                        push(msg.reactions().as_bytes());
                        if msg.own && last_own == Some(i) {
                            push(msg.state.label().as_bytes());
                        }
                        if meta.len > 0 {
                            let text = core::str::from_utf8(&meta).unwrap_or("");
                            label(b, page, text, FONT_SMALL, GREY, 360, msg.own);
                        }
                        flush(b, lv);
                    }
                    button(ui, b, page, "Load older", false, Action::Older);
                }
            }
            Screen::Reply => {
                title(b, page, "Reply", accent);
                let dictate = button(ui, b, page, "Dictate", true, Action::Dictate);
                icon(b, dictate, &bitmaps::MIC, 36);
                button(ui, b, page, "React to last", false, Action::ReactLast);
                for (i, text) in QUICK_REPLIES.iter().enumerate() {
                    button(ui, b, page, text, false, Action::Quick(i as u8));
                    flush(b, lv);
                }
            }
            Screen::Tapback => {
                title(b, page, "React", accent);
                for (i, tapback) in TAPBACKS.iter().enumerate() {
                    button(
                        ui,
                        b,
                        page,
                        crate::logic::tapback_label(tapback.name),
                        false,
                        Action::Tapback(i as u8),
                    );
                }
            }
            Screen::Pairing => {
                // Every tap on the page is entropy, as before.
                let _ = b.flags(page, &[Flag::Clickable], &[]);
                let _ = b.events(page, &[Ev::Clicked]);
                ui.bind(page, Action::PageTap);
                let flavour = app.flavour.unwrap_or(Flavour::Anemo);
                let heading =
                    alloc_free_join(b"Pair with ", flavour_label(flavour).as_bytes(), b"");
                title(b, page, core::str::from_utf8(&heading).unwrap_or("Pair"), accent);
                note(
                    b,
                    page,
                    "The watch has no random source, so tap around and turn the crown to make the pairing key.",
                );
                progress_widgets(ui, b, page);
                match app.pair_stage {
                    PairStage::Gathering => {
                        button(ui, b, page, "Pair", app.entropy.ready(), Action::Pair);
                        button(ui, b, page, "Not now", false, Action::NotNow);
                    }
                    PairStage::ComputingPublic | PairStage::ComputingShared => {
                        note(b, page, "making the key...");
                    }
                    _ => {
                        note(b, page, "waiting for phone...");
                        note(b, page, "open Watch settings there");
                    }
                }
            }
            Screen::Sas => {
                title(b, page, "Check the code", accent);
                note(b, page, "Does the phone show this code?");
                let mut code = [0u8; 7];
                sas_display(&app.sas_code, &mut code);
                label(
                    b,
                    page,
                    core::str::from_utf8(&code).unwrap_or("--- ---"),
                    FONT_BIG,
                    WHITE_I,
                    360,
                    true,
                );
                if app.pair_stage == PairStage::WaitingVerdict {
                    note(b, page, "Confirm on the phone too");
                } else {
                    button(ui, b, page, "Match", true, Action::Match);
                    button(ui, b, page, "No", false, Action::No);
                }
            }
            Screen::Dictate => {
                title(b, page, "Dictate", accent);
                if let Ok(img) = b.image(page) {
                    let _ = b.set_image(img, bitmaps::MIC.px, bitmaps::MIC.w, bitmaps::MIC.h);
                    let _ = b.size(img, 40, 40);
                    let _ = b.flags(img, &[], &[Flag::Clickable, Flag::Scrollable]);
                }
                note(b, page, "Listening on phone...");
                note(b, page, "speak now");
                button(ui, b, page, "Stop", true, Action::Stop);
            }
            Screen::Draft => {
                title(b, page, "Send this?", accent);
                let card = pill(b, page, 64, SURFACE, false);
                let _ = b.size(card, CARD_W, cmf_wp2_app::lv::CONTENT);
                for (prop, value) in [
                    (Prop::PadLeft, 28),
                    (Prop::PadRight, 28),
                    (Prop::PadTop, 20),
                    (Prop::PadBottom, 20),
                ] {
                    let _ = b.style(card, prop, 0, value);
                }
                let disp = draft_disp()[..app.draft_disp_len].to_vec_small();
                label(
                    b,
                    card,
                    core::str::from_utf8(&disp).unwrap_or(""),
                    FONT_BODY,
                    WHITE_I,
                    362,
                    false,
                );
                button(ui, b, page, "Send", true, Action::Send);
                button(ui, b, page, "Again", false, Action::Again);
                button(ui, b, page, "Discard", false, Action::Discard);
            }
        }
        // Overlays last, so they draw over the page.
        ui.banner_card = pill(b, ROOT, 88, SURFACE_2, true);
        let _ = b.size(ui.banner_card, 360, 88);
        let _ = b.align(ui.banner_card, Align::TopMid, 0, EDGE_PAD as i16);
        ui.banner_label = label(b, ui.banner_card, "", FONT_SMALL, WHITE_I, 316, true);
        let _ = b.align(ui.banner_label, Align::Center, 0, 0);
        let _ = b.flags(ui.banner_card, &[Flag::Hidden], &[]);
        ui.bind(ui.banner_card, Action::Banner);
        ui.status_card = pill(b, ROOT, 76, SURFACE, false);
        let _ = b.size(ui.status_card, 360, 76);
        let _ = b.align(ui.status_card, Align::BottomMid, 0, -(EDGE_PAD as i16));
        ui.status_label = label(b, ui.status_card, "", FONT_SMALL, WHITE_I, 316, true);
        let _ = b.align(ui.status_label, Align::Center, 0, 0);
        let _ = b.flags(ui.status_card, &[Flag::Hidden], &[]);
        submit(b, lv);
        ui.built_screen = Some(app.screen);
    }

    /// What the current screen would show, hashed. Entropy taps,
    /// ladder progress, status and banner are excluded: those update
    /// in place and must not rebuild the page.
    fn screen_signature(app: &App, accent: i32) -> u64 {
        use crate::logic::{signature_fold, signature_u32, SIGNATURE_SEED};
        let mut sig = signature_u32(SIGNATURE_SEED, app.screen as u32);
        sig = signature_u32(sig, accent as u32);
        match app.screen {
            Screen::Flavour => {
                sig = signature_u32(sig, app.flavour.map_or(9, flavour_index) as u32);
                for i in 0..2 {
                    sig = signature_u32(sig, app.stored.keys[i].is_some() as u32);
                    sig = signature_fold(sig, &app.account[i][..app.account_len[i] as usize]);
                }
            }
            Screen::List => {
                sig = signature_u32(sig, app.hello_answered as u32);
                sig = signature_u32(sig, app.list_loaded as u32);
                let idx = flavour_index(app.flavour.unwrap_or(Flavour::Anemo));
                sig = signature_fold(sig, &app.account[idx][..app.account_len[idx] as usize]);
                sig = signature_fold(sig, &app.app_name[idx][..app.app_name_len[idx] as usize]);
                for conv in &convs()[..app.conv_count] {
                    sig = signature_fold(sig, conv.handle());
                    sig = signature_fold(sig, &conv.name[..conv.name_len as usize]);
                    sig = signature_fold(sig, &conv.preview[..conv.preview_len as usize]);
                    sig = signature_u32(sig, conv.unread);
                    sig = signature_u32(sig, conv.mentions);
                    sig = signature_u32(sig, conv.encrypted as u32);
                }
            }
            Screen::Thread => {
                sig = signature_fold(sig, app.thread_handle());
                sig = signature_fold(sig, &app.thread_name[..app.thread_name_len as usize]);
                sig = signature_u32(sig, app.thread_loaded as u32);
                sig = signature_u32(sig, app.thread_group as u32);
                for msg in &msgs()[..app.msg_count] {
                    sig = signature_fold(sig, msg.handle());
                    sig = signature_fold(sig, &msg.body[..msg.body_len as usize]);
                    sig = signature_fold(sig, &msg.sender[..msg.sender_len as usize]);
                    sig = signature_fold(sig, &msg.time[..msg.time_len as usize]);
                    sig = signature_fold(sig, &msg.reactions[..msg.reactions_len as usize]);
                    sig = signature_u32(sig, msg.own as u32);
                    sig = signature_fold(sig, msg.state.label().as_bytes());
                }
            }
            Screen::Pairing => {
                sig = signature_u32(sig, app.pair_stage as u32);
                sig = signature_u32(sig, app.entropy.ready() as u32);
                sig = signature_u32(
                    sig,
                    app.flavour.map_or(9, flavour_index) as u32,
                );
            }
            Screen::Sas => {
                sig = signature_fold(sig, &app.sas_code);
                sig = signature_u32(sig, app.pair_stage as u32);
            }
            Screen::Draft => {
                sig = signature_fold(sig, &draft_disp()[..app.draft_disp_len]);
            }
            _ => {}
        }
        sig
    }

    /// Render: rebuild the page when its signature changed, then
    /// apply the dirty-property updates (progress, entropy, banner,
    /// status) on the objects that already exist.
    fn render(ui: &mut Ui, b: &mut Batch, lv: &Lv, api: &Api, app: &App) {
        let sig = screen_signature(app, ui.accent);
        if ui.built_screen != Some(app.screen) || ui.built_sig != sig {
            build_screen(ui, b, lv, app);
            ui.built_sig = sig;
        }
        // Pairing progress and entropy, in place.
        if app.screen == Screen::Pairing && ui.progress_bar != ROOT {
            let (percent, text_hash) = match app.pair_stage {
                PairStage::ComputingPublic | PairStage::ComputingShared => {
                    let (done, total) = ladder()
                        .as_ref()
                        .map(|running| running.progress())
                        .unwrap_or((0, 1));
                    ((done as i32 * 100 / total.max(1) as i32), 1u32)
                }
                _ => (app.entropy.progress_percent() as i32, app.entropy.actions),
            };
            if percent != ui.shown_progress {
                let _ = b.value(ui.progress_bar, percent, false);
                ui.shown_progress = percent;
            }
            if text_hash != ui.shown_entropy {
                ui.shown_entropy = text_hash;
                let text: &str = match app.pair_stage {
                    PairStage::ComputingPublic | PairStage::ComputingShared => {
                        "making the key"
                    }
                    _ if app.entropy.ready() => "ready to pair",
                    _ => "",
                };
                if text.is_empty() {
                    // "12 taps and turns", digits by hand.
                    let mut num = [0u8; 24];
                    let actions = app.entropy.actions.min(99);
                    let mut at = 0usize;
                    if actions >= 10 {
                        num[at] = b'0' + (actions / 10) as u8;
                        at += 1;
                    }
                    num[at] = b'0' + (actions % 10) as u8;
                    at += 1;
                    let tail = b" taps and turns";
                    num[at..at + tail.len()].copy_from_slice(tail);
                    at += tail.len();
                    let _ = b.text(
                        ui.progress_label,
                        core::str::from_utf8(&num[..at]).unwrap_or(""),
                    );
                } else {
                    let _ = b.text(ui.progress_label, text);
                }
            }
            submit(b, lv);
        }
        // Banner and status overlays, in place.
        let banner_sig = if app.banner_active(api) {
            crate::logic::signature_fold(
                crate::logic::SIGNATURE_SEED,
                &app.banner[..app.banner_len],
            )
        } else {
            0
        };
        if banner_sig != ui.shown_banner {
            ui.shown_banner = banner_sig;
            if banner_sig == 0 {
                let _ = b.flags(ui.banner_card, &[Flag::Hidden], &[]);
            } else {
                let text = core::str::from_utf8(&app.banner[..app.banner_len]).unwrap_or("");
                let _ = b.text(ui.banner_label, cut(text));
                let _ = b.flags(ui.banner_card, &[], &[Flag::Hidden]);
            }
            submit(b, lv);
        }
        let status_sig = if app.status_len > 0
            && (app.status_until.wrapping_sub(api.now()) as i32) > 0
        {
            let sig = crate::logic::signature_fold(
                crate::logic::SIGNATURE_SEED,
                &app.status[..app.status_len],
            );
            crate::logic::signature_u32(sig, app.status_error as u32)
        } else {
            0
        };
        if status_sig != ui.shown_status {
            ui.shown_status = status_sig;
            if status_sig == 0 {
                let _ = b.flags(ui.status_card, &[Flag::Hidden], &[]);
            } else {
                let text = core::str::from_utf8(&app.status[..app.status_len]).unwrap_or("");
                let _ = b.text(ui.status_label, cut(text));
                let _ = b.style(
                    ui.status_label,
                    Prop::TextColor,
                    0,
                    if app.status_error { RED_I } else { WHITE_I },
                );
                let _ = b.flags(ui.status_card, &[], &[Flag::Hidden]);
            }
            submit(b, lv);
        }
    }

    impl App {
        fn on_action(&mut self, api: &Api, action: Action, long_press: bool) {
            if long_press {
                if let Action::Bubble(index) = action {
                    let index = index as usize;
                    if self.screen == Screen::Thread && index < self.msg_count {
                        let msg = msgs()[index];
                        let handle = msg.handle();
                        self.tapback_handle[..handle.len()].copy_from_slice(handle);
                        self.tapback_handle_len = handle.len() as u8;
                        self.screen = Screen::Tapback;
                        self.start_vibrate(api, 1);
                        self.dirty = true;
                    }
                }
                return;
            }
            match action {
                Action::None => {}
                Action::PageTap => {
                    if self.screen == Screen::Pairing
                        && self.pair_stage == PairStage::Gathering
                    {
                        self.entropy.tap(0, 0, api.now());
                        self.dirty = true;
                    }
                }
                Action::Banner => {
                    if self.banner_active(api) && self.session.is_some() {
                        let handle = self.banner_handle;
                        let handle_len = self.banner_handle_len as usize;
                        let mut name = [0u8; NAME_CAP];
                        let mut name_len = 0usize;
                        let mut group = false;
                        for conv in convs()[..self.conv_count].iter() {
                            if conv.handle() == &handle[..handle_len] {
                                name = conv.name;
                                name_len = conv.name_len as usize;
                                group = conv.group;
                            }
                        }
                        if self.screen == Screen::Thread {
                            self.send_simple(api, b'x');
                        }
                        self.open_thread(api, &handle[..handle_len], &name[..name_len], group);
                    }
                }
                Action::Flavour(i) => {
                    let flavour = if i == 0 { Flavour::Anemo } else { Flavour::Vireo };
                    self.choose_flavour(api, flavour);
                }
                Action::Forget => self.forget_pairing(api),
                Action::ToFlavour => {
                    self.screen = Screen::Flavour;
                    self.dirty = true;
                }
                Action::Conv(i) => {
                    let i = i as usize;
                    if self.screen == Screen::List && i < self.conv_count {
                        let conv = convs()[i];
                        self.open_thread(
                            api,
                            conv.handle(),
                            &conv.name[..conv.name_len as usize],
                            conv.group,
                        );
                    }
                }
                Action::Reply => {
                    self.screen = Screen::Reply;
                    self.dirty = true;
                }
                Action::Older => {
                    if self.thread_loaded
                        && api.now().wrapping_sub(self.last_older_req) >= 3000
                    {
                        self.last_older_req = api.now();
                        self.loading_older = true;
                        let handle = self.thread_handle;
                        let handle_len = self.thread_handle_len as usize;
                        self.send_conv(api, b'o', &handle[..handle_len]);
                        self.set_status(api, b"Loading older...", false, 3000);
                    }
                }
                Action::Bubble(_) => {}
                Action::Dictate => self.start_dictation(api),
                Action::ReactLast => {
                    if let Some(msg) = (0..self.msg_count)
                        .rev()
                        .map(|i| msgs()[i])
                        .find(|m| !m.own)
                    {
                        let handle = msg.handle();
                        self.tapback_handle[..handle.len()].copy_from_slice(handle);
                        self.tapback_handle_len = handle.len() as u8;
                        self.screen = Screen::Tapback;
                        self.dirty = true;
                    } else {
                        self.set_status(api, b"Nothing to react to", false, 3000);
                    }
                }
                Action::Quick(i) => {
                    if let Some(text) = QUICK_REPLIES.get(i as usize) {
                        self.send_reply(api, text.as_bytes());
                    }
                }
                Action::Tapback(i) => {
                    if let Some(tapback) = TAPBACKS.get(i as usize) {
                        self.send_reaction(api, tapback.name);
                    }
                }
                Action::Pair => {
                    if self.entropy.ready() {
                        self.start_pairing(api);
                    } else {
                        self.entropy.tap(0, 0, api.now());
                        self.dirty = true;
                    }
                }
                Action::NotNow => {
                    self.leave_pairing(api);
                    self.suppress_pairing = true;
                    self.screen = Screen::Flavour;
                    self.dirty = true;
                }
                Action::Match => self.confirm_pairing(api),
                Action::No => self.refuse_pairing(api, b"Pairing refused"),
                Action::Stop => {
                    self.send_simple(api, b's');
                    self.screen = Screen::Reply;
                    self.dirty = true;
                }
                Action::Send => {
                    let mut draft = [0u8; DRAFT_CAP];
                    draft[..self.draft_len].copy_from_slice(&draft_buf()[..self.draft_len]);
                    let draft_len = self.draft_len;
                    self.send_reply(api, &draft[..draft_len]);
                }
                Action::Again => self.start_dictation(api),
                Action::Discard => {
                    self.draft_len = 0;
                    self.screen = Screen::Reply;
                    self.dirty = true;
                }
            }
        }
    }

    fn ms_until(now: u32, deadline: u32) -> u32 {
        (deadline.wrapping_sub(now) as i32).max(0) as u32
    }

    fn main(api: &'static Api) -> i32 {
        // Back is ours: BUTTON pops a screen, and exits at a root.
        // On a loader too old for own_back it is a no-op and BUTTON
        // exits as stock, which is still a clean way out.
        api.own_back(true);

        let mut blob = [0u8; BLOB_CAP];
        let stored = match api.load(&mut blob) {
            n if n > 0 => decode_blob(&blob[..n as usize]),
            _ => Stored::fresh(),
        };
        // Native LVGL needs ABI 1.2; on an older loader (or the
        // simulator, where lv_submit answers -95) there is no screen
        // to draw, so leave cleanly rather than crash.
        let Some(lv) = api.lv() else { return -95 };
        let Some(mut batch) = Batch::new() else { return -1 };
        // Fonts in a batch of their own, then the root theme: pure
        // black, white system-font text inherited by every label.
        let _ = stock::font(&mut batch);
        let _ = batch.font(FONT_SMALL, StockFont::F24M);
        let _ = batch.font(FONT_BODY, StockFont::F28M);
        let _ = batch.font(FONT_BIG, StockFont::F48M);
        submit(&mut batch, &lv);
        let _ = stock::theme(&mut batch);
        let _ = batch.style(ROOT, Prop::BgColor, 0, stock::BLACK);
        let _ = batch.style(ROOT, Prop::BgOpa, 0, 255);
        submit(&mut batch, &lv);
        // The user's watch-face accent, or the stock accent when the
        // loader cannot say.
        let mut ui = Ui::new(cmf_wp2_app::accent::accent_or_stock(api));
        let mut app = App::new(stored);
        render(&mut ui, &mut batch, &lv, api, &app);
        app.dirty = false;
        if app.flavour.is_some() {
            app.send_hello(api);
        }
        app.update_widget(api);

        loop {
            // Wake for: vibrate pulses, hello retries, outbox pacing,
            // banner/status expiry, keep-screen, and the
            // pairing wait. Idle forever on a static screen.
            let now = api.now();
            let mut wait = u32::MAX;
            if let Some(d) = app.vib_deadline {
                wait = wait.min(ms_until(now, d));
            }
            if let Some(k) = app.keep_until {
                wait = wait.min(ms_until(now, k));
            }
            if app.outbox.active {
                wait = wait.min(150);
            }
            if app.flavour.is_some() && !app.hello_answered {
                wait = wait.min(ms_until(now, app.last_hello.wrapping_add(3000)));
            }
            if app.banner_len > 0 {
                wait = wait.min(ms_until(now, app.banner_until));
            }
            if app.status_len > 0 {
                wait = wait.min(ms_until(now, app.status_until));
            }
            if matches!(
                app.pair_stage,
                PairStage::ComputingPublic | PairStage::ComputingShared
            ) {
                wait = 0;
            } else if app.pair_stage != PairStage::Gathering {
                wait = wait.min(ms_until(now, app.pair_sent_at.wrapping_add(20_000)));
            }

            match api.event(wait) {
                None => {
                    let now = api.now();
                    if let Some(d) = app.vib_deadline {
                        if ms_until(now, d) == 0 {
                            app.vib_tick(api);
                        }
                    }
                    if app.flavour.is_some()
                        && !app.hello_answered
                        && now.wrapping_sub(app.last_hello) >= 3000
                    {
                        app.send_hello(api);
                    }
                    if app.banner_len > 0 && ms_until(now, app.banner_until) == 0 {
                        app.banner_len = 0;
                        app.dirty = true;
                    }
                    if app.status_len > 0 && ms_until(now, app.status_until) == 0 {
                        app.status_len = 0;
                        app.dirty = true;
                    }
                    if app.pair_stage == PairStage::WaitingPhone
                        && now.wrapping_sub(app.pair_sent_at) >= 20_000
                    {
                        app.pair_stage = PairStage::Gathering;
                        app.pair_seed = None;
                        app.set_status(
                            api,
                            b"No answer. Open Watch settings on phone, tap Pair",
                            true,
                            8000,
                        );
                    }
                    if app.pair_stage == PairStage::WaitingVerdict
                        && now.wrapping_sub(app.pair_sent_at) >= 30_000
                    {
                        app.pair_stage = PairStage::Gathering;
                        app.pair_seed = None;
                        app.pending_key = None;
                        app.leave_pairing(api);
                        app.screen = Screen::Flavour;
                        app.set_status(api, b"Pairing timed out", true, 6000);
                    }
                }
                Some(e) => match e.kind {
                    BUTTON => {
                        if app.on_back(api) {
                            app.stop_vibrate(api);
                            app.leave_pairing(api);
                            api.keep_screen_on(false);
                            return 0;
                        }
                    }
                    PAUSE => {
                        app.stop_vibrate(api);
                        app.leave_pairing(api);
                        // Stock popup covers us: wait for RESUME
                        // (BUTTON still exits).
                        loop {
                            match api.event(u32::MAX).map(|e| e.kind) {
                                Some(RESUME) => break,
                                Some(BUTTON) => return 0,
                                _ => {}
                            }
                        }
                        // Messages were refused while paused and the
                        // session may be stale: hello again, which
                        // refreshes the list or thread on its answer.
                        app.hello_answered = false;
                        reassembler().reset();
                        if app.screen == Screen::Pairing {
                            api.accelerometer(true);
                        }
                        if app.keep_until.is_some() {
                            api.keep_screen_on(true);
                        }
                        // The face or its accent may have changed
                        // while we were covered.
                        ui.accent = cmf_wp2_app::accent::accent_or_stock(api);
                        app.send_hello(api);
                        app.dirty = true;
                    }
                    LV => {
                        // y is the LVGL event code: 7 clicked, 5
                        // long-pressed (a bubble opens tapbacks).
                        let action = ui.action_for(Obj(e.x as u16));
                        if e.y == 7 {
                            app.on_action(api, action, false);
                        } else if e.y == 5 {
                            app.on_action(api, action, true);
                        }
                    }
                    CROWN => {
                        // Scrollable pages take the crown through
                        // their scroll bar; only pairing, which has
                        // no knob, hears it here, as entropy.
                        if app.screen == Screen::Pairing
                            && app.pair_stage == PairStage::Gathering
                        {
                            app.entropy.crown(e.delta, api.now());
                            app.dirty = true;
                        }
                    }
                    MOTION => {
                        if app.screen == Screen::Pairing && app.pair_stage == PairStage::Gathering {
                            if let Some(motion) = api.motion() {
                                if let Some(sample) = motion.samples().last() {
                                    app.entropy.motion(sample.accel, api.now());
                                }
                            } else {
                                app.entropy.motion([e.x, e.y, e.delta], api.now());
                            }
                            app.dirty = true;
                        }
                    }
                    MESSAGE => {} // drained below
                    _ => {}
                },
            }

            if matches!(
                app.pair_stage,
                PairStage::ComputingPublic | PairStage::ComputingShared
            ) {
                app.pair_step(api);
            }
            app.drain(api);
            app.pump(api);

            if let Some(k) = app.keep_until {
                if ms_until(api.now(), k) == 0 {
                    app.keep_until = None;
                    api.keep_screen_on(false);
                }
            }
            if app.dirty {
                render(&mut ui, &mut batch, &lv, api, &app);
                app.dirty = false;
                // Mark read only once the snapshot has been shown.
                if app.mark_read_pending && app.thread_loaded && app.screen == Screen::Thread {
                    app.mark_read_pending = false;
                    let handle = app.thread_handle;
                    let handle_len = app.thread_handle_len as usize;
                    app.send_conv(api, b'k', &handle[..handle_len]);
                    app.update_widget(api);
                }
            }
        }
    }
}
