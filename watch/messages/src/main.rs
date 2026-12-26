// Messages on the wrist: Anemo (Matrix) and Vireo (XMPP) conversations
// the way iMessage works on an Apple Watch, with the phone app as the
// companion. The phone holds the accounts and the end-to-end
// encryption; this app shows the snapshots it is sent over the C1
// protocol (docs/watch.md), encrypted again inside the FMC channel
// because that channel's key is readable in Bluetooth range.
//
// Layout follows the app guide: pure logic in `mod logic` (host
// tests), everything that touches `Api` in `mod device`, compiled
// only for the watch (and the simulator). Canvas UI only:
// rect/text/show.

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
        centred_x, clamp_scroll, decode_blob, encode_blob, encode_confirm, encode_conv,
        encode_hello, encode_pair, encode_reaction, encode_reply, encode_simple, flavour_index,
        flavour_label, flavour_protocol, hit, layout_bubble, move_selection, parse_dictation,
        parse_hello, parse_list, parse_new_message, parse_pair_answer, parse_pair_verdict,
        parse_text, parse_thread, sanitize_into, sas_display, total_unread, widget_value,
        wrap_lines, Conv, DictationState, Entropy, Flavour, Msg, Outbox, Screen, Stored, BLOB_CAP,
        BUBBLE_COLS, DRAFT_CAP, ENTROPY_ACTIONS_NEEDED, HANDLE_CAP, LINE_H, LOGICAL_CAP, MAX_CONVS,
        MAX_MSGS, NAME_CAP, OUT_CAP, QUICK_REPLIES, TAPBACKS,
    };
    use cmf_wp2_app::{
        Api, BUTTON, CROWN, MESSAGE, MOTION, MSG_MAX, PAUSE, RESUME, TOUCH_DOWN, TOUCH_UP,
    };

    cmf_wp2_app::entry!(main);
    cmf_wp2_app::app_icon!(); // needs icon.svg next to Cargo.toml
    cmf_wp2_app::app_features!(cmf_wp2_app::WIDGET);

    const HZ: u16 = 31; // the stock motor PWM frequency
    const BLACK: u16 = 0x0000;
    const WHITE: u16 = 0xFFFF;
    const DIM: u16 = 0x8C71;
    const ACCENT: u16 = 0x2C7F; // iMessage-ish blue, RGB565
    const ACCENT_DIM: u16 = 0x1B4D;
    const GREY_BUBBLE: u16 = 0x39C7;
    const ROW_BG: u16 = 0x2124;
    const GREEN: u16 = 0x07E0;
    const RED: u16 = 0xF800;
    const AMBER: u16 = 0xFD20;

    const VIEW_TOP: i16 = 76;
    const VIEW_BOTTOM: i16 = 392;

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
    static mut LINES: [(u16, u16); 32] = [(0, 0); 32];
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
    fn lines_buf() -> &'static mut [(u16, u16); 32] {
        unsafe { &mut *core::ptr::addr_of_mut!(LINES) }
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
        list_sel: usize,
        list_scroll: usize,
        // Open thread
        thread_handle: [u8; HANDLE_CAP],
        thread_handle_len: u8,
        thread_name: [u8; NAME_CAP],
        thread_name_len: u8,
        thread_group: bool,
        msg_count: usize,
        thread_loaded: bool,
        scroll: i32,
        mark_read_pending: bool,
        loading_older: bool,
        last_older_req: u32,
        // Reply / tapback
        reply_sel: usize,
        reply_scroll: usize,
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
        // Touch / long-press
        touch_down_at: Option<u32>,
        touch_msg: Option<usize>,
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
                list_sel: 0,
                list_scroll: 0,
                thread_handle: [0; HANDLE_CAP],
                thread_handle_len: 0,
                thread_name: [0; NAME_CAP],
                thread_name_len: 0,
                thread_group: false,
                msg_count: 0,
                thread_loaded: false,
                scroll: 0,
                mark_read_pending: false,
                loading_older: false,
                last_older_req: 0,
                reply_sel: 0,
                reply_scroll: 0,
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
                touch_down_at: None,
                touch_msg: None,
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
            self.scroll = i32::MAX / 2; // clamped to the bottom on draw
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
            self.scroll = i32::MAX / 2;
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
                    if self.list_sel >= self.conv_count {
                        self.list_sel = self.conv_count.saturating_sub(1);
                    }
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
            let old_total = thread_total_height(self.msg_count, self.thread_group);
            let from_bottom = old_total - self.scroll;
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
            if self.loading_older && was_loaded {
                // Keep the same messages under the eye: preserve the
                // distance from the bottom.
                let new_total = thread_total_height(self.msg_count, self.thread_group);
                self.scroll = new_total - from_bottom;
            } else if !was_loaded {
                self.scroll = i32::MAX / 2;
            }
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
        // ---- input ----------------------------------------------------

        fn banner_active(&self, api: &Api) -> bool {
            self.banner_len > 0 && (self.banner_until.wrapping_sub(api.now()) as i32) > 0
        }

        fn on_touch_down(&mut self, api: &Api, x: i16, y: i16) {
            // A new-message banner takes the tap first, wherever we are.
            if self.banner_active(api) && self.session.is_some() && hit(x, y, 53, 34, 360, 64) {
                let handle = self.banner_handle;
                let handle_len = self.banner_handle_len as usize;
                // Name/group from the list if we have it.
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
                return;
            }
            match self.screen {
                Screen::Flavour => {
                    for (i, flavour) in [Flavour::Anemo, Flavour::Vireo].iter().enumerate() {
                        let ry = 110 + i as i16 * 100;
                        if hit(x, y, 73, ry, 320, 84) {
                            self.choose_flavour(api, *flavour);
                            return;
                        }
                    }
                    if self.flavour.is_some()
                        && self.stored.keys[flavour_index(self.flavour.unwrap())].is_some()
                        && hit(x, y, 123, 330, 220, 44)
                    {
                        self.forget_pairing(api);
                    }
                }
                Screen::List => {
                    if hit(x, y, 20, 30, 70, 44) {
                        self.screen = Screen::Flavour;
                        self.dirty = true;
                        return;
                    }
                    if !self.list_loaded {
                        return;
                    }
                    for row in 0..4usize {
                        let ry = 84 + row as i16 * 66;
                        if hit(x, y, 53, ry, 360, 60) {
                            let idx = self.list_scroll + row;
                            if idx < self.conv_count {
                                self.list_sel = idx;
                                let conv = convs()[idx];
                                self.open_thread(
                                    api,
                                    conv.handle(),
                                    &conv.name[..conv.name_len as usize],
                                    conv.group,
                                );
                            }
                            return;
                        }
                    }
                }
                Screen::Thread => {
                    if hit(x, y, 20, 30, 70, 44) {
                        self.close_thread(api);
                        return;
                    }
                    if hit(x, y, 123, 400, 220, 48) {
                        self.reply_sel = 0;
                        self.reply_scroll = 0;
                        self.screen = Screen::Reply;
                        self.dirty = true;
                        return;
                    }
                    // Otherwise this may be a long-press on a bubble:
                    // remember where and on what; the loop opens the
                    // tapback picker if the finger stays down.
                    self.touch_down_at = Some(api.now());
                    self.touch_msg = self.msg_at(y);
                }
                Screen::Reply => {
                    if hit(x, y, 93, 84, 280, 52) {
                        self.start_dictation(api);
                        return;
                    }
                    if hit(x, y, 93, 144, 280, 44) {
                        // React to the last message that is not ours.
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
                        return;
                    }
                    for row in 0..4usize {
                        let ry = 200 + row as i16 * 48;
                        if hit(x, y, 93, ry, 280, 42) {
                            let idx = self.reply_scroll + row;
                            if idx < QUICK_REPLIES.len() {
                                self.send_reply(api, QUICK_REPLIES[idx].as_bytes());
                            }
                            return;
                        }
                    }
                }
                Screen::Tapback => {
                    for (i, tapback) in TAPBACKS.iter().enumerate() {
                        let ry = 92 + i as i16 * 50;
                        if hit(x, y, 123, ry, 220, 44) {
                            self.send_reaction(api, tapback.name);
                            return;
                        }
                    }
                }
                Screen::Pairing => {
                    if self.pair_stage == PairStage::Gathering {
                        if hit(x, y, 123, 330, 220, 52) {
                            if self.entropy.ready() {
                                self.start_pairing(api);
                            } else {
                                self.entropy.tap(x, y, api.now());
                                self.dirty = true;
                            }
                            return;
                        }
                        if hit(x, y, 153, 396, 160, 40) {
                            self.leave_pairing(api);
                            self.suppress_pairing = true;
                            self.screen = Screen::Flavour;
                            self.dirty = true;
                            return;
                        }
                        // Every other tap is entropy.
                        self.entropy.tap(x, y, api.now());
                        self.dirty = true;
                    }
                }
                Screen::Sas => {
                    if self.pair_stage != PairStage::WaitingVerdict {
                        if hit(x, y, 73, 300, 150, 56) {
                            self.confirm_pairing(api);
                        } else if hit(x, y, 243, 300, 150, 56) {
                            self.refuse_pairing(api, b"Pairing refused");
                        }
                    }
                }
                Screen::Dictate => {
                    if hit(x, y, 123, 320, 220, 52) {
                        self.send_simple(api, b's');
                        self.screen = Screen::Reply;
                        self.dirty = true;
                    }
                }
                Screen::Draft => {
                    if hit(x, y, 63, 330, 150, 52) {
                        let mut draft = [0u8; DRAFT_CAP];
                        draft[..self.draft_len].copy_from_slice(&draft_buf()[..self.draft_len]);
                        let draft_len = self.draft_len;
                        self.send_reply(api, &draft[..draft_len]);
                    } else if hit(x, y, 253, 330, 150, 52) {
                        self.start_dictation(api);
                    } else if hit(x, y, 153, 396, 160, 40) {
                        self.draft_len = 0;
                        self.screen = Screen::Reply;
                        self.dirty = true;
                    }
                }
            }
        }

        fn on_touch_up(&mut self) {
            self.touch_down_at = None;
            self.touch_msg = None;
        }

        /// Which message row is under screen y, for long-press.
        fn msg_at(&self, y: i16) -> Option<usize> {
            if !(VIEW_TOP..VIEW_BOTTOM).contains(&y) {
                return None;
            }
            let mut row_y = VIEW_TOP - self.scroll as i16;
            for i in 0..self.msg_count {
                let (bubble, _) = bubble_for(i, self.msg_count, self.thread_group);
                if y >= row_y && y < row_y + bubble.height {
                    return Some(i);
                }
                row_y += bubble.height;
            }
            None
        }

        fn check_long_press(&mut self, api: &Api) {
            let (Some(down_at), Some(index)) = (self.touch_down_at, self.touch_msg) else {
                return;
            };
            if api.now().wrapping_sub(down_at) < 600 || self.screen != Screen::Thread {
                return;
            }
            self.touch_down_at = None;
            self.touch_msg = None;
            if index < self.msg_count {
                let msg = msgs()[index];
                let handle = msg.handle();
                self.tapback_handle[..handle.len()].copy_from_slice(handle);
                self.tapback_handle_len = handle.len() as u8;
                self.screen = Screen::Tapback;
                self.start_vibrate(api, 1);
                self.dirty = true;
            }
        }

        fn on_crown(&mut self, api: &Api, delta: i16) {
            match self.screen {
                Screen::List => {
                    if self.conv_count > 0 {
                        self.list_sel = move_selection(self.list_sel, delta, self.conv_count);
                        if self.list_sel < self.list_scroll {
                            self.list_scroll = self.list_sel;
                        } else if self.list_sel >= self.list_scroll + 4 {
                            self.list_scroll = self.list_sel - 3;
                        }
                        self.dirty = true;
                    }
                }
                Screen::Thread => {
                    if delta < 0 && self.scroll <= 0 {
                        // Crown up at the top: older messages, at
                        // most once every three seconds.
                        if api.now().wrapping_sub(self.last_older_req) >= 3000 && self.thread_loaded
                        {
                            self.last_older_req = api.now();
                            self.loading_older = true;
                            let handle = self.thread_handle;
                            let handle_len = self.thread_handle_len as usize;
                            self.send_conv(api, b'o', &handle[..handle_len]);
                            self.set_status(api, b"Loading older...", false, 3000);
                        }
                        return;
                    }
                    self.scroll += delta as i32 * 48;
                    let total = thread_total_height(self.msg_count, self.thread_group);
                    self.scroll = clamp_scroll(self.scroll, total, (VIEW_BOTTOM - VIEW_TOP) as i32);
                    self.dirty = true;
                }
                Screen::Reply => {
                    self.reply_sel = move_selection(self.reply_sel, delta, QUICK_REPLIES.len());
                    if self.reply_sel < self.reply_scroll {
                        self.reply_scroll = self.reply_sel;
                    } else if self.reply_sel >= self.reply_scroll + 4 {
                        self.reply_scroll = self.reply_sel - 3;
                    }
                    self.dirty = true;
                }
                Screen::Pairing => {
                    if self.pair_stage == PairStage::Gathering {
                        self.entropy.crown(delta, api.now());
                        self.dirty = true;
                    }
                }
                _ => {}
            }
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

    // ---- drawing ------------------------------------------------------

    fn text_c(api: &Api, y: i16, text: &str, colour: u16) {
        let chars = crate::logic::char_count(text.as_bytes());
        api.text(centred_x(chars), y, text, colour);
    }

    /// Cut a string to `chars` characters for a row, into `buf`.
    fn trunc<'a>(text: &str, chars: usize, buf: &'a mut [u8; 96]) -> &'a str {
        let mut end = text.len();
        for (count, (at, _)) in text.char_indices().enumerate() {
            if count == chars {
                end = at;
                break;
            }
        }
        let n = end.min(buf.len());
        buf[..n].copy_from_slice(&text.as_bytes()[..n]);
        core::str::from_utf8(&buf[..n]).unwrap_or("")
    }

    fn button(api: &Api, x: i16, y: i16, w: i16, h: i16, label: &str, accent: bool) {
        api.rect(
            x,
            y,
            w as u16,
            h as u16,
            if accent { ACCENT_DIM } else { ROW_BG },
        );
        if accent {
            api.rect(x, y, w as u16, 3, ACCENT);
        }
        let chars = crate::logic::char_count(label.as_bytes());
        api.text(
            x + (w - chars as i16 * 16) / 2,
            y + (h - 16) / 2,
            label,
            WHITE,
        );
    }

    fn header(api: &Api, title: &str, subtitle: &str) {
        let mut buf = [0u8; 96];
        text_c(api, 36, trunc(title, 24, &mut buf), WHITE);
        if !subtitle.is_empty() {
            let mut buf = [0u8; 96];
            text_c(api, 58, trunc(subtitle, 26, &mut buf), DIM);
        }
    }

    /// Layout for message `index`; also fills LINES with its wrapped
    /// body lines and returns how many. Draw before calling again.
    fn bubble_for(index: usize, count: usize, group: bool) -> (crate::logic::Bubble, usize) {
        let msg = msgs()[index];
        let body = msgs()[index].body().to_vec_small();
        let line_count = wrap_lines(&body, BUBBLE_COLS, lines_buf());
        let mut longest = 0usize;
        for &(s, e) in &lines_buf()[..line_count] {
            longest = longest.max(crate::logic::char_count(&body[s as usize..e as usize]));
        }
        let last_own = (0..count).rev().find(|&i| msgs()[i].own);
        let meta = msg.time_len > 0
            || msg.reactions_len > 0
            || (msg.own && last_own == Some(index) && msg.state.label() != "");
        let bubble = layout_bubble(msg.own, line_count, longest, group && !msg.own, meta);
        (bubble, line_count)
    }

    fn thread_total_height(count: usize, group: bool) -> i32 {
        let mut total = 0i32;
        for i in 0..count {
            total += bubble_for(i, count, group).0.height as i32;
        }
        total
    }

    fn draw_flavour(api: &Api, app: &App) {
        header(api, "Messages", "which app on the phone?");
        for (i, flavour) in [Flavour::Anemo, Flavour::Vireo].iter().enumerate() {
            let ry = 110 + i as i16 * 100;
            let selected = app.flavour == Some(*flavour);
            api.rect(73, ry, 320, 84, ROW_BG);
            if selected {
                api.rect(73, ry, 320, 3, ACCENT);
            }
            text_c(api, ry + 12, flavour_label(*flavour), WHITE);
            let paired = app.stored.keys[i].is_some();
            let account_len = app.account_len[i] as usize;
            let mut buf = [0u8; 96];
            let line = if account_len > 0 {
                trunc(
                    core::str::from_utf8(&app.account[i][..account_len]).unwrap_or(""),
                    24,
                    &mut buf,
                )
            } else if paired {
                "paired"
            } else {
                flavour_protocol(*flavour)
            };
            text_c(api, ry + 40, line, DIM);
        }
        if let Some(flavour) = app.flavour {
            if app.stored.keys[flavour_index(flavour)].is_some() {
                button(api, 123, 330, 220, 44, "Forget pairing", false);
            }
        }
        text_c(api, 404, "tap an app to connect", DIM);
    }

    fn draw_list(api: &Api, app: &App) {
        let flavour = app.flavour.unwrap_or(Flavour::Anemo);
        let idx = flavour_index(flavour);
        let account =
            core::str::from_utf8(&app.account[idx][..app.account_len[idx] as usize]).unwrap_or("");
        let app_name = core::str::from_utf8(&app.app_name[idx][..app.app_name_len[idx] as usize])
            .unwrap_or("");
        header(
            api,
            if app_name.is_empty() {
                flavour_label(flavour)
            } else {
                app_name
            },
            account,
        );
        api.text(36, 36, "<", DIM);
        if !app.hello_answered {
            text_c(api, 180, "Connecting...", WHITE);
            let joined = alloc_free_join(b"Open ", flavour_label(flavour).as_bytes(), b" on phone");
            text_c(api, 212, core::str::from_utf8(&joined).unwrap_or(""), DIM);
            return;
        }
        if !app.list_loaded {
            text_c(api, 180, "Loading chats...", WHITE);
            return;
        }
        if app.conv_count == 0 {
            text_c(api, 180, "No conversations", WHITE);
            return;
        }
        for row in 0..4usize {
            let idx = app.list_scroll + row;
            if idx >= app.conv_count {
                break;
            }
            let conv = convs()[idx];
            let ry = 84 + row as i16 * 66;
            if idx == app.list_sel {
                api.rect(53, ry, 360, 60, ROW_BG);
            }
            if conv.unread > 0 {
                api.rect(64, ry + 22, 12, 12, ACCENT);
            }
            let mut buf = [0u8; 96];
            api.text(88, ry + 6, trunc(conv.name(), 18, &mut buf), WHITE);
            let mut buf = [0u8; 96];
            api.text(88, ry + 32, trunc(conv.preview(), 20, &mut buf), DIM);
            if conv.encrypted {
                api.text(392, ry + 6, "*", GREEN);
            }
            if conv.unread > 0 {
                let mut num = [0u8; 24];
                let label = widget_value(Some(conv.unread), &mut num);
                // "3 unread" -> just the number, right aligned.
                let digits = label.split(' ').next().unwrap_or("");
                let chars = digits.len() as i16;
                api.text(408 - chars * 16, ry + 32, digits, ACCENT);
            }
            if conv.mentions > 0 {
                api.text(392, ry + 32, "@", AMBER);
            }
        }
        text_c(api, 404, "crown scroll - tap open", DIM);
    }

    /// Join three byte pieces into a small buffer, as &str. Avoids
    /// formatting machinery for the few composed lines.
    fn alloc_free_join(a: &[u8], b: &[u8], c: &[u8]) -> SmallVec {
        let mut out = SmallVec {
            buf: [0; 256],
            len: 0,
        };
        for piece in [a, b, c] {
            let n = piece.len().min(256 - out.len);
            out.buf[out.len..out.len + n].copy_from_slice(&piece[..n]);
            out.len += n;
        }
        out
    }

    fn draw_thread(api: &Api, app: &mut App) {
        let name = core::str::from_utf8(&app.thread_name[..app.thread_name_len as usize])
            .unwrap_or("Chat")
            .as_bytes()
            .to_vec_small();
        header(api, core::str::from_utf8(&name).unwrap_or("Chat"), "");
        api.text(36, 36, "<", DIM);
        if !app.thread_loaded {
            text_c(api, 200, "Loading...", WHITE);
        } else if app.msg_count == 0 {
            text_c(api, 200, "No messages yet", DIM);
        } else {
            let total = thread_total_height(app.msg_count, app.thread_group);
            app.scroll = clamp_scroll(app.scroll, total, (VIEW_BOTTOM - VIEW_TOP) as i32);
            let last_own = (0..app.msg_count).rev().find(|&i| msgs()[i].own);
            let mut row_y = VIEW_TOP - app.scroll as i16;
            for i in 0..app.msg_count {
                let (bubble, line_count) = bubble_for(i, app.msg_count, app.thread_group);
                let msg = msgs()[i];
                if row_y + bubble.height >= VIEW_TOP && row_y < VIEW_BOTTOM {
                    if app.thread_group && !msg.own {
                        let mut buf = [0u8; 96];
                        api.text(bubble.x + 4, row_y, trunc(msg.sender(), 18, &mut buf), DIM);
                    }
                    let box_y = row_y + bubble.box_y;
                    api.rect(
                        bubble.x,
                        box_y,
                        bubble.width as u16,
                        bubble.box_h as u16,
                        if msg.own { ACCENT } else { GREY_BUBBLE },
                    );
                    let body = msg.body().to_vec_small();
                    for (line, &(s, e)) in lines_buf()[..line_count].iter().enumerate() {
                        let text =
                            core::str::from_utf8(&body[s as usize..e as usize]).unwrap_or("?");
                        api.text(bubble.x + 12, box_y + 6 + line as i16 * LINE_H, text, WHITE);
                    }
                    // Meta line: time, reactions, and the state of
                    // the last own message.
                    let mut meta = SmallVec {
                        buf: [0; 256],
                        len: 0,
                    };
                    let push = |meta: &mut SmallVec, piece: &[u8]| {
                        if meta.len > 0 && !piece.is_empty() {
                            meta.buf[meta.len] = b' ';
                            meta.len += 1;
                        }
                        let n = piece.len().min(256 - meta.len);
                        meta.buf[meta.len..meta.len + n].copy_from_slice(&piece[..n]);
                        meta.len += n;
                    };
                    push(&mut meta, msg.time().as_bytes());
                    push(&mut meta, msg.reactions().as_bytes());
                    if msg.own && last_own == Some(i) {
                        push(&mut meta, msg.state.label().as_bytes());
                    }
                    if meta.len > 0 {
                        let mut meta_buf = [0u8; 96];
                        let text =
                            trunc(core::str::from_utf8(&meta).unwrap_or(""), 24, &mut meta_buf);
                        let chars = crate::logic::char_count(text.as_bytes()) as i16;
                        let x = if msg.own {
                            bubble.x + bubble.width - chars * 16 - 4
                        } else {
                            bubble.x + 4
                        };
                        api.text(x, box_y + bubble.box_h + 2, text, DIM);
                    }
                }
                row_y += bubble.height;
            }
        }
        button(api, 123, 400, 220, 48, "Reply", true);
    }

    fn draw_reply(api: &Api, app: &App) {
        header(api, "Reply", "");
        button(api, 93, 84, 280, 52, "Dictate", true);
        button(api, 93, 144, 280, 44, "React to last", false);
        for row in 0..4usize {
            let idx = app.reply_scroll + row;
            if idx >= QUICK_REPLIES.len() {
                break;
            }
            let ry = 200 + row as i16 * 48;
            if idx == app.reply_sel {
                api.rect(93, ry, 280, 42, ROW_BG);
                api.rect(93, ry, 4, 42, ACCENT);
            }
            text_c(api, ry + 13, QUICK_REPLIES[idx], WHITE);
        }
        text_c(api, 404, "crown scroll - tap send", DIM);
    }

    fn draw_tapback(api: &Api, _app: &App) {
        header(api, "React", "");
        for (i, tapback) in TAPBACKS.iter().enumerate() {
            let ry = 92 + i as i16 * 50;
            button(
                api,
                123,
                ry,
                220,
                44,
                crate::logic::tapback_label(tapback.name),
                false,
            );
        }
    }

    fn draw_pairing(api: &Api, app: &App) {
        let flavour = app.flavour.unwrap_or(Flavour::Anemo);
        let title = alloc_free_join(b"Pair with ", flavour_label(flavour).as_bytes(), b"");
        header(api, core::str::from_utf8(&title).unwrap_or("Pair"), "");
        let lines: &[&str] = &[
            "The watch has no random",
            "source, so tap around and",
            "turn the crown to make",
            "the pairing key.",
        ];
        for (i, line) in lines.iter().enumerate() {
            text_c(api, 110 + i as i16 * 24, line, DIM);
        }
        // Progress bar.
        api.rect(83, 230, 300, 14, ROW_BG);
        let filled = (app.entropy.progress_percent() * 300 / 100) as u16;
        if filled > 0 {
            api.rect(83, 230, filled, 14, ACCENT);
        }
        let mut num = [0u8; 24];
        let label = if app.entropy.ready() {
            "ready to pair"
        } else {
            // "12 of 24 taps and turns", digits by hand.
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
            core::str::from_utf8(&num[..at]).unwrap_or("")
        };
        text_c(api, 256, label, DIM);
        let _ = ENTROPY_ACTIONS_NEEDED;
        match app.pair_stage {
            PairStage::Gathering => {
                button(api, 123, 330, 220, 52, "Pair", app.entropy.ready());
                button(api, 153, 396, 160, 40, "Not now", false);
            }
            PairStage::ComputingPublic | PairStage::ComputingShared => {
                let (done, total) = ladder()
                    .as_ref()
                    .map(|running| running.progress())
                    .unwrap_or((0, 1));
                api.rect(83, 330, 300, 14, ROW_BG);
                let filled = (done as u32 * 300 / total.max(1) as u32) as u16;
                if filled > 0 {
                    api.rect(83, 330, filled, 14, ACCENT);
                }
                text_c(api, 372, "making the key...", WHITE);
            }
            _ => {
                text_c(api, 340, "waiting for phone...", WHITE);
                text_c(api, 372, "open Watch settings there", DIM);
            }
        }
    }

    fn draw_sas(api: &Api, app: &App) {
        header(api, "Check the code", "");
        text_c(api, 110, "Does the phone show", DIM);
        text_c(api, 134, "this code?", DIM);
        let mut code = [0u8; 7];
        sas_display(&app.sas_code, &mut code);
        // Spaced out so it reads at a glance: "0 1 2  3 4 5" is too
        // wide; the grouped form is clear enough at 16 px cells.
        text_c(
            api,
            190,
            core::str::from_utf8(&code).unwrap_or("--- ---"),
            WHITE,
        );
        api.rect(173, 222, 120, 3, ACCENT);
        if app.pair_stage == PairStage::WaitingVerdict {
            text_c(api, 280, "Confirm on the phone too", WHITE);
        } else {
            button(api, 73, 300, 150, 56, "Match", true);
            button(api, 243, 300, 150, 56, "No", false);
        }
    }

    fn draw_dictate(api: &Api, _app: &App) {
        header(api, "Dictate", "");
        text_c(api, 170, "Listening on phone...", CYAN_TEXT);
        text_c(api, 210, "speak now", DIM);
        button(api, 123, 320, 220, 52, "Stop", true);
    }

    const CYAN_TEXT: u16 = 0x07FF;

    fn draw_draft(api: &Api, app: &App) {
        header(api, "Send this?", "");
        let disp = draft_disp()[..app.draft_disp_len].to_vec_small();
        let line_count = wrap_lines(&disp, 24, lines_buf());
        for (i, &(s, e)) in lines_buf()[..line_count.min(9)].iter().enumerate() {
            let text = core::str::from_utf8(&disp[s as usize..e as usize]).unwrap_or("?");
            text_c(api, 100 + i as i16 * 24, text, WHITE);
        }
        button(api, 63, 330, 150, 52, "Send", true);
        button(api, 253, 330, 150, 52, "Again", false);
        button(api, 153, 396, 160, 40, "Discard", false);
    }

    fn draw(api: &Api, app: &mut App) {
        api.rect(0, 0, api.width, api.height, BLACK);
        match app.screen {
            Screen::Flavour => draw_flavour(api, app),
            Screen::List => draw_list(api, app),
            Screen::Thread => draw_thread(api, app),
            Screen::Reply => draw_reply(api, app),
            Screen::Tapback => draw_tapback(api, app),
            Screen::Pairing => draw_pairing(api, app),
            Screen::Sas => draw_sas(api, app),
            Screen::Dictate => draw_dictate(api, app),
            Screen::Draft => draw_draft(api, app),
        }
        // New-message banner over the top.
        if app.banner_active(api) {
            api.rect(53, 34, 360, 64, ACCENT_DIM);
            api.rect(53, 34, 360, 3, ACCENT);
            let banner = app.banner[..app.banner_len].to_vec_small();
            let line_count = wrap_lines(&banner, 21, lines_buf());
            for (i, &(s, e)) in lines_buf()[..line_count.min(2)].iter().enumerate() {
                let text = core::str::from_utf8(&banner[s as usize..e as usize]).unwrap_or("?");
                text_c(api, 48 + i as i16 * 22, text, WHITE);
            }
        }
        // Status line near the bottom.
        if app.status_len > 0 && (app.status_until.wrapping_sub(api.now()) as i32) > 0 {
            let status = app.status[..app.status_len].to_vec_small();
            let line_count = wrap_lines(&status, 24, lines_buf());
            let shown = line_count.min(2);
            let y0 = 466 - 30 - shown as i16 * 22;
            api.rect(53, y0 - 6, 360, (shown as i16 * 22 + 12) as u16, ROW_BG);
            for (i, &(s, e)) in lines_buf()[..shown].iter().enumerate() {
                let text = core::str::from_utf8(&status[s as usize..e as usize]).unwrap_or("?");
                text_c(
                    api,
                    y0 + i as i16 * 22,
                    text,
                    if app.status_error { RED } else { WHITE },
                );
            }
        }
        api.show();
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
        let mut app = App::new(stored);
        draw(api, &mut app);
        app.dirty = false;
        if app.flavour.is_some() {
            app.send_hello(api);
        }
        app.update_widget(api);

        loop {
            // Wake for: vibrate pulses, hello retries, outbox pacing,
            // banner/status expiry, long-press, keep-screen, and the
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
            if let Some(down_at) = app.touch_down_at {
                wait = wait.min(ms_until(now, down_at.wrapping_add(600)));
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
                    app.check_long_press(api);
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
                        app.send_hello(api);
                        app.dirty = true;
                    }
                    TOUCH_DOWN => app.on_touch_down(api, e.x, e.y),
                    TOUCH_UP => app.on_touch_up(),
                    CROWN => app.on_crown(api, e.delta),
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
                draw(api, &mut app);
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
