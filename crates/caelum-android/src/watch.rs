//! Messages on a CMF watch, the Android half (see `docs/watch.md`):
//! `im.caelum.app.WatchCompanion` owns the Bluetooth link next to
//! Nothing X, the dictation and the settings' choices, and this is the
//! bridge to it. Chunks cross as they are; nothing here knows what one
//! means, and no chunk, key or dictated text is logged.

use std::sync::{Arc, Mutex};

use crate::audio::with_class;
use ::jni::objects::{JByteArray, JClass, JObject, JObjectArray, JString, JValue};
use caelum_ui::{WatchDictation, WatchHooks, WatchLink, WatchState, WatchTransportEvent};

const COMPANION: &str = "im.caelum.app.WatchCompanion";

/// Where what the watch and the platform report goes: the window's
/// session logic, replacing an earlier window's.
static EVENTS: Mutex<Option<async_channel::Sender<WatchTransportEvent>>> = Mutex::new(None);
/// The link state Java last said, in its words (`connected`, …).
static LINK: Mutex<String> = Mutex::new(String::new());
/// The watch answered that its Messages app does not run.
static NO_APP: Mutex<bool> = Mutex::new(false);
/// The link state last handed to the window, so the ping's repeated
/// `connected` is not handed over again every few seconds.
static TOLD: Mutex<Option<WatchLink>> = Mutex::new(None);
/// The pairing key, unsealed once; `None` outside until it is read.
static KEY: Mutex<Option<Option<[u8; 32]>>> = Mutex::new(None);
/// The watches a scan or the bonded list last offered, by name and
/// address, for a settings picker that wants them. The connect hook
/// itself chooses without one.
static CANDIDATES: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
/// How pairing last stood in Java: `confirmed`, `refused` or `none`.
/// The code itself never crosses into Java.
static PAIRING: Mutex<String> = Mutex::new(String::new());

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// The watch hooks for the window.
pub fn hooks() -> WatchHooks {
    let (sender, incoming) = async_channel::unbounded();
    *lock(&EVENTS) = Some(sender);
    *lock(&TOLD) = None;
    // The link may have started before the window existed.
    call_void(::jni::jni_str!("announce"));
    WatchHooks {
        state: Arc::new(state),
        set_enabled: Arc::new(|on| call_bool(::jni::jni_str!("setEnabled"), on)),
        connect: Arc::new(|| {
            // Choose the bonded CMF watch, or scan for one, in Java;
            // this also asks for the Bluetooth and microphone
            // permissions, as the settings' connect action should.
            let result = with_class(COMPANION, |env, class| {
                let none = JObject::null();
                env.call_static_method(
                    class,
                    ::jni::jni_str!("connect"),
                    ::jni::jni_sig!("(Ljava/lang/String;Ljava/lang/String;)V"),
                    &[JValue::Object(&none), JValue::Object(&none)],
                )
                .map(drop)
            });
            if let Err(e) = result {
                log::warn!("connecting a watch: {e}");
            }
        }),
        forget: Arc::new(|| {
            *lock(&KEY) = Some(None);
            *lock(&NO_APP) = false;
            call_void(::jni::jni_str!("forget"));
        }),
        set_previews: Arc::new(|on| call_bool(::jni::jni_str!("setPreviews"), on)),
        confirm_pairing: Arc::new(|matches| call_bool(::jni::jni_str!("confirmPairing"), matches)),
        dictate: Arc::new(|| call_void(::jni::jni_str!("startDictation"))),
        stop_dictate: Arc::new(|| call_void(::jni::jni_str!("stopDictation"))),
        send: Arc::new(|chunk: Vec<u8>| {
            // One that cannot go is dropped; the watch asks again.
            let _ = send_chunk(&chunk);
        }),
        key: Arc::new(key),
        persist_key: Arc::new(persist_key),
        incoming,
    }
}

/// The watches the last scan or bonded list offered, by name and
/// address. Nothing in the settings asks yet; `connect` chooses.
#[allow(dead_code)]
pub fn candidates() -> Vec<(String, String)> {
    lock(&CANDIDATES).clone()
}

/// Scans for watches in range; the answer replaces [`candidates`].
#[allow(dead_code)]
pub fn scan_candidates() {
    call_void(::jni::jni_str!("scanCandidates"));
}

/// How pairing last stood in Java, for want of a hook that asks.
#[allow(dead_code)]
pub fn pairing_state() -> String {
    lock(&PAIRING).clone()
}

fn state() -> WatchState {
    let enabled = call_flag(::jni::jni_str!("enabled"));
    let token = call_string(::jni::jni_str!("linkState")).unwrap_or_else(|| lock(&LINK).clone());
    let (link, error) = link_of(&token, *lock(&NO_APP), enabled);
    WatchState {
        enabled,
        link,
        watch_name: call_string(::jni::jni_str!("watchName")),
        paired: key().is_some(),
        // The session logic fills this in; the platform leaves it.
        pairing_code: None,
        previews: call_flag(::jni::jni_str!("previews")),
        error,
    }
}

/// Java's link words as the settings' link, and what last went wrong
/// in words for the user.
fn link_of(token: &str, no_app: bool, enabled: bool) -> (WatchLink, Option<String>) {
    match token {
        "connected" if no_app => (WatchLink::NoWatchApp, None),
        "connected" => (WatchLink::Connected, None),
        "off" if !enabled => (WatchLink::Off, None),
        "missing-permission" => (
            WatchLink::Searching,
            Some("Allow Bluetooth, so the watch can connect".to_owned()),
        ),
        "bluetooth-off" => (WatchLink::Searching, Some("Bluetooth is off".to_owned())),
        "fmc-missing" => (
            WatchLink::Searching,
            Some(
                "The watch does not offer the FMC app channel; is the \
                 patched firmware with its app loader installed?"
                    .to_owned(),
            ),
        ),
        "no-watch" => (
            WatchLink::Searching,
            Some("No CMF watch found; pair it in Nothing X first".to_owned()),
        ),
        // Connecting, scanning, waiting for the key, disconnected and
        // about to retry, or enabled while the service is not up yet.
        _ => (WatchLink::Searching, None),
    }
}

fn key() -> Option<[u8; 32]> {
    if let Some(key) = *lock(&KEY) {
        return key;
    }
    let loaded = with_class(COMPANION, |env, class| {
        let array = env
            .call_static_method(
                class,
                ::jni::jni_str!("loadPairingKey"),
                ::jni::jni_sig!("()[B"),
                &[],
            )?
            .l()?;
        if array.is_null() {
            return Ok(None);
        }
        // SAFETY: loadPairingKey returns byte[], and this is the only
        // wrapper for the local reference.
        let array = unsafe { JByteArray::from_raw(env, array.into_raw()) };
        Ok(Some(env.convert_byte_array(&array)?))
    })
    .unwrap_or_else(|e| {
        log::warn!("reading the watch pairing key: {e}");
        None
    })
    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
    *lock(&KEY) = Some(loaded);
    loaded
}

fn persist_key(key: Option<[u8; 32]>) {
    *lock(&KEY) = Some(key);
    let result = with_class(COMPANION, |env, class| match &key {
        Some(key) => {
            let array = env.byte_array_from_slice(key)?;
            env.call_static_method(
                class,
                ::jni::jni_str!("storePairingKey"),
                ::jni::jni_sig!("([B)Z"),
                &[JValue::Object(&array)],
            )?
            .z()
            .map(|kept| {
                if !kept {
                    log::warn!("the watch pairing key could not be kept");
                }
            })
        }
        None => env
            .call_static_method(
                class,
                ::jni::jni_str!("clearPairingKey"),
                ::jni::jni_sig!("()V"),
                &[],
            )
            .map(drop),
    });
    if let Err(e) = result {
        log::warn!("keeping the watch pairing key: {e}");
    }
}

fn send_chunk(chunk: &[u8]) -> bool {
    with_class(COMPANION, |env, class| {
        let array = env.byte_array_from_slice(chunk)?;
        env.call_static_method(
            class,
            ::jni::jni_str!("sendChunk"),
            ::jni::jni_sig!("([B)Z"),
            &[JValue::Object(&array)],
        )?
        .z()
    })
    .unwrap_or_else(|e| {
        log::warn!("sending a chunk to the watch: {e}");
        false
    })
}

fn call_void(method: &'static ::jni::strings::JNIStr) {
    let result = with_class(COMPANION, |env, class| {
        env.call_static_method(class, method, ::jni::jni_sig!("()V"), &[])
            .map(drop)
    });
    if let Err(e) = result {
        log::warn!("the watch companion: {e}");
    }
}

fn call_bool(method: &'static ::jni::strings::JNIStr, on: bool) {
    let result = with_class(COMPANION, |env, class| {
        env.call_static_method(class, method, ::jni::jni_sig!("(Z)V"), &[JValue::Bool(on)])
            .map(drop)
    });
    if let Err(e) = result {
        log::warn!("the watch companion: {e}");
    }
}

fn call_flag(method: &'static ::jni::strings::JNIStr) -> bool {
    with_class(COMPANION, |env, class| {
        env.call_static_method(class, method, ::jni::jni_sig!("()Z"), &[])?
            .z()
    })
    .unwrap_or(false)
}

fn call_string(method: &'static ::jni::strings::JNIStr) -> Option<String> {
    with_class(COMPANION, |env, class| {
        let value =
            env.call_static_method(class, method, ::jni::jni_sig!("()Ljava/lang/String;"), &[])?;
        crate::audio::optional_string(env, value)
    })
    .ok()
    .flatten()
}

fn emit(event: WatchTransportEvent) {
    if let Some(sender) = lock(&EVENTS).as_ref() {
        sender.try_send(event).ok();
    }
}

/// Hands the link state to the window, where it changed.
fn tell_link() {
    let token = lock(&LINK).clone();
    let (link, _) = link_of(&token, *lock(&NO_APP), true);
    let mut told = lock(&TOLD);
    if *told != Some(link) {
        *told = Some(link);
        drop(told);
        emit(WatchTransportEvent::LinkState(link));
    }
}

/// A String argument that Java gave a native method.
fn argument(env: &mut ::jni::EnvUnowned<'_>, text: &JString<'_>) -> Option<String> {
    if text.is_null() {
        return None;
    }
    env.with_env(|env| -> ::jni::errors::Result<_> { text.try_to_string(env).map(Some) })
        .resolve::<::jni::errors::LogErrorAndDefault>()
}

/// Called by `im.caelum.app.WatchCompanion` with one C1 chunk from the
/// watch app, on the link's thread.
#[unsafe(no_mangle)]
extern "system" fn Java_im_caelum_app_WatchCompanion_nativeChunk<'local>(
    mut env: ::jni::EnvUnowned<'local>,
    _class: JClass<'local>,
    chunk: JByteArray<'local>,
) {
    let chunk = env
        .with_env(|env| -> ::jni::errors::Result<_> { env.convert_byte_array(&chunk).map(Some) })
        .resolve::<::jni::errors::LogErrorAndDefault>();
    let Some(chunk) = chunk else { return };
    // The Messages app answers, whatever an earlier chunk was told.
    *lock(&NO_APP) = false;
    tell_link();
    emit(WatchTransportEvent::Chunk(chunk));
}

/// Called by `im.caelum.app.WatchCompanion` when the link moved on, in
/// Java's words for it.
#[unsafe(no_mangle)]
extern "system" fn Java_im_caelum_app_WatchCompanion_nativeLinkState<'local>(
    mut env: ::jni::EnvUnowned<'local>,
    _class: JClass<'local>,
    state: JString<'local>,
) {
    let Some(state) = argument(&mut env, &state) else {
        return;
    };
    if state != "connected" {
        *lock(&NO_APP) = false;
    }
    *lock(&LINK) = state;
    tell_link();
}

/// Called by `im.caelum.app.WatchCompanion` when the watch answered
/// that its Messages app does not run.
#[unsafe(no_mangle)]
extern "system" fn Java_im_caelum_app_WatchCompanion_nativeNoApp<'local>(
    _env: ::jni::EnvUnowned<'local>,
    _class: JClass<'local>,
) {
    *lock(&NO_APP) = true;
    tell_link();
}

/// Called by `im.caelum.app.WatchCompanion` as dictation moves on:
/// `listening` with what was heard so far, `draft`, `error` or `done`.
#[unsafe(no_mangle)]
extern "system" fn Java_im_caelum_app_WatchCompanion_nativeDictation<'local>(
    mut env: ::jni::EnvUnowned<'local>,
    _class: JClass<'local>,
    state: JString<'local>,
    text: JString<'local>,
) {
    let Some(state) = argument(&mut env, &state) else {
        return;
    };
    let text = argument(&mut env, &text).unwrap_or_default();
    let state = match state.as_str() {
        "listening" => WatchDictation::Listening,
        "draft" => WatchDictation::Draft,
        "done" => WatchDictation::Done,
        _ => WatchDictation::Error,
    };
    emit(WatchTransportEvent::Dictation { state, text });
}

/// Called by `im.caelum.app.WatchCompanion` when pairing was confirmed
/// or refused in the settings, or the watch was forgotten.
#[unsafe(no_mangle)]
extern "system" fn Java_im_caelum_app_WatchCompanion_nativePairingState<'local>(
    mut env: ::jni::EnvUnowned<'local>,
    _class: JClass<'local>,
    state: JString<'local>,
) {
    if let Some(state) = argument(&mut env, &state) {
        log::info!("watch pairing: {state}");
        *lock(&PAIRING) = state;
    }
}

/// The watches a scan found, as Java hands them over.
type Candidates<'local> = JObjectArray<'local, JString<'local>>;

/// Called by `im.caelum.app.WatchCompanion` with the watches a scan
/// found, name and address alternating.
#[unsafe(no_mangle)]
extern "system" fn Java_im_caelum_app_WatchCompanion_nativeCandidates<'local>(
    mut env: ::jni::EnvUnowned<'local>,
    _class: JClass<'local>,
    candidates: Candidates<'local>,
) {
    let found = env
        .with_env(|env| -> ::jni::errors::Result<_> {
            let mut flat = Vec::new();
            for i in 0..candidates.len(env)? {
                let name = candidates.get_element(env, i)?;
                flat.push(if name.is_null() {
                    String::new()
                } else {
                    name.try_to_string(env)?
                });
            }
            Ok(Some(
                flat.chunks_exact(2)
                    .map(|pair| (pair[0].clone(), pair[1].clone()))
                    .collect::<Vec<_>>(),
            ))
        })
        .resolve::<::jni::errors::LogErrorAndDefault>();
    if let Some(found) = found {
        *lock(&CANDIDATES) = found;
    }
}
