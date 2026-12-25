// SPDX-License-Identifier: AGPL-3.0-or-later
package im.caelum.app;

import android.Manifest;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.util.Base64;
import android.util.Log;

import java.util.ArrayList;
import java.util.List;

/**
 * The phone half of Messages on a CMF watch (see docs/watch.md): the
 * Bluetooth link ({@link WatchLink}), dictation ({@link WatchDictation}),
 * what the settings section chose, and the bridge to the Rust library,
 * which holds the accounts, the pairing exchange and the C1 protocol.
 * This class only moves chunks and state across; it never sees a
 * conversation, and logs neither message contents nor keys.
 *
 * <p>The link runs while the watch is enabled in settings and either
 * {@link ConnectionService} runs (an account is signed in, or the app
 * stays connected while closed) or the activity is there to connect
 * from. The long-term pairing key and the cached channel key are sealed
 * with {@link SecretBox}, as the account secrets are; forgetting the
 * watch deletes both.
 */
public final class WatchCompanion {
    private static final String TAG = BuildConfig.FLAVOR;
    private static final String PREFERENCES = "watch";
    private static final String KEY_ENABLED = "enabled";
    private static final String KEY_ADDRESS = "address";
    private static final String KEY_NAME = "name";
    private static final String KEY_PREVIEWS = "previews";
    private static final String KEY_PAIRED = "paired";
    private static final String KEY_PAIRING_KEY = "pairing-key-sealed";
    private static final String KEY_CHANNEL_KEY = "channel-key-sealed";
    /** Must not clash with the other permission requests in MainActivity. */
    static final int PERMISSION_REQUEST = 10;

    private static WatchLink link;
    private static WatchDictation dictation;
    private static boolean serviceRunning;
    private static boolean dictating;
    // Written on the link's thread, read wherever the settings ask.
    // Not guarded by this class's lock: stopping the link waits for
    // that thread, which must be free to say the link is off.
    private static volatile String linkState = "off";

    private WatchCompanion() {}

    // What the settings section chose. Called from Rust.

    public static boolean enabled() {
        Context context = MainActivity.appContext();
        return context != null && preferences(context).getBoolean(KEY_ENABLED, false);
    }

    public static synchronized void setEnabled(boolean on) {
        Context context = MainActivity.appContext();
        if (context == null) return;
        preferences(context).edit().putBoolean(KEY_ENABLED, on).commit();
        if (on) requestPermissions();
        refresh();
    }

    /**
     * Connects to the watch the user chose in settings, or chooses a
     * bonded one where {@code address} is null, and asks for the
     * permissions that takes. Called from Rust.
     */
    public static synchronized void connect(String address, String name) {
        Context context = MainActivity.appContext();
        if (context == null) return;
        SharedPreferences.Editor edit = preferences(context).edit()
                .putBoolean(KEY_ENABLED, true);
        if (address != null) edit.putString(KEY_ADDRESS, address);
        if (name != null) edit.putString(KEY_NAME, name);
        edit.commit();
        requestPermissions();
        // A link to another watch is given up for this one.
        if (link != null) link.stop();
        refresh();
    }

    /** Forgets the watch: the link, its keys, and the previews choice. */
    public static synchronized void forget() {
        Context context = MainActivity.appContext();
        if (context == null) return;
        preferences(context).edit()
                .putBoolean(KEY_ENABLED, false)
                .putBoolean(KEY_PREVIEWS, false)
                .putBoolean(KEY_PAIRED, false)
                .remove(KEY_ADDRESS)
                .remove(KEY_NAME)
                .remove(KEY_PAIRING_KEY)
                .remove(KEY_CHANNEL_KEY)
                .commit();
        refresh();
        emitPairingState("none");
    }

    public static boolean previews() {
        Context context = MainActivity.appContext();
        return context != null && preferences(context).getBoolean(KEY_PREVIEWS, false);
    }

    public static void setPreviews(boolean on) {
        Context context = MainActivity.appContext();
        if (context == null) return;
        preferences(context).edit().putBoolean(KEY_PREVIEWS, on).commit();
    }

    public static String watchName() {
        Context context = MainActivity.appContext();
        return context == null ? null : preferences(context).getString(KEY_NAME, null);
    }

    public static String watchAddress() {
        Context context = MainActivity.appContext();
        return context == null ? null : preferences(context).getString(KEY_ADDRESS, null);
    }

    /** The link's state, as {@link WatchLink.Listener#onLinkState} says it. */
    public static String linkState() {
        return linkState;
    }

    public static boolean paired() {
        Context context = MainActivity.appContext();
        return context != null && preferences(context).getBoolean(KEY_PAIRED, false);
    }

    // The candidates the settings section offers, as name and address
    // pairs flattened into one array for JNI.

    public static String[] bondedCandidates() {
        Context context = MainActivity.appContext();
        if (context == null) return new String[0];
        return flatten(WatchLink.bondedCandidates(context));
    }

    /** Scans for watches in range; the answer comes to Rust as candidates. */
    public static void scanCandidates() {
        Context context = MainActivity.appContext();
        if (context == null) {
            emitCandidates(new String[0]);
            return;
        }
        requestPermissions();
        WatchLink.scanCandidates(context,
                found -> emitCandidates(flatten(found)));
    }

    private static String[] flatten(List<String[]> pairs) {
        String[] flat = new String[pairs.size() * 2];
        for (int i = 0; i < pairs.size(); i++) {
            flat[i * 2] = pairs.get(i)[0];
            flat[i * 2 + 1] = pairs.get(i)[1];
        }
        return flat;
    }

    // Pairing. The exchange and its six-digit code are Rust's, and the
    // code does not cross into Java; here is only whether the user
    // confirmed it, and the long-term key it leaves, sealed.

    /** The user said in settings whether the codes match. */
    public static synchronized void confirmPairing(boolean matches) {
        Context context = MainActivity.appContext();
        if (context != null) {
            preferences(context).edit().putBoolean(KEY_PAIRED, matches).commit();
        }
        emitPairingState(matches ? "confirmed" : "refused");
    }

    /** Keeps the long-term pairing key, sealed. False where it could not. */
    public static boolean storePairingKey(byte[] key) {
        return storeSealed(KEY_PAIRING_KEY, key);
    }

    /** The long-term pairing key, or null where there is none. */
    public static byte[] loadPairingKey() {
        return loadSealed(KEY_PAIRING_KEY);
    }

    public static void clearPairingKey() {
        Context context = MainActivity.appContext();
        if (context == null) return;
        preferences(context).edit()
                .remove(KEY_PAIRING_KEY)
                .putBoolean(KEY_PAIRED, false)
                .commit();
    }

    private static boolean storeSealed(String preference, byte[] plain) {
        Context context = MainActivity.appContext();
        if (context == null || plain == null) return false;
        byte[] sealed = SecretBox.seal(plain);
        if (sealed == null) return false;
        return preferences(context).edit()
                .putString(preference, Base64.encodeToString(sealed, Base64.NO_WRAP))
                .commit();
    }

    private static byte[] loadSealed(String preference) {
        Context context = MainActivity.appContext();
        if (context == null) return null;
        String stored = preferences(context).getString(preference, null);
        if (stored == null) return null;
        try {
            return SecretBox.open(Base64.decode(stored, Base64.NO_WRAP));
        } catch (IllegalArgumentException e) {
            Log.w(TAG, "watch: a kept key is not readable");
            return null;
        }
    }

    // Chunks and dictation. Called from Rust.

    /** Queues one C1 chunk for the watch app; false where it cannot go. */
    public static synchronized boolean sendChunk(byte[] chunk) {
        return link != null && link.sendChunk(chunk);
    }

    public static synchronized void startDictation() {
        Context context = MainActivity.appContext();
        if (context == null) {
            emitDictation("error", "The app is not ready");
            return;
        }
        if (!allowed(Manifest.permission.RECORD_AUDIO)) {
            requestPermissions();
            emitDictation("error",
                    "Allow " + BuildConfig.NAME + " to use the microphone, "
                            + "then dictate again");
            return;
        }
        if (dictation == null) dictation = new WatchDictation(context);
        dictating = true;
        // The service says it uses the microphone while this goes on.
        ConnectionService.watchChanged();
        emitDictation("listening", "");
        dictation.start(new WatchDictation.Callback() {
            @Override public void onPartial(String text) {
                emitDictation("listening", text);
            }

            @Override public void onFinal(String text) {
                dictationEnded();
                emitDictation("draft", text);
            }

            @Override public void onError(String message) {
                dictationEnded();
                emitDictation("error", message);
            }
        });
    }

    public static synchronized void stopDictation() {
        boolean was = dictating;
        if (dictation != null) dictation.cancel();
        dictationEnded();
        if (was) emitDictation("done", "");
    }

    private static synchronized void dictationEnded() {
        if (!dictating) return;
        dictating = false;
        ConnectionService.watchChanged();
    }

    /** Whether dictation goes on, for the service's foreground type. */
    static synchronized boolean isDictating() {
        return dictating;
    }

    // The link's life, tied to the service and the activity.

    /** {@link ConnectionService} started. */
    static synchronized void serviceStarted(Context context) {
        MainActivity.useContext(context);
        serviceRunning = true;
        refresh();
    }

    /** {@link ConnectionService} is being destroyed. */
    static synchronized void serviceStopped() {
        serviceRunning = false;
        refresh();
    }

    static synchronized void activityStarted() {
        refresh();
    }

    static synchronized void activityStopped() {
        refresh();
    }

    private static synchronized void refresh() {
        Context context = MainActivity.appContext();
        boolean runs = context != null && enabled()
                && (serviceRunning || MainActivity.current() != null);
        if (runs) {
            if (link == null) {
                link = new WatchLink(context, listener, channelKeyCache);
            }
            if (!link.isStarted()) link.start(watchAddress());
        } else {
            if (link != null) link.stop();
            if (dictating) stopDictation();
            if (!enabled()) setLinkState("off");
        }
    }

    private static final WatchLink.KeyCache channelKeyCache = new WatchLink.KeyCache() {
        @Override public byte[] load() {
            byte[] key = loadSealed(KEY_CHANNEL_KEY);
            return key != null && key.length == 16 ? key : null;
        }

        @Override public void store(byte[] key) {
            storeSealed(KEY_CHANNEL_KEY, key);
        }
    };

    private static final WatchLink.Listener listener = new WatchLink.Listener() {
        @Override public void onLinkState(String state) {
            setLinkState(state);
        }

        @Override public void onAppMessage(byte[] chunk) {
            emitChunk(chunk);
        }

        @Override public void onNoApp() {
            emitNoApp();
        }

        @Override public void onWatchFound(String name, String address) {
            Context context = MainActivity.appContext();
            if (context == null || address == null) return;
            preferences(context).edit()
                    .putString(KEY_ADDRESS, address)
                    .putString(KEY_NAME, name)
                    .commit();
        }
    };

    private static void setLinkState(String state) {
        linkState = state;
        emitLinkState(state);
    }

    /**
     * Says the state again, for a Rust library that has just begun
     * listening: the link may have started before the window existed.
     */
    public static void announce() {
        emitLinkState(linkState);
    }

    // Permissions: Bluetooth to talk to the watch, the microphone to
    // dictate. Asked for when the user connects a watch in settings,
    // as the other permissions are asked for when first needed.

    public static void requestPermissions() {
        MainActivity activity = MainActivity.current();
        if (activity == null) return;
        List<String> missing = new ArrayList<>();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            if (!allowed(Manifest.permission.BLUETOOTH_CONNECT)) {
                missing.add(Manifest.permission.BLUETOOTH_CONNECT);
            }
            if (!allowed(Manifest.permission.BLUETOOTH_SCAN)) {
                missing.add(Manifest.permission.BLUETOOTH_SCAN);
            }
        }
        if (!allowed(Manifest.permission.RECORD_AUDIO)) {
            missing.add(Manifest.permission.RECORD_AUDIO);
        }
        if (missing.isEmpty()) return;
        activity.runOnUiThread(() -> activity.requestPermissions(
                missing.toArray(new String[0]), PERMISSION_REQUEST));
    }

    /** The user answered. The link tries again with what it was given. */
    static synchronized void answered() {
        if (link != null && enabled()) link.stop();
        refresh();
        emitCandidates(bondedCandidates());
    }

    static boolean allowed(String permission) {
        Context context = MainActivity.appContext();
        return context != null && context.checkSelfPermission(permission)
                == PackageManager.PERMISSION_GRANTED;
    }

    /** Whether Bluetooth may be used, for the service's foreground type. */
    static boolean bluetoothAllowed() {
        return Build.VERSION.SDK_INT < Build.VERSION_CODES.S
                || allowed(Manifest.permission.BLUETOOTH_CONNECT);
    }

    private static SharedPreferences preferences(Context context) {
        return context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE);
    }

    // To Rust. Guarded, as the link can run before the library loads;
    // the watch's hello repeats, so a chunk dropped then is not lost
    // for good, and announce() repeats the state.

    private static void emitChunk(byte[] chunk) {
        if (!Push.nativeLoaded) return;
        try {
            nativeChunk(chunk);
        } catch (UnsatisfiedLinkError ignored) {}
    }

    private static void emitLinkState(String state) {
        if (!Push.nativeLoaded) return;
        try {
            nativeLinkState(state);
        } catch (UnsatisfiedLinkError ignored) {}
    }

    private static void emitNoApp() {
        if (!Push.nativeLoaded) return;
        try {
            nativeNoApp();
        } catch (UnsatisfiedLinkError ignored) {}
    }

    private static void emitDictation(String state, String text) {
        if (!Push.nativeLoaded) return;
        try {
            nativeDictation(state, text);
        } catch (UnsatisfiedLinkError ignored) {}
    }

    private static void emitPairingState(String state) {
        if (!Push.nativeLoaded) return;
        try {
            nativePairingState(state);
        } catch (UnsatisfiedLinkError ignored) {}
    }

    private static void emitCandidates(String[] candidates) {
        if (!Push.nativeLoaded) return;
        try {
            nativeCandidates(candidates);
        } catch (UnsatisfiedLinkError ignored) {}
    }

    private static native void nativeChunk(byte[] chunk);

    private static native void nativeLinkState(String state);

    private static native void nativeNoApp();

    private static native void nativeDictation(String state, String text);

    private static native void nativePairingState(String state);

    private static native void nativeCandidates(String[] candidates);
}
