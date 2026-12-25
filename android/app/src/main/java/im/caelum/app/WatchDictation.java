// SPDX-License-Identifier: AGPL-3.0-or-later
package im.caelum.app;

import android.content.Context;
import android.content.Intent;
import android.media.AudioDeviceInfo;
import android.media.AudioManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.speech.RecognitionListener;
import android.speech.RecognizerIntent;
import android.speech.SpeechRecognizer;
import android.util.Log;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Dictating a reply for the watch, which has no microphone an FMC app
 * can use: the phone's speech recogniser listens in the background,
 * preferring a connected headset's microphone, and the draft goes back
 * to the watch for the user to send or discard. It is never sent by
 * itself, and what was heard is never logged.
 *
 * <p>The device's language is tried first, then English, each with the
 * on-device recogniser where there is one and then the usual one: the
 * on-device recogniser refuses a language whose model is not downloaded
 * at once, so one refusal is not the end. All of it runs on the main
 * thread, as the recogniser wants.
 */
public final class WatchDictation {
    public interface Callback {
        /** What has been heard so far, while listening goes on. */
        void onPartial(String text);

        /** The finished draft. */
        void onFinal(String text);

        /** Why there is no draft, in words for the watch to show. */
        void onError(String message);
    }

    private static final String TAG = BuildConfig.FLAVOR;

    private final Context context;
    private final Handler main = new Handler(Looper.getMainLooper());
    private SpeechRecognizer recognizer;
    private Callback callback;
    private boolean listening;
    private boolean routedToHeadset;
    // What to try next after a language refusal: the on-device
    // recogniser or not, and the language, empty for its own choice.
    private String[][] attempts = new String[0][];
    private int attemptIndex;
    // Which dictation a recogniser belongs to, so a cancelled one's
    // late answers are not taken for the next one's.
    private int generation;

    public WatchDictation(Context context) {
        this.context = context.getApplicationContext();
    }

    public boolean isListening() {
        return listening;
    }

    public void start(Callback callback) {
        main.post(() -> startOnMain(callback));
    }

    /** Stops listening, without a draft or an error. */
    public void cancel() {
        main.post(this::cancelOnMain);
    }

    private void startOnMain(Callback callback) {
        cancelOnMain();
        this.callback = callback;
        int mine = ++generation;
        String locale = Locale.getDefault().toLanguageTag();
        List<String> languages = new ArrayList<>();
        languages.add(locale);
        if (!"en-US".equalsIgnoreCase(locale)) languages.add("en-US");
        boolean onDevice = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
                && SpeechRecognizer.isOnDeviceRecognitionAvailable(context);
        boolean standard = SpeechRecognizer.isRecognitionAvailable(context);
        List<String[]> chain = new ArrayList<>();
        for (String language : languages) {
            if (onDevice) chain.add(new String[]{"1", language});
            if (standard) chain.add(new String[]{"0", language});
        }
        if (standard) chain.add(new String[]{"0", ""});
        if (chain.isEmpty()) {
            callback.onError("No speech recogniser on this phone");
            this.callback = null;
            return;
        }
        attempts = chain.toArray(new String[0][]);
        attemptIndex = 0;
        routeMicToHeadset();
        tryAttempt(mine);
    }

    private void tryAttempt(int mine) {
        if (mine != generation || attemptIndex >= attempts.length || callback == null) {
            return;
        }
        boolean onDevice = "1".equals(attempts[attemptIndex][0]);
        String language = attempts[attemptIndex][1];
        try {
            recognizer = onDevice
                    ? SpeechRecognizer.createOnDeviceSpeechRecognizer(context)
                    : SpeechRecognizer.createSpeechRecognizer(context);
        } catch (Exception e) {
            if (!advanceAttempt(mine)) {
                fail("The recogniser is unavailable");
            }
            return;
        }
        Log.i(TAG, "watch: dictating with the "
                + (onDevice ? "on-device" : "usual") + " recogniser, language "
                + (language.isEmpty() ? "(its own)" : language));
        recognizer.setRecognitionListener(new RecognitionListener() {
            @Override public void onReadyForSpeech(Bundle params) {}

            @Override public void onBeginningOfSpeech() {}

            @Override public void onRmsChanged(float rmsdB) {}

            @Override public void onBufferReceived(byte[] buffer) {}

            @Override public void onEndOfSpeech() {}

            @Override public void onPartialResults(Bundle partial) {
                String text = firstResult(partial);
                if (mine == generation && text != null && callback != null) {
                    callback.onPartial(text);
                }
            }

            @Override public void onResults(Bundle results) {
                if (mine != generation) return;
                String text = firstResult(results);
                Callback done = callback;
                finish();
                if (done == null) return;
                if (text == null || text.trim().isEmpty()) {
                    done.onError("Didn't catch that");
                } else {
                    done.onFinal(text.trim());
                }
            }

            @Override public void onError(int error) {
                if (mine != generation) return;
                boolean languageError =
                        error == SpeechRecognizer.ERROR_LANGUAGE_NOT_SUPPORTED
                                || error == SpeechRecognizer.ERROR_LANGUAGE_UNAVAILABLE;
                if (languageError && advanceAttempt(mine)) return;
                fail(errorText(error));
            }

            @Override public void onEvent(int eventType, Bundle params) {}
        });

        Intent intent = new Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH);
        intent.putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL,
                RecognizerIntent.LANGUAGE_MODEL_FREE_FORM);
        if (!language.isEmpty()) {
            intent.putExtra(RecognizerIntent.EXTRA_LANGUAGE, language);
        }
        intent.putExtra(RecognizerIntent.EXTRA_PARTIAL_RESULTS, true);
        intent.putExtra(RecognizerIntent.EXTRA_MAX_RESULTS, 1);
        intent.putExtra(RecognizerIntent.EXTRA_PREFER_OFFLINE, onDevice);
        try {
            recognizer.startListening(intent);
            listening = true;
        } catch (Exception e) {
            if (!advanceAttempt(mine)) {
                fail("Could not start listening");
            }
        }
    }

    /** The next recogniser and language, where there is one. */
    private boolean advanceAttempt(int mine) {
        if (attemptIndex + 1 >= attempts.length) return false;
        attemptIndex++;
        if (recognizer != null) {
            try {
                recognizer.destroy();
            } catch (Exception ignored) {}
            recognizer = null;
        }
        listening = false;
        Log.i(TAG, "watch: that dictation language was refused; trying the next");
        // A recogniser restarted at once can say it is busy.
        main.postDelayed(() -> tryAttempt(mine), 300);
        return true;
    }

    private void fail(String message) {
        Callback done = callback;
        finish();
        if (done != null) done.onError(message);
    }

    private void cancelOnMain() {
        generation++;
        finish();
    }

    private void finish() {
        attempts = new String[0][];
        attemptIndex = 0;
        listening = false;
        callback = null;
        unrouteMic();
        if (recognizer != null) {
            try {
                recognizer.destroy();
            } catch (Exception ignored) {}
            recognizer = null;
        }
    }

    private String firstResult(Bundle bundle) {
        if (bundle == null) return null;
        ArrayList<String> results =
                bundle.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION);
        if (results == null || results.isEmpty()) return null;
        return results.get(0);
    }

    /**
     * A connected Bluetooth headset's microphone, where there is one, so
     * dictating feels like talking to the buds and the watch.
     */
    private void routeMicToHeadset() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return;
        try {
            AudioManager audio =
                    (AudioManager) context.getSystemService(Context.AUDIO_SERVICE);
            if (audio == null) return;
            AudioDeviceInfo headset = null;
            for (AudioDeviceInfo device
                    : audio.getDevices(AudioManager.GET_DEVICES_INPUTS)) {
                int type = device.getType();
                if (type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO
                        || type == AudioDeviceInfo.TYPE_BLE_HEADSET) {
                    headset = device;
                    break;
                }
            }
            if (headset == null) return;
            audio.setMode(AudioManager.MODE_IN_COMMUNICATION);
            routedToHeadset = audio.setCommunicationDevice(headset);
            if (routedToHeadset) {
                Log.i(TAG, "watch: dictating through the headset's microphone");
            } else {
                audio.setMode(AudioManager.MODE_NORMAL);
            }
        } catch (Exception e) {
            Log.w(TAG, "watch: routing the microphone failed: "
                    + e.getClass().getSimpleName());
            routedToHeadset = false;
        }
    }

    private void unrouteMic() {
        if (!routedToHeadset) return;
        routedToHeadset = false;
        try {
            AudioManager audio =
                    (AudioManager) context.getSystemService(Context.AUDIO_SERVICE);
            if (audio != null) {
                audio.clearCommunicationDevice();
                audio.setMode(AudioManager.MODE_NORMAL);
            }
        } catch (Exception ignored) {}
    }

    private static String errorText(int error) {
        switch (error) {
            case SpeechRecognizer.ERROR_AUDIO:
                return "Audio error";
            case SpeechRecognizer.ERROR_INSUFFICIENT_PERMISSIONS:
                return "Microphone permission missing";
            case SpeechRecognizer.ERROR_NETWORK:
            case SpeechRecognizer.ERROR_NETWORK_TIMEOUT:
            case SpeechRecognizer.ERROR_SERVER_DISCONNECTED:
                return "Network error while dictating";
            case SpeechRecognizer.ERROR_NO_MATCH:
                return "Didn't catch that";
            case SpeechRecognizer.ERROR_RECOGNIZER_BUSY:
            case SpeechRecognizer.ERROR_TOO_MANY_REQUESTS:
                return "The recogniser is busy";
            case SpeechRecognizer.ERROR_SPEECH_TIMEOUT:
                return "No speech heard";
            case SpeechRecognizer.ERROR_LANGUAGE_NOT_SUPPORTED:
            case SpeechRecognizer.ERROR_LANGUAGE_UNAVAILABLE:
                return "That dictation language is not on this phone";
            default:
                return "Dictation failed";
        }
    }
}
