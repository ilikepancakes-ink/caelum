// SPDX-License-Identifier: AGPL-3.0-or-later
package im.caelum.app;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattCallback;
import android.bluetooth.BluetoothGattCharacteristic;
import android.bluetooth.BluetoothGattDescriptor;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.BluetoothManager;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanResult;
import android.bluetooth.le.ScanSettings;
import android.content.Context;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The Bluetooth link to a CMF watch, as a second GATT client next to
 * Nothing X, speaking FMC "channel K" (see docs/watch.md): commands are
 * written to FFF2 and answered on FFF1, and the watch's shell on
 * 77D4FF01/77D4FF02 gives up the pairing secret K to {@code AT GETSECRET}.
 * A ping registers this app as a host; app messages then go one at a
 * time, each waiting for its acknowledgement, and the watch app's
 * messages arrive as events. Frames that do not open under K are
 * Nothing X's and are dropped. K and message contents are never logged.
 *
 * <p>All state lives on one handler thread; GATT callbacks post to it,
 * and the listener is called there. The link only runs while started,
 * which {@link WatchCompanion} decides from the settings and from
 * whether the accounts are running.
 */
public final class WatchLink {
    public interface Listener {
        /**
         * The link moved on: {@code off}, {@code connecting},
         * {@code scanning}, {@code waiting-key}, {@code connected},
         * {@code disconnected}, {@code no-watch}, {@code bluetooth-off},
         * {@code missing-permission} or {@code fmc-missing}. The settings
         * section puts these in words.
         */
        void onLinkState(String state);

        /** One chunk of a C1 logical message from the watch app. */
        void onAppMessage(byte[] chunk);

        /** The watch answered that no app is running there to take a chunk. */
        void onNoApp();

        /** The watch chosen without being told one, to remember it. */
        void onWatchFound(String name, String address);
    }

    /** Where K is kept between runs, sealed, in case the shell is slow. */
    public interface KeyCache {
        byte[] load();

        void store(byte[] key);
    }

    private static final String TAG = BuildConfig.FLAVOR;
    private static final UUID CMD_WRITE =
            UUID.fromString("0000FFF2-0000-1000-8000-00805F9B34FB");
    private static final UUID CMD_NOTIFY =
            UUID.fromString("0000FFF1-0000-1000-8000-00805F9B34FB");
    private static final UUID SHELL_WRITE =
            UUID.fromString("77D4FF01-2FE2-2334-0D35-9CCD078F529C");
    private static final UUID SHELL_NOTIFY =
            UUID.fromString("77D4FF02-2FE2-2334-0D35-9CCD078F529C");
    private static final UUID CCCD =
            UUID.fromString("00002902-0000-1000-8000-00805F9B34FB");
    private static final Pattern HEX32 = Pattern.compile("[0-9a-fA-F]{32}");
    private static final long[] RECONNECT_BACKOFF_MS =
            {2_000, 5_000, 10_000, 20_000, 30_000, 60_000};
    /** How often the host registration is renewed. */
    private static final long PING_MS = 20_000;
    private static final long SCAN_MS = 8_000;
    /** The most chunks waiting for the watch; more would be stale anyway. */
    private static final int QUEUE_MAX = 64;

    private final Context context;
    private final Listener listener;
    private final KeyCache keyCache;

    private HandlerThread thread;
    private Handler handler;
    private volatile boolean started;
    private volatile boolean connected;
    /** The watch to connect to, or null to choose a bonded one, or scan. */
    private volatile String address;

    // Handler-thread state.
    private BluetoothGatt gatt;
    private BluetoothGattCharacteristic cmdWrite;
    private BluetoothGattCharacteristic cmdNotify;
    private BluetoothGattCharacteristic shellWrite;
    private BluetoothGattCharacteristic shellNotify;
    private int mtu = 23;
    private byte[] key; // K; never logged
    private int reconnectAttempt;
    private int droppedFrames;
    private final WatchFrameCodec.Reassembler reassembler =
            new WatchFrameCodec.Reassembler();
    private final StringBuilder shellBuffer = new StringBuilder();
    private boolean awaitingSecret;
    private BluetoothLeScanner scanner;
    private ScanCallback scanning;

    // GATT operations, one outstanding at a time, as Android allows.
    private interface GattOp {
        /** True where a callback completes it. */
        boolean start();
    }

    private final Queue<GattOp> opQueue = new ArrayDeque<>();
    private GattOp currentOp;
    private BluetoothGattCharacteristic currentOpChar;
    private BluetoothGattDescriptor currentOpDesc;
    private boolean currentOpIsMtu;

    // App chunks, one in flight, waiting for its acknowledgement.
    private final Queue<byte[]> chunkQueue = new ArrayDeque<>();
    private boolean awaitingAck;
    private long ackDeadlineMs;
    private int ackRetryDelayMs = 500;

    private final Runnable pingRunnable = new Runnable() {
        @Override public void run() {
            if (!started) return;
            if (connected && key != null) sendPing();
            handler.postDelayed(this, PING_MS);
        }
    };

    private final Runnable ackTimeoutRunnable = () -> {
        if (awaitingAck) retryOrDropCurrent("the acknowledgement timed out");
    };

    private final Runnable secretTimeoutRunnable;

    private final Runnable opTimeoutRunnable = () -> {
        if (currentOp == null) return;
        Log.w(TAG, "watch: a GATT operation timed out; going on");
        currentOp = null;
        currentOpChar = null;
        currentOpDesc = null;
        currentOpIsMtu = false;
        advanceOps();
    };

    public WatchLink(Context context, Listener listener, KeyCache keyCache) {
        this.context = context.getApplicationContext();
        this.listener = listener;
        this.keyCache = keyCache;
        secretTimeoutRunnable = () -> {
            if (!awaitingSecret) return;
            awaitingSecret = false;
            // A bare key counts even where the shell's OK never came.
            byte[] parsed = parseSecret(shellBuffer.toString());
            if (parsed != null) {
                onKeyObtained(parsed);
                return;
            }
            byte[] cached = keyCache.load();
            if (cached != null) {
                Log.i(TAG, "watch: the shell did not answer; using the kept key");
                onKeyObtained(cached);
            } else {
                setLink("waiting-key");
                handler.postDelayed(this::requestSecret, 15_000);
            }
        };
    }

    public boolean isStarted() {
        return started;
    }

    /** Whether chunks can reach the watch app now. */
    public boolean isConnected() {
        return connected && key != null;
    }

    /** Starts the link to the watch at {@code address}, or chooses one. */
    public synchronized void start(String address) {
        this.address = address;
        if (started) {
            Handler h = handler;
            if (h != null) {
                h.post(() -> {
                    teardownGatt();
                    reconnectAttempt = 0;
                    connect();
                });
            }
            return;
        }
        started = true;
        thread = new HandlerThread("watch-link");
        thread.start();
        handler = new Handler(thread.getLooper());
        handler.post(this::connect);
    }

    public synchronized void stop() {
        if (!started) return;
        started = false;
        connected = false;
        Handler h = handler;
        HandlerThread ending = thread;
        thread = null;
        if (h != null) {
            h.post(() -> {
                teardownGatt();
                setLink("off");
            });
        }
        if (ending != null) {
            ending.quitSafely();
            // Wait for the teardown, so a start right after cannot have
            // its connection closed by this stop. The listener runs on
            // that thread and must not wait for itself.
            if (Thread.currentThread() != ending) {
                try {
                    ending.join(2_000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }

    /**
     * Queues one C1 chunk (at most 128 bytes) for the watch app. False
     * where the link is off or the queue is full; the caller then knows
     * the logical message did not go, rather than half of it going.
     */
    public boolean sendChunk(byte[] chunk) {
        Handler h = handler;
        if (!started || h == null || chunk == null || chunk.length == 0
                || chunk.length > 128) {
            return false;
        }
        byte[] copy = Arrays.copyOf(chunk, chunk.length);
        h.post(() -> {
            if (chunkQueue.size() >= QUEUE_MAX) {
                Log.w(TAG, "watch: the send queue is full; a chunk is dropped");
                return;
            }
            chunkQueue.add(copy);
            processChunkQueue();
        });
        return true;
    }

    /**
     * The bonded devices the settings section offers, CMF and watch named
     * ones first, as name and address pairs. Empty without permission.
     */
    public static List<String[]> bondedCandidates(Context context) {
        List<String[]> watches = new ArrayList<>();
        List<String[]> others = new ArrayList<>();
        try {
            BluetoothAdapter adapter = adapter(context);
            if (adapter == null) return watches;
            Set<BluetoothDevice> bonded = adapter.getBondedDevices();
            if (bonded == null) return watches;
            for (BluetoothDevice device : bonded) {
                String name = safeName(device);
                String[] pair = {name == null ? "(unnamed)" : name, device.getAddress()};
                if (looksLikeWatch(name)) watches.add(pair);
                else others.add(pair);
            }
        } catch (SecurityException e) {
            Log.w(TAG, "watch: listing bonded devices needs permission");
        }
        watches.addAll(others);
        return watches;
    }

    /**
     * Scans once for watches in range, for the settings section, and
     * answers with name and address pairs on the main thread. Before
     * Android 12 a scan also needs the location permission, without
     * which it finds nothing; a bonded watch needs no scan.
     */
    public static void scanCandidates(
            Context context, Consumer<List<String[]>> answer) {
        Handler main = new Handler(context.getMainLooper());
        Map<String, String[]> found = new LinkedHashMap<>();
        BluetoothLeScanner scanner;
        try {
            BluetoothAdapter adapter = adapter(context);
            scanner = adapter == null ? null : adapter.getBluetoothLeScanner();
        } catch (SecurityException e) {
            scanner = null;
        }
        if (scanner == null) {
            main.post(() -> answer.accept(new ArrayList<>()));
            return;
        }
        BluetoothLeScanner leScanner = scanner;
        ScanCallback callback = new ScanCallback() {
            @Override public void onScanResult(int type, ScanResult result) {
                String[] pair = candidateOf(result);
                if (pair != null) found.put(pair[1], pair);
            }

            @Override public void onScanFailed(int error) {
                Log.w(TAG, "watch: the scan failed (" + error + ")");
            }
        };
        try {
            leScanner.startScan(null,
                    new ScanSettings.Builder()
                            .setScanMode(ScanSettings.SCAN_MODE_BALANCED)
                            .build(),
                    callback);
        } catch (SecurityException e) {
            Log.w(TAG, "watch: scanning needs permission");
            main.post(() -> answer.accept(new ArrayList<>()));
            return;
        }
        main.postDelayed(() -> {
            try {
                leScanner.stopScan(callback);
            } catch (Exception ignored) {
                // Bluetooth went off meanwhile; the results still count.
            }
            answer.accept(new ArrayList<>(found.values()));
        }, SCAN_MS);
    }

    private static BluetoothAdapter adapter(Context context) {
        BluetoothManager manager =
                (BluetoothManager) context.getSystemService(Context.BLUETOOTH_SERVICE);
        return manager == null ? null : manager.getAdapter();
    }

    private static boolean looksLikeWatch(String name) {
        if (name == null) return false;
        String lower = name.toLowerCase(Locale.US);
        // Earbuds share the CMF name (CMF Buds Pro 2) and are bonded
        // too, so the brand alone never counts as a watch.
        if (lower.contains("buds") || lower.contains("earbud")
                || lower.contains("headphone")) {
            return false;
        }
        return lower.contains("watch");
    }

    private static String safeName(BluetoothDevice device) {
        try {
            return device.getName();
        } catch (SecurityException e) {
            return null;
        }
    }

    private static String[] candidateOf(ScanResult result) {
        BluetoothDevice device = result.getDevice();
        String name = null;
        if (result.getScanRecord() != null) name = result.getScanRecord().getDeviceName();
        if (name == null) name = safeName(device);
        if (!looksLikeWatch(name)) return null;
        return new String[]{name, device.getAddress()};
    }

    // The connection, on the handler thread.

    private void connect() {
        if (!started) return;
        BluetoothAdapter adapter;
        try {
            adapter = adapter(context);
        } catch (SecurityException e) {
            setLink("missing-permission");
            scheduleReconnect();
            return;
        }
        if (adapter == null || !adapter.isEnabled()) {
            setLink("bluetooth-off");
            scheduleReconnect();
            return;
        }
        BluetoothDevice device = resolveWatch(adapter);
        if (device == null) {
            // Nothing bonded looks like the watch: scan for one, once,
            // and connect to what the scan finds.
            scanForWatch(adapter);
            return;
        }
        connectTo(device);
    }

    private BluetoothDevice resolveWatch(BluetoothAdapter adapter) {
        try {
            String wanted = address;
            if (wanted != null) {
                try {
                    BluetoothDevice kept = adapter.getRemoteDevice(wanted);
                    // An address kept from before the earbud exclusion
                    // may point at buds; choose anew then.
                    String keptName = safeName(kept);
                    if (keptName == null || looksLikeWatch(keptName)) {
                        return kept;
                    }
                } catch (IllegalArgumentException ignored) {
                    // A kept address that is no address: choose anew.
                }
            }
            Set<BluetoothDevice> bonded = adapter.getBondedDevices();
            if (bonded != null) {
                for (BluetoothDevice device : bonded) {
                    if (looksLikeWatch(safeName(device))) return device;
                }
            }
            return null;
        } catch (SecurityException e) {
            setLink("missing-permission");
            return null;
        }
    }

    private void scanForWatch(BluetoothAdapter adapter) {
        BluetoothLeScanner leScanner;
        try {
            leScanner = adapter.getBluetoothLeScanner();
        } catch (SecurityException e) {
            leScanner = null;
        }
        if (leScanner == null) {
            setLink("no-watch");
            scheduleReconnect();
            return;
        }
        setLink("scanning");
        scanner = leScanner;
        scanning = new ScanCallback() {
            @Override public void onScanResult(int type, ScanResult result) {
                String[] pair = candidateOf(result);
                if (pair == null) return;
                Handler h = handler;
                if (h == null) return;
                BluetoothDevice device = result.getDevice();
                h.post(() -> {
                    if (!started || scanning == null) return;
                    stopScanning();
                    listener.onWatchFound(pair[0], pair[1]);
                    connectTo(device);
                });
            }

            @Override public void onScanFailed(int error) {
                Handler h = handler;
                if (h != null) {
                    h.post(() -> {
                        stopScanning();
                        setLink("no-watch");
                        scheduleReconnect();
                    });
                }
            }
        };
        try {
            leScanner.startScan(null,
                    new ScanSettings.Builder()
                            .setScanMode(ScanSettings.SCAN_MODE_BALANCED)
                            .build(),
                    scanning);
        } catch (SecurityException e) {
            stopScanning();
            setLink("missing-permission");
            scheduleReconnect();
            return;
        }
        handler.postDelayed(() -> {
            if (scanning == null) return;
            stopScanning();
            setLink("no-watch");
            scheduleReconnect();
        }, SCAN_MS);
    }

    private void stopScanning() {
        if (scanner != null && scanning != null) {
            try {
                scanner.stopScan(scanning);
            } catch (Exception ignored) {
                // Bluetooth went off meanwhile.
            }
        }
        scanner = null;
        scanning = null;
    }

    private void connectTo(BluetoothDevice device) {
        if (!started) return;
        String name = safeName(device);
        if (address == null && name != null) {
            listener.onWatchFound(name, device.getAddress());
        }
        setLink("connecting");
        try {
            gatt = device.connectGatt(context, false, gattCallback,
                    BluetoothDevice.TRANSPORT_LE);
        } catch (SecurityException e) {
            setLink("missing-permission");
        }
        if (gatt == null) scheduleReconnect();
    }

    private void scheduleReconnect() {
        if (!started) return;
        long delay = RECONNECT_BACKOFF_MS[
                Math.min(reconnectAttempt, RECONNECT_BACKOFF_MS.length - 1)];
        reconnectAttempt++;
        handler.postDelayed(this::connect, delay);
    }

    private void teardownGatt() {
        connected = false;
        key = null;
        awaitingAck = false;
        awaitingSecret = false;
        chunkQueue.clear();
        opQueue.clear();
        currentOp = null;
        reassembler.reset();
        shellBuffer.setLength(0);
        mtu = 23;
        stopScanning();
        if (handler != null) {
            handler.removeCallbacks(pingRunnable);
            handler.removeCallbacks(ackTimeoutRunnable);
            handler.removeCallbacks(secretTimeoutRunnable);
            handler.removeCallbacks(opTimeoutRunnable);
        }
        if (gatt != null) {
            try {
                gatt.disconnect();
            } catch (Exception ignored) {}
            try {
                gatt.close();
            } catch (Exception ignored) {}
            gatt = null;
        }
        cmdWrite = cmdNotify = shellWrite = shellNotify = null;
    }

    // GATT callbacks: everything posts to the handler thread.

    private final BluetoothGattCallback gattCallback = new BluetoothGattCallback() {
        @Override public void onConnectionStateChange(
                BluetoothGatt g, int status, int newState) {
            Handler h = handler;
            if (h == null) return;
            h.post(() -> {
                if (g != gatt) return; // An earlier connection, given up.
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    connected = true;
                    reconnectAttempt = 0;
                    setLink("connecting");
                    try {
                        g.discoverServices();
                    } catch (SecurityException e) {
                        setLink("missing-permission");
                    }
                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    Log.i(TAG, "watch: disconnected (status " + status + ")");
                    teardownGatt();
                    if (started) {
                        setLink("disconnected");
                        scheduleReconnect();
                    }
                }
            });
        }

        @Override public void onServicesDiscovered(BluetoothGatt g, int status) {
            Handler h = handler;
            if (h != null) h.post(() -> onServicesReady(g, status));
        }

        @Override public void onMtuChanged(BluetoothGatt g, int newMtu, int status) {
            Handler h = handler;
            if (h == null) return;
            h.post(() -> {
                mtu = newMtu;
                if (currentOpIsMtu) completeOp();
            });
        }

        @Override public void onCharacteristicWrite(
                BluetoothGatt g, BluetoothGattCharacteristic characteristic, int status) {
            Handler h = handler;
            if (h == null) return;
            h.post(() -> {
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    Log.w(TAG, "watch: a GATT write failed (" + status + ")");
                }
                if (characteristic == currentOpChar) completeOp();
            });
        }

        @Override public void onDescriptorWrite(
                BluetoothGatt g, BluetoothGattDescriptor descriptor, int status) {
            Handler h = handler;
            if (h == null) return;
            h.post(() -> {
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    Log.w(TAG, "watch: enabling notifications failed (" + status + ")");
                }
                if (descriptor == currentOpDesc) completeOp();
            });
        }

        // Android 13 and later.
        @Override public void onCharacteristicChanged(
                BluetoothGatt g, BluetoothGattCharacteristic characteristic, byte[] value) {
            onNotify(characteristic, value);
        }

        // Before Android 13, where the value is read off the characteristic.
        @SuppressWarnings("deprecation")
        @Override public void onCharacteristicChanged(
                BluetoothGatt g, BluetoothGattCharacteristic characteristic) {
            onNotify(characteristic, characteristic.getValue());
        }
    };

    private void onNotify(BluetoothGattCharacteristic characteristic, byte[] value) {
        Handler h = handler;
        if (h == null || value == null) return;
        byte[] copy = Arrays.copyOf(value, value.length);
        UUID uuid = characteristic.getUuid();
        h.post(() -> {
            if (SHELL_NOTIFY.equals(uuid)) onShellData(copy);
            else if (CMD_NOTIFY.equals(uuid)) onCommandData(copy);
        });
    }

    private void onServicesReady(BluetoothGatt g, int status) {
        if (g != gatt) return;
        if (status != BluetoothGatt.GATT_SUCCESS) {
            Log.w(TAG, "watch: service discovery failed (" + status + ")");
            return;
        }
        for (BluetoothGattService service : g.getServices()) {
            for (BluetoothGattCharacteristic c : service.getCharacteristics()) {
                UUID uuid = c.getUuid();
                if (CMD_WRITE.equals(uuid)) cmdWrite = c;
                else if (CMD_NOTIFY.equals(uuid)) cmdNotify = c;
                else if (SHELL_WRITE.equals(uuid)) shellWrite = c;
                else if (SHELL_NOTIFY.equals(uuid)) shellNotify = c;
            }
        }
        if (cmdWrite == null || cmdNotify == null
                || shellWrite == null || shellNotify == null) {
            // The patched firmware and its app loader are not on this watch.
            setLink("fmc-missing");
            return;
        }
        enqueueOp(() -> {
            currentOpIsMtu = true;
            try {
                return g.requestMtu(247);
            } catch (SecurityException e) {
                return false;
            }
        });
        enqueueNotifyEnable(cmdNotify);
        enqueueNotifyEnable(shellNotify);
        enqueueOp(() -> {
            requestSecret();
            return false;
        });
    }

    private void enqueueNotifyEnable(BluetoothGattCharacteristic characteristic) {
        enqueueOp(() -> {
            try {
                gatt.setCharacteristicNotification(characteristic, true);
                BluetoothGattDescriptor cccd = characteristic.getDescriptor(CCCD);
                if (cccd == null) return false;
                currentOpDesc = cccd;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    return gatt.writeDescriptor(
                            cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
                            == BluetoothGatt.GATT_SUCCESS;
                }
                // Before Android 13 the value is set on the descriptor.
                @SuppressWarnings("deprecation")
                boolean set = cccd.setValue(
                        BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE);
                @SuppressWarnings("deprecation")
                boolean wrote = set && gatt.writeDescriptor(cccd);
                return wrote;
            } catch (SecurityException e) {
                setLink("missing-permission");
                return false;
            }
        });
    }

    // The shell, and K.

    private void requestSecret() {
        if (!connected || shellWrite == null) return;
        shellBuffer.setLength(0);
        awaitingSecret = true;
        setLink("waiting-key");
        enqueueWrite(shellWrite, "AT GETSECRET\r\n".getBytes(StandardCharsets.US_ASCII));
        handler.removeCallbacks(secretTimeoutRunnable);
        handler.postDelayed(secretTimeoutRunnable, 5_000);
    }

    private void onShellData(byte[] data) {
        if (!awaitingSecret) return;
        // The reply can hold K: it is never logged.
        shellBuffer.append(new String(data, StandardCharsets.US_ASCII));
        String text = shellBuffer.toString();
        if (!text.contains("OK")) return;
        awaitingSecret = false;
        handler.removeCallbacks(secretTimeoutRunnable);
        byte[] parsed = parseSecret(text);
        if (parsed != null) {
            onKeyObtained(parsed);
            return;
        }
        byte[] cached = keyCache.load();
        if (cached != null) {
            Log.i(TAG, "watch: the shell gave no key; using the kept key");
            onKeyObtained(cached);
        } else {
            handler.postDelayed(this::requestSecret, 15_000);
        }
    }

    private byte[] parseSecret(String text) {
        Matcher matcher = HEX32.matcher(text);
        while (matcher.find()) {
            byte[] parsed = WatchFrameCodec.parseHexKey(matcher.group());
            if (parsed != null) return parsed;
        }
        return null;
    }

    private void onKeyObtained(byte[] obtained) {
        key = obtained;
        keyCache.store(obtained);
        sendPing();
        setLink("connected");
        handler.removeCallbacks(pingRunnable);
        handler.postDelayed(pingRunnable, PING_MS);
        processChunkQueue();
    }

    // Frames.

    private void sendPing() {
        if (key == null || cmdWrite == null) return;
        enqueueFrame(WatchFrameCodec.encode(
                key, WatchFrameCodec.PING, new byte[]{0}));
    }

    private void enqueueFrame(byte[] frame) {
        int chunk = Math.max(20, mtu - 3);
        for (int offset = 0; offset < frame.length; offset += chunk) {
            int count = Math.min(chunk, frame.length - offset);
            enqueueWrite(cmdWrite, Arrays.copyOfRange(frame, offset, offset + count));
        }
    }

    private void onCommandData(byte[] data) {
        for (byte[] frame : reassembler.feed(data)) {
            if (key == null) continue; // Nothing can be checked before K.
            WatchFrameCodec.Decoded decoded = WatchFrameCodec.decode(key, frame);
            if (decoded == null) {
                droppedFrames++;
                if (droppedFrames == 1 || droppedFrames % 50 == 0) {
                    Log.i(TAG, "watch: dropped " + droppedFrames
                            + " frame(s) that are not ours");
                }
                continue;
            }
            switch (decoded.command) {
                case WatchFrameCodec.PING_REPLY:
                    setLink("connected");
                    break;
                case WatchFrameCodec.ACK:
                    if (decoded.plain.length >= 1) {
                        onChunkAck(decoded.plain[0] & 0xFF);
                    }
                    break;
                case WatchFrameCodec.EVENT:
                    // A sequence byte and the app's slot precede the chunk.
                    if (decoded.plain.length >= 2) {
                        listener.onAppMessage(Arrays.copyOfRange(
                                decoded.plain, 2, decoded.plain.length));
                    }
                    break;
                default:
                    Log.w(TAG, "watch: an unknown frame command 0x"
                            + Integer.toHexString(decoded.command));
            }
        }
    }

    // The chunk queue, paced by acknowledgements.

    private void processChunkQueue() {
        if (awaitingAck || chunkQueue.isEmpty()) return;
        if (!connected || key == null || cmdWrite == null) return;
        ackDeadlineMs = System.currentTimeMillis() + 30_000;
        ackRetryDelayMs = 500;
        sendCurrentChunk();
    }

    private void sendCurrentChunk() {
        byte[] chunk = chunkQueue.peek();
        if (chunk == null) return;
        byte[] plain = new byte[1 + chunk.length];
        plain[0] = (byte) 0xFF; // The app that runs, whichever slot it is in.
        System.arraycopy(chunk, 0, plain, 1, chunk.length);
        awaitingAck = true;
        enqueueFrame(WatchFrameCodec.encode(key, WatchFrameCodec.MSG, plain));
        handler.removeCallbacks(ackTimeoutRunnable);
        handler.postDelayed(ackTimeoutRunnable, 3_000);
    }

    private void onChunkAck(int status) {
        if (!awaitingAck) return;
        handler.removeCallbacks(ackTimeoutRunnable);
        switch (status) {
            case 0: // It arrived.
                chunkQueue.poll();
                awaitingAck = false;
                processChunkQueue();
                break;
            case 8: // The watch app's queue is full.
            case 9: // The watch app is paused.
                retryOrDropCurrent(status == 8 ? "its queue is full" : "it is paused");
                break;
            case 7: // No app runs on the watch to take it.
                chunkQueue.clear();
                awaitingAck = false;
                listener.onNoApp();
                break;
            default:
                Log.w(TAG, "watch: a chunk was refused, status " + status);
                chunkQueue.poll();
                awaitingAck = false;
                processChunkQueue();
        }
    }

    private void retryOrDropCurrent(String why) {
        if (System.currentTimeMillis() >= ackDeadlineMs
                || !connected || key == null) {
            Log.w(TAG, "watch: giving up on a chunk (" + why + ")");
            chunkQueue.poll();
            awaitingAck = false;
            processChunkQueue();
            return;
        }
        int delay = ackRetryDelayMs;
        ackRetryDelayMs = Math.min(ackRetryDelayMs * 2, 5_000);
        handler.postDelayed(() -> {
            if (awaitingAck && connected && key != null) sendCurrentChunk();
        }, delay);
    }

    // GATT operations, serialized.

    private void enqueueWrite(BluetoothGattCharacteristic characteristic, byte[] value) {
        enqueueOp(() -> {
            if (gatt == null || characteristic == null) return false;
            currentOpChar = characteristic;
            try {
                int properties = characteristic.getProperties();
                characteristic.setWriteType(
                        (properties
                                        & BluetoothGattCharacteristic
                                                .PROPERTY_WRITE_NO_RESPONSE)
                                        != 0
                                && (properties
                                                & BluetoothGattCharacteristic.PROPERTY_WRITE)
                                        == 0
                                ? BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
                                : BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    return gatt.writeCharacteristic(characteristic, value,
                                    characteristic.getWriteType())
                            == BluetoothGatt.GATT_SUCCESS;
                }
                // Before Android 13 the value is set on the characteristic.
                @SuppressWarnings("deprecation")
                boolean set = characteristic.setValue(value);
                @SuppressWarnings("deprecation")
                boolean wrote = set && gatt.writeCharacteristic(characteristic);
                if (wrote) return true;
                // The stack was busy despite the serialization: try again.
                handler.postDelayed(() -> {
                    if (currentOp != null && currentOpChar == characteristic
                            && gatt != null) {
                        try {
                            @SuppressWarnings("deprecation")
                            boolean again = characteristic.setValue(value);
                            if (again) {
                                @SuppressWarnings("deprecation")
                                boolean done = gatt.writeCharacteristic(characteristic);
                            }
                        } catch (SecurityException ignored) {}
                    }
                }, 300);
                return true;
            } catch (SecurityException e) {
                setLink("missing-permission");
                return false;
            }
        });
    }

    private void enqueueOp(GattOp op) {
        opQueue.add(op);
        advanceOps();
    }

    private void advanceOps() {
        while (currentOp == null && !opQueue.isEmpty()) {
            GattOp op = opQueue.poll();
            currentOp = op;
            currentOpChar = null;
            currentOpDesc = null;
            currentOpIsMtu = false;
            boolean async;
            try {
                async = op.start();
            } catch (Exception e) {
                Log.w(TAG, "watch: a GATT operation failed: "
                        + e.getClass().getSimpleName());
                async = false;
            }
            if (async) {
                handler.removeCallbacks(opTimeoutRunnable);
                handler.postDelayed(opTimeoutRunnable, 6_000);
            } else {
                currentOp = null;
            }
        }
    }

    private void completeOp() {
        handler.removeCallbacks(opTimeoutRunnable);
        currentOp = null;
        currentOpChar = null;
        currentOpDesc = null;
        currentOpIsMtu = false;
        advanceOps();
    }

    private void setLink(String state) {
        listener.onLinkState(state);
    }
}
