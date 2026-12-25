// SPDX-License-Identifier: AGPL-3.0-or-later
package im.caelum.app;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.zip.CRC32;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The FMC "channel K" frames a CMF watch exchanges with a phone app that
 * runs next to Nothing X (see docs/watch.md). Pure Java, with no Android
 * imports, so it can be tested on the host
 * (android/app/src/test/java/im/caelum/app/WatchFrameCodecTest.java).
 *
 * <p>A frame is {@code F5}, the body length as two bytes big-endian,
 * {@code FFFF 0001 0001}, the command as two bytes big-endian, then the
 * body: AES-128-CBC under the watch's pairing secret K, with a fixed IV,
 * of the plain bytes, their CRC-32 little-endian, and PKCS7 padding.
 * K is readable by any Bluetooth client in range, which is why the
 * messages inside these frames carry their own encryption; nothing here
 * may log K or a frame's contents.
 */
public final class WatchFrameCodec {
    public static final int HEADER_BYTES = 11;
    /** An app message for the watch app that runs; answered by {@link #ACK}. */
    public static final int MSG = 0x90A5;
    /** How a {@link #MSG} went: a status byte (see WatchLink). */
    public static final int ACK = 0xB0A5;
    /** An app message from the watch app: a sequence byte, a slot, then it. */
    public static final int EVENT = 0xB0A6;
    /** Registers this phone app as a host the watch app may write to. */
    public static final int PING = 0x90A7;
    /** The answer to {@link #PING}: a status byte and the running app's slot. */
    public static final int PING_REPLY = 0xB0A7;

    private static final byte[] IV = {
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x5A
    };

    private WatchFrameCodec() {}

    /** A frame that decrypted and checked out: its command and plain bytes. */
    public static final class Decoded {
        public final int command;
        public final byte[] plain;

        Decoded(int command, byte[] plain) {
            this.command = command;
            this.plain = plain;
        }
    }

    /** One frame carrying {@code plain} under {@code command}. */
    public static byte[] encode(byte[] key, int command, byte[] plain) {
        if (key == null || key.length != 16) {
            throw new IllegalArgumentException("K must be 16 bytes");
        }
        if (plain == null) plain = new byte[0];
        CRC32 crc = new CRC32();
        crc.update(plain);
        long value = crc.getValue();
        byte[] withCrc = Arrays.copyOf(plain, plain.length + 4);
        withCrc[plain.length] = (byte) value;
        withCrc[plain.length + 1] = (byte) (value >> 8);
        withCrc[plain.length + 2] = (byte) (value >> 16);
        withCrc[plain.length + 3] = (byte) (value >> 24);
        // PKCS7 padding to a 16-byte block, always adding 1 to 16 bytes.
        int pad = 16 - (withCrc.length % 16);
        byte[] padded = Arrays.copyOf(withCrc, withCrc.length + pad);
        Arrays.fill(padded, withCrc.length, padded.length, (byte) pad);
        byte[] body = aes(Cipher.ENCRYPT_MODE, key, padded);

        byte[] frame = new byte[HEADER_BYTES + body.length];
        frame[0] = (byte) 0xF5;
        frame[1] = (byte) (body.length >> 8);
        frame[2] = (byte) body.length;
        frame[3] = (byte) 0xFF;
        frame[4] = (byte) 0xFF;
        frame[5] = 0x00;
        frame[6] = 0x01;
        frame[7] = 0x00;
        frame[8] = 0x01;
        frame[9] = (byte) (command >> 8);
        frame[10] = (byte) command;
        System.arraycopy(body, 0, frame, HEADER_BYTES, body.length);
        return frame;
    }

    /**
     * A whole frame opened, or null where it is not a frame under this K:
     * Nothing X's own traffic on the same characteristic, which is dropped.
     */
    public static Decoded decode(byte[] key, byte[] frame) {
        try {
            if (key == null || key.length != 16 || frame == null) return null;
            if (frame.length < HEADER_BYTES + 16) return null;
            if ((frame[0] & 0xFF) != 0xF5) return null;
            int length = ((frame[1] & 0xFF) << 8) | (frame[2] & 0xFF);
            if (length < 16 || length % 16 != 0 || frame.length != HEADER_BYTES + length) {
                return null;
            }
            int command = ((frame[9] & 0xFF) << 8) | (frame[10] & 0xFF);
            byte[] body = Arrays.copyOfRange(frame, HEADER_BYTES, frame.length);
            byte[] padded = aes(Cipher.DECRYPT_MODE, key, body);
            int pad = padded[padded.length - 1] & 0xFF;
            if (pad < 1 || pad > 16 || pad > padded.length) return null;
            for (int i = padded.length - pad; i < padded.length; i++) {
                if ((padded[i] & 0xFF) != pad) return null;
            }
            int plainAndCrc = padded.length - pad;
            if (plainAndCrc < 4) return null;
            byte[] plain = Arrays.copyOf(padded, plainAndCrc - 4);
            long stored = (padded[plainAndCrc - 4] & 0xFFL)
                    | ((padded[plainAndCrc - 3] & 0xFFL) << 8)
                    | ((padded[plainAndCrc - 2] & 0xFFL) << 16)
                    | ((padded[plainAndCrc - 1] & 0xFFL) << 24);
            CRC32 crc = new CRC32();
            crc.update(plain);
            if (crc.getValue() != stored) return null;
            return new Decoded(command, plain);
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] aes(int mode, byte[] key, byte[] data) {
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
            cipher.init(mode, new SecretKeySpec(key, "AES"), new IvParameterSpec(IV));
            return cipher.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("AES failed", e);
        }
    }

    /** The 16 bytes of exactly 32 hex characters, or null. */
    public static byte[] parseHexKey(String hex) {
        if (hex == null) return null;
        hex = hex.trim();
        if (hex.length() != 32) return null;
        byte[] out = new byte[16];
        for (int i = 0; i < 16; i++) {
            int high = Character.digit(hex.charAt(i * 2), 16);
            int low = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (high < 0 || low < 0) return null;
            out[i] = (byte) ((high << 4) | low);
        }
        return out;
    }

    /**
     * Notifications gathered into whole frames. Bytes before a frame's
     * {@code F5} are skipped, and a length that cannot be a frame's moves
     * the search on by one byte, so a stream shared with Nothing X still
     * finds the frames that are ours.
     */
    public static final class Reassembler {
        private byte[] held = new byte[0];

        public List<byte[]> feed(byte[] chunk) {
            List<byte[]> frames = new ArrayList<>();
            if (chunk == null || chunk.length == 0) return frames;
            byte[] merged = Arrays.copyOf(held, held.length + chunk.length);
            System.arraycopy(chunk, 0, merged, held.length, chunk.length);
            held = merged;
            while (true) {
                int start = -1;
                for (int i = 0; i < held.length; i++) {
                    if ((held[i] & 0xFF) == 0xF5) {
                        start = i;
                        break;
                    }
                }
                if (start < 0) {
                    held = new byte[0];
                    break;
                }
                if (start > 0) held = Arrays.copyOfRange(held, start, held.length);
                if (held.length < 3) break;
                int length = ((held[1] & 0xFF) << 8) | (held[2] & 0xFF);
                if (length < 16 || length % 16 != 0 || length > 8192) {
                    held = Arrays.copyOfRange(held, 1, held.length);
                    continue;
                }
                int total = HEADER_BYTES + length;
                if (held.length < total) break;
                frames.add(Arrays.copyOf(held, total));
                held = Arrays.copyOfRange(held, total, held.length);
            }
            return frames;
        }

        public void reset() {
            held = new byte[0];
        }
    }
}
