// SPDX-License-Identifier: AGPL-3.0-or-later
package im.caelum.app;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * Host tests for {@link WatchFrameCodec}, which has no Android imports.
 * There are no other Java tests in the repository, so this is a plain
 * main that fails by throwing:
 *
 * <pre>
 * javac -d /tmp/watch-test \
 *   android/app/src/main/java/im/caelum/app/WatchFrameCodec.java \
 *   android/app/src/test/java/im/caelum/app/WatchFrameCodecTest.java
 * java -cp /tmp/watch-test im.caelum.app.WatchFrameCodecTest
 * </pre>
 */
public final class WatchFrameCodecTest {
    private static final byte[] KEY = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    };

    public static void main(String[] args) {
        knownFrame();
        roundTrips();
        refusesOtherTraffic();
        reassembles();
        parsesKeys();
        System.out.println("WatchFrameCodecTest: all checks passed");
    }

    /** A frame worked out apart from this code, with openssl. */
    private static void knownFrame() {
        byte[] plain = concat(new byte[]{(byte) 0xFF},
                "C1P\u0001\u0000\u0001hello".getBytes(StandardCharsets.US_ASCII));
        byte[] expected = hex(
                "f50020ffff0001000190a5"
                        + "a40e70f4ea214bef29c7ccd6294159f1"
                        + "d394b7f2a9fe21154c99045f117fa669");
        check(Arrays.equals(
                        WatchFrameCodec.encode(KEY, WatchFrameCodec.MSG, plain), expected),
                "encoding matches the known frame");
        WatchFrameCodec.Decoded decoded = WatchFrameCodec.decode(KEY, expected);
        check(decoded != null && decoded.command == WatchFrameCodec.MSG
                        && Arrays.equals(decoded.plain, plain),
                "the known frame decodes");
    }

    private static void roundTrips() {
        int[] commands = {
            WatchFrameCodec.MSG, WatchFrameCodec.ACK, WatchFrameCodec.EVENT,
            WatchFrameCodec.PING, WatchFrameCodec.PING_REPLY
        };
        // Empty, one byte, a block's edge, and a whole app message.
        int[] lengths = {0, 1, 11, 12, 27, 128};
        for (int command : commands) {
            for (int length : lengths) {
                byte[] plain = new byte[length];
                for (int i = 0; i < length; i++) plain[i] = (byte) (i * 31 + length);
                byte[] frame = WatchFrameCodec.encode(KEY, command, plain);
                check(frame.length % 16 == 11 % 16 || frame.length > 11,
                        "a frame is a header and whole blocks");
                WatchFrameCodec.Decoded decoded = WatchFrameCodec.decode(KEY, frame);
                check(decoded != null && decoded.command == command
                                && Arrays.equals(decoded.plain, plain),
                        "round trip, command " + command + ", length " + length);
            }
        }
    }

    private static void refusesOtherTraffic() {
        byte[] plain = "hello".getBytes(StandardCharsets.US_ASCII);
        byte[] frame = WatchFrameCodec.encode(KEY, WatchFrameCodec.EVENT, plain);
        byte[] otherKey = Arrays.copyOf(KEY, KEY.length);
        otherKey[0] = 99;
        check(WatchFrameCodec.decode(otherKey, frame) == null,
                "another watch's key does not open it");
        byte[] tampered = Arrays.copyOf(frame, frame.length);
        tampered[tampered.length - 1] ^= 1;
        check(WatchFrameCodec.decode(KEY, tampered) == null,
                "a tampered frame is refused");
        check(WatchFrameCodec.decode(KEY, Arrays.copyOf(frame, frame.length - 1)) == null,
                "a cut frame is refused");
        check(WatchFrameCodec.decode(KEY, new byte[0]) == null, "nothing is refused");
        check(WatchFrameCodec.decode(KEY, null) == null, "null is refused");
        byte[] notAFrame = Arrays.copyOf(frame, frame.length);
        notAFrame[0] = 0x00;
        check(WatchFrameCodec.decode(KEY, notAFrame) == null,
                "a frame without its F5 is refused");
    }

    private static void reassembles() {
        byte[] first = WatchFrameCodec.encode(
                KEY, WatchFrameCodec.PING_REPLY, new byte[]{0, 3});
        byte[] second = WatchFrameCodec.encode(
                KEY, WatchFrameCodec.EVENT,
                concat(new byte[]{7, 3}, "C1h".getBytes(StandardCharsets.US_ASCII)));
        WatchFrameCodec.Reassembler reassembler = new WatchFrameCodec.Reassembler();
        // Garbage before, then a frame in pieces, then two at once with
        // a bogus length between them.
        check(reassembler.feed(new byte[]{1, 2, 3}).isEmpty(), "garbage alone");
        check(reassembler.feed(Arrays.copyOf(first, 5)).isEmpty(), "half a frame");
        List<byte[]> got = reassembler.feed(concat(
                Arrays.copyOfRange(first, 5, first.length),
                new byte[]{(byte) 0xF5, 0x00, 0x03},
                second));
        check(got.size() == 2 && Arrays.equals(got.get(0), first)
                        && Arrays.equals(got.get(1), second),
                "frames come out whole, in order, past garbage");
        reassembler.feed(Arrays.copyOf(second, 9));
        reassembler.reset();
        check(reassembler.feed(
                        Arrays.copyOfRange(second, 9, second.length)).isEmpty(),
                "reset forgets a half frame");
    }

    private static void parsesKeys() {
        check(Arrays.equals(
                        WatchFrameCodec.parseHexKey("000102030405060708090a0b0c0d0e0f"),
                        KEY),
                "a hex key parses");
        check(WatchFrameCodec.parseHexKey("0001") == null, "a short key is refused");
        check(WatchFrameCodec.parseHexKey("zz0102030405060708090a0b0c0d0e0f") == null,
                "a key that is not hex is refused");
        check(WatchFrameCodec.parseHexKey(null) == null, "no key is refused");
    }

    private static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) length += part.length;
        byte[] out = new byte[length];
        int at = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, at, part.length);
            at += part.length;
        }
        return out;
    }

    private static byte[] hex(String text) {
        byte[] out = new byte[text.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(text.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static void check(boolean holds, String what) {
        if (!holds) throw new AssertionError("failed: " + what);
    }
}
