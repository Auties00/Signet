package com.github.auties00.signet.curve;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// Compares scalar arithmetic with `BigInteger`.
@DisplayName("Scalars")
class ScalarsTest {
    private static final BigInteger L = Scalars.order();

    private final Random random = new Random(2);

    static byte[] encode(BigInteger value, int length) {
        var out = new byte[length];
        for (var i = 0; i < length; i++) {
            out[i] = value.shiftRight(8 * i).byteValue();
        }
        return out;
    }

    static BigInteger decode(byte[] bytes) {
        var value = BigInteger.ZERO;
        for (var i = bytes.length - 1; i >= 0; i--) {
            value = value.shiftLeft(8).or(BigInteger.valueOf(bytes[i] & 0xFF));
        }
        return value;
    }

    private List<byte[]> values(int length) {
        var values = new ArrayList<byte[]>();
        values.add(new byte[length]);
        var ones = new byte[length];
        Arrays.fill(ones, (byte) 0xFF);
        values.add(ones);
        for (var offset = -2; offset <= 2; offset++) {
            values.add(encode(L.add(BigInteger.valueOf(offset)), length));
            values.add(encode(L.shiftLeft(3).add(BigInteger.valueOf(offset)), length));
            values.add(encode(L.multiply(BigInteger.valueOf(15)).add(BigInteger.valueOf(offset)), length));
        }
        for (var i = 0; i < 100; i++) {
            var value = new byte[length];
            random.nextBytes(value);
            values.add(value);
        }
        return values;
    }

    @Test
    @DisplayName("reduces 32 and 64 byte values modulo the order")
    void reduce() {
        for (var length : new int[]{Scalars.BYTES, Scalars.WIDE_BYTES}) {
            for (var value : values(length)) {
                assertEquals(decode(value).mod(L), decode(Scalars.reduce(value)));
            }
        }
    }

    @Test
    @DisplayName("multiplies and adds any 32 byte values modulo the order")
    void multiplyAdd() {
        for (var a : values(Scalars.BYTES)) {
            for (var b : values(Scalars.BYTES).subList(0, 30)) {
                var c = values(Scalars.BYTES).get(random.nextInt(60));
                assertEquals(decode(a).multiply(decode(b)).add(decode(c)).mod(L),
                        decode(Scalars.multiplyAdd(a, b, c)));
            }
        }
    }

    @Test
    @DisplayName("negates modulo the order")
    void negate() {
        for (var value : values(Scalars.BYTES)) {
            assertEquals(decode(value).negate().mod(L), decode(Scalars.negate(value)));
        }
    }

    @Test
    @DisplayName("is canonical below the order only")
    void canonical() {
        for (var value : values(Scalars.BYTES)) {
            assertEquals(decode(value).compareTo(L) < 0, Scalars.isCanonical(value, 0));
        }
        assertArrayEquals(encode(L, Scalars.BYTES), Scalars.orderBytes());
    }
}
