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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Compares field arithmetic with `BigInteger`, over random elements and over limbs at the limits the class documents.
@DisplayName("Field")
class FieldTest {
    private static final BigInteger P = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));

    private static final long MAX_LIMB = (1L << 53) - 76;

    private final Random random = new Random(1);

    private static BigInteger value(long[] element) {
        var value = BigInteger.ZERO;
        for (var i = Field.LIMBS - 1; i >= 0; i--) {
            value = value.shiftLeft(51).add(BigInteger.valueOf(element[i]));
        }
        return value.mod(P);
    }

    private List<long[]> elements() {
        var elements = new ArrayList<long[]>();
        elements.add(Field.zero());
        elements.add(Field.one());
        elements.add(new long[]{MAX_LIMB, MAX_LIMB, MAX_LIMB, MAX_LIMB, MAX_LIMB});
        var mask = (1L << 51) - 1;
        for (var offset = -20; offset <= 20; offset++) {
            // Around p and around 2^255
            elements.add(new long[]{mask - 18 + offset, mask, mask, mask, mask});
        }
        elements.add(new long[]{0, 0, 0, 0, 1L << 51});
        for (var i = 0; i < 60; i++) {
            var element = new long[Field.LIMBS];
            for (var limb = 0; limb < Field.LIMBS; limb++) {
                element[limb] = random.nextLong(i % 2 == 0 ? MAX_LIMB + 1 : mask + 1);
            }
            elements.add(element);
        }
        return elements;
    }

    private static void assertValue(BigInteger expected, long[] actual) {
        assertEquals(expected.mod(P), value(actual));
        for (var limb : actual) {
            assertTrue(limb >= 0 && limb < (1L << 51) + (1L << 17), () -> "limb " + limb + " is not carried");
        }
    }

    @Test
    @DisplayName("multiplies, squares, subtracts and negates as integers modulo p, and carries the result")
    void arithmetic() {
        var out = Field.zero();
        for (var a : elements()) {
            Field.square(out, a);
            assertValue(value(a).pow(2), out);
            Field.negate(out, a);
            assertValue(value(a).negate(), out);
            for (var b : elements()) {
                Field.multiply(out, a, b);
                assertValue(value(a).multiply(value(b)), out);
                Field.subtract(out, a, b);
                assertValue(value(a).subtract(value(b)), out);
                Field.add(out, a, b);
                assertEquals(value(a).add(value(b)).mod(P), value(out));
            }
        }
    }

    @Test
    @DisplayName("writes the canonical encoding and reads it back")
    void encoding() {
        for (var a : elements()) {
            var bytes = new byte[Field.BYTES + 2];
            Field.toBytes(bytes, 1, a);
            var expected = new byte[Field.BYTES + 2];
            var bigEndian = value(a).toByteArray();
            for (var i = 0; i < bigEndian.length; i++) {
                expected[1 + i] = bigEndian[bigEndian.length - 1 - i];
            }
            assertArrayEquals(expected, bytes);
            assertTrue(Field.isCanonical(bytes, 1));
            var read = Field.zero();
            bytes[Field.BYTES] |= (byte) 0x80;
            Field.fromBytes(read, bytes, 1);
            assertEquals(value(a), value(read), "the most significant bit is ignored");
            assertEquals(value(a).signum() == 0 ? 1 : 0, Field.isZero(a));
            assertEquals(value(a).testBit(0) ? 1 : 0, Field.isOdd(a));
        }
    }

    @Test
    @DisplayName("tells canonical encodings from the nineteen values of p and more")
    void canonical() {
        var bytes = new byte[Field.BYTES];
        Arrays.fill(bytes, (byte) 0xFF);
        for (var last = 0; last < 256; last++) {
            bytes[0] = (byte) last;
            assertEquals(last < 0xED, Field.isCanonical(bytes, 0));
        }
        bytes[17] = 0;
        assertTrue(Field.isCanonical(bytes, 0));
        assertFalse(Field.isCanonical(new byte[]{
                -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0x7F}, 0));
    }

    @Test
    @DisplayName("inverts, and raises to the power of a square root")
    void powers() {
        var exponent = P.subtract(BigInteger.valueOf(5)).shiftRight(3);
        for (var a : elements()) {
            var out = Field.zero();
            Field.invert(out, a);
            assertValue(value(a).modPow(P.subtract(BigInteger.TWO), P), out);
            Field.powerP58(out, a);
            assertValue(value(a).modPow(exponent, P), out);
            var inPlace = a.clone();
            Field.invert(inPlace, inPlace);
            Field.invert(out, a);
            assertEquals(value(out), value(inPlace));
        }
    }

    @Test
    @DisplayName("selects by the bit")
    void select() {
        var out = Field.of(5);
        Field.select(out, Field.of(7), 0);
        assertEquals(BigInteger.valueOf(5), value(out));
        Field.select(out, Field.of(7), 1);
        assertEquals(BigInteger.valueOf(7), value(out));
    }
}
