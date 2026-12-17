package com.github.auties00.signet.curve;

import java.math.BigInteger;
import java.util.Arrays;

/// Arithmetic modulo the order of the prime subgroup, `L = 2^252 + 27742317777372353535851937790883648493`.
///
/// A scalar is 32 little-endian bytes. Every operation takes the same time for every value, and erases what it works
/// with. The reduction is the one of TweetNaCl, which is in the public domain.
public final class Scalars {
    /// The bytes of a scalar.
    public static final int BYTES = 32;

    /// The bytes of a value [#reduce] takes, the size of a SHA-512 digest.
    public static final int WIDE_BYTES = 64;

    /// `L`, in little-endian bytes.
    private static final long[] ORDER = {
            0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10
    };

    private Scalars() {

    }

    /// {@return the order of the prime subgroup}
    static BigInteger order() {
        return BigInteger.TWO.pow(252).add(new BigInteger("27742317777372353535851937790883648493"));
    }

    /// {@return `L` as an encoded scalar, which is not canonical}
    static byte[] orderBytes() {
        var bytes = new byte[BYTES];
        for (var i = 0; i < BYTES; i++) {
            bytes[i] = (byte) ORDER[i];
        }
        return bytes;
    }

    /// {@return `value mod L`, for a value of 64 bytes or fewer}
    public static byte[] reduce(byte[] value) {
        var wide = new long[WIDE_BYTES];
        for (var i = 0; i < value.length; i++) {
            wide[i] = value[i] & 0xFF;
        }
        return reduce(wide);
    }

    /// {@return `secret mod L`, for a secret of 64 bytes or fewer, which is erased}
    public static byte[] reduceAndErase(byte[] secret) {
        try {
            return reduce(secret);
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    /// {@return `a * b + c mod L`}
    public static byte[] multiplyAdd(byte[] a, byte[] b, byte[] c) {
        var wide = new long[WIDE_BYTES];
        for (var i = 0; i < BYTES; i++) {
            wide[i] = c[i] & 0xFF;
        }
        for (var i = 0; i < BYTES; i++) {
            for (var j = 0; j < BYTES; j++) {
                wide[i + j] += (a[i] & 0xFFL) * (b[j] & 0xFFL);
            }
        }
        return reduce(wide);
    }

    /// {@return `-a mod L`}
    public static byte[] negate(byte[] a) {
        // -a = (L - 1) * a
        var minusOne = orderBytes();
        minusOne[0]--;
        return multiplyAdd(minusOne, a, new byte[BYTES]);
    }

    /// Replaces `out` with `a` when `bit` is one, and leaves it when `bit` is zero.
    static void select(byte[] out, byte[] a, int bit) {
        for (var i = 0; i < BYTES; i++) {
            out[i] ^= (byte) (-bit & (out[i] ^ a[i]));
        }
    }

    /// {@return whether the 32 bytes at `offset` encode a value below `L`}
    public static boolean isCanonical(byte[] bytes, int offset) {
        // The subtraction of the order borrows out of the last byte exactly when the value is below it
        var borrow = 0L;
        for (var i = 0; i < BYTES; i++) {
            borrow = (bytes[offset + i] & 0xFF) - ORDER[i] - borrow >>> 63;
        }
        return borrow != 0;
    }

    /// {@return whether every byte is zero}
    public static boolean isZero(byte[] scalar) {
        var bits = 0;
        for (var value : scalar) {
            bits |= value;
        }
        return bits == 0;
    }

    /// Reduces 64 digits in base 256, which may exceed a byte, modulo `L`, and erases them.
    private static byte[] reduce(long[] wide) {
        for (var i = WIDE_BYTES - 1; i >= BYTES; i--) {
            var carry = 0L;
            var j = i - BYTES;
            for (; j < i - 12; j++) {
                wide[j] += carry - 16 * wide[i] * ORDER[j - (i - BYTES)];
                carry = wide[j] + 128 >> 8;
                wide[j] -= carry << 8;
            }
            wide[j] += carry;
            wide[i] = 0;
        }
        var carry = 0L;
        for (var j = 0; j < BYTES; j++) {
            wide[j] += carry - (wide[31] >> 4) * ORDER[j];
            carry = wide[j] >> 8;
            wide[j] &= 0xFF;
        }
        for (var j = 0; j < BYTES; j++) {
            wide[j] -= carry * ORDER[j];
        }
        var out = new byte[BYTES];
        for (var i = 0; i < BYTES; i++) {
            wide[i + 1] += wide[i] >> 8;
            out[i] = (byte) wide[i];
        }
        Arrays.fill(wide, 0);
        return out;
    }
}
