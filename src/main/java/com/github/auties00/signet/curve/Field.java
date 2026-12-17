package com.github.auties00.signet.curve;

/// Arithmetic modulo `p = 2^255 - 19`, in time that does not depend on the values.
///
/// An element is five unsigned limbs of 51 bits, least significant first, in a `long[5]`. Limbs may exceed 51 bits
/// between operations. [#add] sums the limbs without carrying; every other operation returns limbs below
/// `2^51 + 2^17`. Every operand may have limbs of up to `2^53 - 76`, so a result may be the sum of at most three carried
/// elements before an operation that carries. The output may be the same array as an input.
final class Field {
    /// The limbs of an element.
    static final int LIMBS = 5;

    /// The bytes of an encoded element.
    static final int BYTES = 32;

    /// The bits of a limb that is carried.
    private static final int LIMB_BITS = 51;

    /// The largest value of a limb that is carried.
    private static final long MASK = (1L << LIMB_BITS) - 1;

    /// The limbs of `4p`, which [#subtract] adds so that no limb goes below zero.
    private static final long FOUR_P0 = 4 * (MASK - 18);

    /// Every limb of `4p` but the first.
    private static final long FOUR_P = 4 * MASK;

    private Field() {

    }

    /// {@return a new element, which is zero}
    static long[] zero() {
        return new long[LIMBS];
    }

    /// {@return a new element, which is one}
    static long[] one() {
        return of(1);
    }

    /// {@return the element with the value `small`, which must be below `2^51`}
    static long[] of(long small) {
        var out = new long[LIMBS];
        out[0] = small;
        return out;
    }

    /// Computes `a + b` without carrying.
    static void add(long[] out, long[] a, long[] b) {
        out[0] = a[0] + b[0];
        out[1] = a[1] + b[1];
        out[2] = a[2] + b[2];
        out[3] = a[3] + b[3];
        out[4] = a[4] + b[4];
    }

    /// Computes `a - b`.
    static void subtract(long[] out, long[] a, long[] b) {
        carry(out,
                a[0] + FOUR_P0 - b[0],
                a[1] + FOUR_P - b[1],
                a[2] + FOUR_P - b[2],
                a[3] + FOUR_P - b[3],
                a[4] + FOUR_P - b[4]);
    }

    /// Computes `-a`.
    static void negate(long[] out, long[] a) {
        carry(out, FOUR_P0 - a[0], FOUR_P - a[1], FOUR_P - a[2], FOUR_P - a[3], FOUR_P - a[4]);
    }

    /// Multiplies two elements.
    ///
    /// Each 102-bit partial product is split at bit 51, its low part summed in its own column and its high part in the
    /// next one, so no column overflows a `long` and no carry between words has to be detected.
    static void multiply(long[] out, long[] a, long[] b) {
        long a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4];
        long b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3], b4 = b[4];
        // The limbs whose products wrap past 2^255, which is 19 modulo p
        long w1 = 19 * b1, w2 = 19 * b2, w3 = 19 * b3, w4 = 19 * b4;

        var l0 = low(a0, b0) + low(a1, w4) + low(a2, w3) + low(a3, w2) + low(a4, w1);
        var h0 = high(a0, b0) + high(a1, w4) + high(a2, w3) + high(a3, w2) + high(a4, w1);
        var l1 = low(a0, b1) + low(a1, b0) + low(a2, w4) + low(a3, w3) + low(a4, w2);
        var h1 = high(a0, b1) + high(a1, b0) + high(a2, w4) + high(a3, w3) + high(a4, w2);
        var l2 = low(a0, b2) + low(a1, b1) + low(a2, b0) + low(a3, w4) + low(a4, w3);
        var h2 = high(a0, b2) + high(a1, b1) + high(a2, b0) + high(a3, w4) + high(a4, w3);
        var l3 = low(a0, b3) + low(a1, b2) + low(a2, b1) + low(a3, b0) + low(a4, w4);
        var h3 = high(a0, b3) + high(a1, b2) + high(a2, b1) + high(a3, b0) + high(a4, w4);
        var l4 = low(a0, b4) + low(a1, b3) + low(a2, b2) + low(a3, b1) + low(a4, b0);
        var h4 = high(a0, b4) + high(a1, b3) + high(a2, b2) + high(a3, b1) + high(a4, b0);

        carry(out, l0 + 19 * h4, l1 + h0, l2 + h1, l3 + h2, l4 + h3);
    }

    /// Squares an element, as [#multiply] does with equal operands, computing each mixed product once.
    static void square(long[] out, long[] a) {
        long a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4];
        long d0 = 2 * a0, d1 = 2 * a1;
        long w1 = 38 * a1, w2 = 38 * a2, w3 = 19 * a3, v3 = 38 * a3, w4 = 19 * a4;

        var l0 = low(a0, a0) + low(w1, a4) + low(w2, a3);
        var h0 = high(a0, a0) + high(w1, a4) + high(w2, a3);
        var l1 = low(d0, a1) + low(w2, a4) + low(w3, a3);
        var h1 = high(d0, a1) + high(w2, a4) + high(w3, a3);
        var l2 = low(d0, a2) + low(a1, a1) + low(v3, a4);
        var h2 = high(d0, a2) + high(a1, a1) + high(v3, a4);
        var l3 = low(d0, a3) + low(d1, a2) + low(w4, a4);
        var h3 = high(d0, a3) + high(d1, a2) + high(w4, a4);
        var l4 = low(d0, a4) + low(d1, a3) + low(a2, a2);
        var h4 = high(d0, a4) + high(d1, a3) + high(a2, a2);

        carry(out, l0 + 19 * h4, l1 + h0, l2 + h1, l3 + h2, l4 + h3);
    }

    /// Squares `a` `count` times, for a `count` of at least one.
    static void square(long[] out, long[] a, int count) {
        square(out, a);
        for (var i = 1; i < count; i++) {
            square(out, out);
        }
    }

    /// {@return the 51 least significant bits of `x * y`}
    private static long low(long x, long y) {
        return x * y & MASK;
    }

    /// {@return `x * y` without its 51 least significant bits, for a product below `2^114`}
    private static long high(long x, long y) {
        return Math.multiplyHigh(x, y) << Long.SIZE - LIMB_BITS | x * y >>> LIMB_BITS;
    }

    /// Writes limbs of up to 63 bits, carrying each into the next and the last, times 19, into the first.
    private static void carry(long[] out, long r0, long r1, long r2, long r3, long r4) {
        r1 += r0 >>> LIMB_BITS;
        r2 += r1 >>> LIMB_BITS;
        r3 += r2 >>> LIMB_BITS;
        r4 += r3 >>> LIMB_BITS;
        out[0] = (r0 & MASK) + 19 * (r4 >>> LIMB_BITS);
        out[1] = r1 & MASK;
        out[2] = r2 & MASK;
        out[3] = r3 & MASK;
        out[4] = r4 & MASK;
    }

    /// Inverts an element as `a^(p - 2)`, which maps zero to zero.
    static void invert(long[] out, long[] a) {
        var t = zero();
        var a11 = zero();
        powerOf250(t, a11, a);
        // (2^250 - 1) * 2^5 + 11 = 2^255 - 21
        square(t, t, 5);
        multiply(out, t, a11);
    }

    /// Raises an element to `(p - 5) / 8 = 2^252 - 3`, the power a square root is computed with.
    static void powerP58(long[] out, long[] a) {
        var base = a.clone();
        var t = zero();
        powerOf250(t, zero(), a);
        square(t, t, 2);
        multiply(out, t, base);
    }

    /// Computes `a^(2^250 - 1)` into `out` and `a^11` into `a11`.
    private static void powerOf250(long[] out, long[] a11, long[] a) {
        var a2 = zero();
        var a9 = zero();
        var t = zero();
        square(a2, a);
        square(t, a2, 2);
        multiply(a9, t, a);
        multiply(a11, a9, a2);
        square(t, a11);
        // Each name is the exponent's count of one bits: e5 = a^(2^5 - 1)
        var e5 = zero();
        multiply(e5, t, a9);
        var e10 = zero();
        square(t, e5, 5);
        multiply(e10, t, e5);
        var e20 = zero();
        square(t, e10, 10);
        multiply(e20, t, e10);
        square(t, e20, 20);
        multiply(t, t, e20);
        var e50 = zero();
        square(t, t, 10);
        multiply(e50, t, e10);
        var e100 = zero();
        square(t, e50, 50);
        multiply(e100, t, e50);
        square(t, e100, 100);
        multiply(t, t, e100);
        square(t, t, 50);
        multiply(out, t, e50);
    }

    /// Replaces `out` with `a` when `bit` is one, and leaves it when `bit` is zero.
    static void select(long[] out, long[] a, int bit) {
        var mask = -(long) bit;
        for (var i = 0; i < LIMBS; i++) {
            out[i] ^= mask & (out[i] ^ a[i]);
        }
    }

    /// {@return one when the element is zero, and zero otherwise}
    static int isZero(long[] a) {
        var bytes = new byte[BYTES];
        toBytes(bytes, 0, a);
        var bits = 0;
        for (var value : bytes) {
            bits |= value & 0xFF;
        }
        return bits - 1 >>> 31;
    }

    /// {@return the least significant bit of the canonical value, which is the sign of an x coordinate}
    static int isOdd(long[] a) {
        var bytes = new byte[BYTES];
        toBytes(bytes, 0, a);
        return bytes[0] & 1;
    }

    /// Reads 32 little-endian bytes, ignoring the most significant bit; a value of `p` or more is taken modulo `p`.
    static void fromBytes(long[] out, byte[] bytes, int offset) {
        var w0 = LittleEndian.getLong(bytes, offset);
        var w1 = LittleEndian.getLong(bytes, offset + 8);
        var w2 = LittleEndian.getLong(bytes, offset + 16);
        var w3 = LittleEndian.getLong(bytes, offset + 24);
        out[0] = w0 & MASK;
        out[1] = (w0 >>> 51 | w1 << 13) & MASK;
        out[2] = (w1 >>> 38 | w2 << 26) & MASK;
        out[3] = (w2 >>> 25 | w3 << 39) & MASK;
        out[4] = w3 >>> 12 & MASK;
    }

    /// Writes the canonical value, below `p`, as 32 little-endian bytes.
    static void toBytes(byte[] out, int offset, long[] a) {
        var t = zero();
        carry(t, a[0], a[1], a[2], a[3], a[4]);
        carry(t, t[0], t[1], t[2], t[3], t[4]);
        // The value is below 2^255 now; it is at least p exactly when adding 19 carries out of bit 255
        var q = t[0] + 19 >>> LIMB_BITS;
        q = t[1] + q >>> LIMB_BITS;
        q = t[2] + q >>> LIMB_BITS;
        q = t[3] + q >>> LIMB_BITS;
        q = t[4] + q >>> LIMB_BITS;
        var r0 = t[0] + 19 * q;
        var r1 = t[1] + (r0 >>> LIMB_BITS);
        var r2 = t[2] + (r1 >>> LIMB_BITS);
        var r3 = t[3] + (r2 >>> LIMB_BITS);
        var r4 = t[4] + (r3 >>> LIMB_BITS);
        r0 &= MASK;
        r1 &= MASK;
        r2 &= MASK;
        r3 &= MASK;
        r4 &= MASK;
        LittleEndian.putLong(out, offset, r0 | r1 << 51);
        LittleEndian.putLong(out, offset + 8, r1 >>> 13 | r2 << 38);
        LittleEndian.putLong(out, offset + 16, r2 >>> 26 | r3 << 25);
        LittleEndian.putLong(out, offset + 24, r3 >>> 39 | r4 << 12);
    }

    /// {@return whether the 32 bytes at `offset`, without their most significant bit, encode a value below `p`}
    static boolean isCanonical(byte[] bytes, int offset) {
        var w3 = LittleEndian.getLong(bytes, offset + 24) & Long.MAX_VALUE;
        return w3 != Long.MAX_VALUE
                || LittleEndian.getLong(bytes, offset + 16) != -1
                || LittleEndian.getLong(bytes, offset + 8) != -1
                || Long.compareUnsigned(LittleEndian.getLong(bytes, offset), -19) < 0;
    }
}
