package com.github.auties00.signet.curve;

/// Maps a hash to a point of the prime-order subgroup whose discrete logarithm nobody knows, in constant time.
///
/// The map is Elligator 2 with the non-square 2, taken to the Edwards curve with the sign the hash gives and multiplied
/// by the cofactor, as VXEdDSA defines it.
///
/// @spec https://signal.org/docs/specifications/xeddsa/ The XEdDSA and VXEdDSA Signature Schemes
public final class HashToPoint {
    /// The coefficient of the Montgomery curve equation `v^2 = u^3 + A u^2 + u`.
    private static final long[] A = Field.of(486662);

    /// The element one.
    private static final long[] ONE = Field.one();

    private HashToPoint() {

    }

    /// {@return the point of a hash}
    ///
    /// @param hash at least 32 bytes, of which the first 255 bits select the point and the next one its sign
    public static Point map(byte[] hash) {
        var r = Field.zero();
        Field.fromBytes(r, hash, 0);
        var sign = hash[31] >>> 7 & 1;

        // u = -A / (1 + 2r^2), the first of the two candidates
        var u = Field.zero();
        var scratch = Field.zero();
        Field.square(scratch, r);
        Field.add(scratch, scratch, scratch);
        Field.add(scratch, scratch, ONE);
        Field.invert(scratch, scratch);
        Field.multiply(u, A, scratch);
        Field.negate(u, u);

        // The other candidate is -u - A, which is on the curve when the first one is not
        var other = Field.zero();
        Field.add(other, u, A);
        Field.negate(other, other);
        Field.select(u, other, isNonSquare(curveEquation(u)));

        var y = Field.zero();
        Point.montgomeryToEdwards(y, scratch, u);
        return Point.ofY(y, sign).multiplyByCofactor();
    }

    /// {@return `u^3 + A u^2 + u`}
    private static long[] curveEquation(long[] u) {
        var out = Field.zero();
        Field.add(out, u, A);
        Field.multiply(out, out, u);
        Field.add(out, out, ONE);
        Field.multiply(out, out, u);
        return out;
    }

    /// {@return one when `a` has no square root, and zero otherwise}
    private static int isNonSquare(long[] a) {
        // a^((p - 1) / 2) = (a^((p - 5) / 8))^4 * a^2, which is 1, 0 or -1
        var power = Field.zero();
        Field.powerP58(power, a);
        Field.square(power, power, 2);
        var square = Field.zero();
        Field.square(square, a);
        Field.multiply(power, power, square);
        Field.add(power, power, ONE);
        return Field.isZero(power);
    }
}
