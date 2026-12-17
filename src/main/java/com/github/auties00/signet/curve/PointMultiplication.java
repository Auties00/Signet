package com.github.auties00.signet.curve;

import java.util.Arrays;

/// Multiplications of points by scalars of 32 little-endian bytes.
///
/// [#multiply] and [#multiplyBase] take the same time, and read the same memory, for every scalar; the `Public`
/// variants are faster and only for scalars and points an attacker may know.
public final class PointMultiplication {
    /// The base-16 digits of a scalar.
    private static final int DIGITS = 64;

    /// The width of the signed digits of a public multiplication by an arbitrary point.
    private static final int PUBLIC_WIDTH = 5;

    private PointMultiplication() {

    }

    /// {@return `scalar * B`, for the base point `B` and a scalar below `2^255`}
    public static Point multiplyBase(byte[] scalar) {
        var digits = signedDigits(scalar);
        var arithmetic = new PointArithmetic();
        var cached = new CachedPoint();
        var scratch = Field.zero();
        var out = Point.identity();
        for (var i = 1; i < DIGITS; i += 2) {
            cached.load(BasePoint.MULTIPLES[i / 2], digits[i], scratch);
            arithmetic.addAffine(out, out, cached);
        }
        arithmetic.twice(out, out, 4);
        for (var i = 0; i < DIGITS; i += 2) {
            cached.load(BasePoint.MULTIPLES[i / 2], digits[i], scratch);
            arithmetic.addAffine(out, out, cached);
        }
        Arrays.fill(digits, 0);
        return out;
    }

    /// {@return `scalar * point`, for a scalar below `2^255`}
    public static Point multiply(byte[] scalar, Point point) {
        var arithmetic = new PointArithmetic();
        var row = new long[8 * CachedPoint.LIMBS];
        var step = point.toCached();
        var multiple = Point.identity();
        for (var i = 0; i < 8; i++) {
            arithmetic.add(multiple, multiple, step);
            multiple.toCached().store(row, i);
        }

        var digits = signedDigits(scalar);
        var cached = new CachedPoint();
        var scratch = Field.zero();
        var out = Point.identity();
        for (var i = DIGITS - 1; i >= 0; i--) {
            arithmetic.twice(out, out, 4);
            cached.load(row, digits[i], scratch);
            arithmetic.add(out, out, cached);
        }
        Arrays.fill(digits, 0);
        return out;
    }

    /// {@return `a * point + b * B`, for the base point `B` and public scalars below `2^253`}
    public static Point multiplyPublic(byte[] a, Point point, byte[] b) {
        return multiplyPublic(a, oddMultiples(point), PUBLIC_WIDTH, b, BasePoint.ODD_MULTIPLES, BasePoint.PUBLIC_WIDTH,
                true);
    }

    /// {@return `a * p + b * q`, for public scalars below `2^253`}
    public static Point multiplyPublic(byte[] a, Point p, byte[] b, Point q) {
        return multiplyPublic(a, oddMultiples(p), PUBLIC_WIDTH, b, oddMultiples(q), PUBLIC_WIDTH, false);
    }

    /// {@return `a * p + b * q`, for tables of the odd multiples of `p` and `q` that digits of the two widths select}
    private static Point multiplyPublic(byte[] a, CachedPoint[] p, int aWidth, byte[] b, CachedPoint[] q, int bWidth,
                                        boolean affine) {
        var aDigits = nonAdjacentForm(a, aWidth);
        var bDigits = nonAdjacentForm(b, bWidth);
        var arithmetic = new PointArithmetic();
        var out = Point.identity();
        for (var i = aDigits.length - 1; i >= 0; i--) {
            // The result has its T coordinate too
            arithmetic.twice(out, out, i == 0 || (aDigits[i] | bDigits[i]) != 0);
            if (aDigits[i] > 0) {
                arithmetic.add(out, out, p[aDigits[i] / 2]);
            } else if (aDigits[i] < 0) {
                arithmetic.subtract(out, out, p[-aDigits[i] / 2]);
            }
            if (bDigits[i] > 0) {
                var multiple = q[bDigits[i] / 2];
                if (affine) {
                    arithmetic.addAffine(out, out, multiple);
                } else {
                    arithmetic.add(out, out, multiple);
                }
            } else if (bDigits[i] < 0) {
                var multiple = q[-bDigits[i] / 2];
                if (affine) {
                    arithmetic.subtractAffine(out, out, multiple);
                } else {
                    arithmetic.subtract(out, out, multiple);
                }
            }
        }
        return out;
    }

    /// {@return the odd multiples of `point` that a digit of [#PUBLIC_WIDTH] bits selects}
    private static CachedPoint[] oddMultiples(Point point) {
        var arithmetic = new PointArithmetic();
        var multiples = new CachedPoint[1 << PUBLIC_WIDTH - 2];
        var twice = Point.identity();
        arithmetic.twice(twice, point, true);
        multiples[0] = point.toCached();
        var sum = Point.identity();
        for (var i = 1; i < multiples.length; i++) {
            arithmetic.add(sum, twice, multiples[i - 1]);
            multiples[i] = sum.toCached();
        }
        return multiples;
    }

    /// {@return the digits of a scalar below `2^255` in base 16, least significant first, each from -8 to 8}
    private static int[] signedDigits(byte[] scalar) {
        var digits = new int[DIGITS];
        for (var i = 0; i < Scalars.BYTES; i++) {
            digits[2 * i] = scalar[i] & 0xF;
            digits[2 * i + 1] = scalar[i] >>> 4 & 0xF;
        }
        var carry = 0;
        for (var i = 0; i < DIGITS - 1; i++) {
            digits[i] += carry;
            carry = digits[i] + 8 >> 4;
            digits[i] -= carry << 4;
        }
        digits[DIGITS - 1] += carry;
        return digits;
    }

    /// {@return the digits of a public scalar in base 2, least significant first, where each digit that is not zero is
    /// odd, below `2^(width - 1)` in magnitude, and followed by at least `width - 1` zeros}
    private static int[] nonAdjacentForm(byte[] scalar, int width) {
        var digits = new int[Scalars.BYTES * Byte.SIZE];
        var carry = 0;
        for (var position = 0; position < digits.length; ) {
            var window = carry + bits(scalar, position, width);
            if ((window & 1) == 0) {
                position++;
                continue;
            }
            carry = window >>> width - 1;
            digits[position] = window - (carry << width);
            position += width;
        }
        return digits;
    }

    /// {@return the `count` bits of the scalar from `position` on, with zeros past its end}
    private static int bits(byte[] scalar, int position, int count) {
        var index = position / Byte.SIZE;
        var pair = scalar[index] & 0xFF;
        if (index + 1 < scalar.length) {
            pair |= (scalar[index + 1] & 0xFF) << Byte.SIZE;
        }
        return pair >>> position % Byte.SIZE & (1 << count) - 1;
    }
}
