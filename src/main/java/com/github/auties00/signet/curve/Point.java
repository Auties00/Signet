package com.github.auties00.signet.curve;

import java.math.BigInteger;
import java.util.Optional;

/// A point of the twisted Edwards curve of Ed25519, in extended coordinates: `x = X/Z`, `y = Y/Z` and `xy = T/Z`.
///
/// The factories and multiplications return new points, which their callers never change.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8032 RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)
public final class Point {
    /// The bytes of an encoded point: the y coordinate, with the sign of x in the most significant bit.
    public static final int BYTES = 32;

    /// The order of the field.
    private static final BigInteger P = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));

    /// The constant `d = -121665/121666` of the curve equation `-x^2 + y^2 = 1 + d x^2 y^2`.
    static final long[] D = constant(BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(P)));

    /// `2d`, which the additions multiply T by.
    static final long[] D2 = constant(BigInteger.valueOf(-243330).multiply(BigInteger.valueOf(121666).modInverse(P)));

    /// A square root of -1.
    private static final long[] SQRT_M1 = constant(BigInteger.TWO.modPow(P.shiftRight(2), P));

    /// The element one.
    private static final long[] ONE = Field.one();

    /// The coordinate `X`.
    final long[] x;

    /// The coordinate `Y`.
    final long[] y;

    /// The coordinate `Z`, which is never zero.
    final long[] z;

    /// The coordinate `T = XY/Z`.
    final long[] t;

    /// Keeps the arrays, which the caller gives away.
    private Point(long[] x, long[] y, long[] z, long[] t) {
        this.x = x;
        this.y = y;
        this.z = z;
        this.t = t;
    }

    /// {@return a new identity, which [PointArithmetic] may write its results into}
    static Point identity() {
        return new Point(Field.zero(), Field.one(), Field.one(), Field.zero());
    }

    /// {@return the base point, whose y coordinate is 4/5}
    public static Point base() {
        return BasePoint.B;
    }

    /// {@return the element with the value `value mod p`}
    private static long[] constant(BigInteger value) {
        var bigEndian = value.mod(P).toByteArray();
        var littleEndian = new byte[Field.BYTES];
        for (var i = 0; i < bigEndian.length && i < Field.BYTES; i++) {
            littleEndian[i] = bigEndian[bigEndian.length - 1 - i];
        }
        var out = Field.zero();
        Field.fromBytes(out, littleEndian, 0);
        return out;
    }

    /// Decodes a public point.
    ///
    /// @return the point, or empty when the bytes encode a y coordinate of `p` or more, one that is on no point of the
    ///         curve, or a negative zero
    public static Optional<Point> decode(byte[] bytes, int offset) {
        if (!Field.isCanonical(bytes, offset)) {
            return Optional.empty();
        }
        var y = Field.zero();
        Field.fromBytes(y, bytes, offset);
        var sign = bytes[offset + BYTES - 1] >>> 7 & 1;
        var x = Field.zero();
        if (recoverX(x, y, sign) == 0 || Field.isOdd(x) != sign) {
            return Optional.empty();
        }
        return Optional.of(ofAffine(x, y));
    }

    /// {@return the point with the given y coordinate, which must be on the curve, and the given sign of x}
    static Point ofY(long[] y, int sign) {
        var x = Field.zero();
        recoverX(x, y, sign);
        return ofAffine(x, y);
    }

    /// {@return the point with the given affine coordinates, which must be on the curve; it keeps the arrays}
    static Point ofAffine(long[] x, long[] y) {
        var t = Field.zero();
        Field.multiply(t, x, y);
        return new Point(x, y, Field.one(), t);
    }

    /// Computes the x coordinate with the given sign, in constant time.
    ///
    /// @return one when a point has the y coordinate, and zero otherwise
    private static int recoverX(long[] x, long[] y, int sign) {
        // x^2 = u / v with u = y^2 - 1 and v = d y^2 + 1, whose root is u v^3 (u v^7)^((p - 5) / 8), up to sqrt(-1)
        var u = Field.zero();
        var v = Field.zero();
        Field.square(u, y);
        Field.multiply(v, u, D);
        Field.subtract(u, u, ONE);
        Field.add(v, v, ONE);
        var v3 = Field.zero();
        var power = Field.zero();
        Field.square(v3, v);
        Field.multiply(v3, v3, v);
        Field.square(power, v3);
        Field.multiply(power, power, v);
        Field.multiply(power, power, u);
        Field.powerP58(power, power);
        Field.multiply(x, power, v3);
        Field.multiply(x, x, u);

        var check = Field.zero();
        var difference = Field.zero();
        Field.square(check, x);
        Field.multiply(check, check, v);
        Field.subtract(difference, check, u);
        var isRoot = Field.isZero(difference);
        Field.add(difference, check, u);
        var isRootOfNegative = Field.isZero(difference);
        Field.multiply(check, x, SQRT_M1);
        Field.select(x, check, isRootOfNegative & (isRoot ^ 1));

        Field.negate(check, x);
        Field.select(x, check, Field.isOdd(x) ^ sign);
        return isRoot | isRootOfNegative;
    }

    /// {@return the 32-byte encoding}
    public byte[] encode() {
        var inverse = Field.zero();
        var coordinate = Field.zero();
        Field.invert(inverse, z);
        Field.multiply(coordinate, x, inverse);
        var sign = Field.isOdd(coordinate);
        Field.multiply(coordinate, y, inverse);
        var bytes = new byte[BYTES];
        Field.toBytes(bytes, 0, coordinate);
        bytes[BYTES - 1] |= (byte) (sign << 7);
        return bytes;
    }

    /// {@return the u coordinate of the same point on the Montgomery curve of X25519, as 32 bytes}
    public byte[] encodeMontgomery() {
        // u = (1 + y) / (1 - y)
        var numerator = Field.zero();
        var denominator = Field.zero();
        Field.add(numerator, z, y);
        Field.subtract(denominator, z, y);
        Field.invert(denominator, denominator);
        Field.multiply(numerator, numerator, denominator);
        var bytes = new byte[BYTES];
        Field.toBytes(bytes, 0, numerator);
        return bytes;
    }

    /// Converts an X25519 public key to the encoding of the Edwards point with a positive x coordinate.
    ///
    /// The result is the encoding of a point only when the key is on the curve, which [#decode] finds out.
    public static byte[] montgomeryToEdwards(byte[] u) {
        // y = (u - 1) / (u + 1), where u = -1 gives y = 0
        var value = Field.zero();
        var denominator = Field.zero();
        Field.fromBytes(value, u, 0);
        montgomeryToEdwards(value, denominator, value);
        var bytes = new byte[BYTES];
        Field.toBytes(bytes, 0, value);
        return bytes;
    }

    /// Computes the y coordinate of the u coordinate `u`; `scratch` is overwritten.
    static void montgomeryToEdwards(long[] y, long[] scratch, long[] u) {
        Field.add(scratch, u, ONE);
        Field.invert(scratch, scratch);
        Field.subtract(y, u, ONE);
        Field.multiply(y, y, scratch);
    }

    /// {@return this point as the second operand of an addition}
    CachedPoint toCached() {
        var cached = new CachedPoint();
        Field.add(cached.yPlusX(), y, x);
        Field.subtract(cached.yMinusX(), y, x);
        Field.add(cached.z2(), z, z);
        Field.multiply(cached.t2d(), t, D2);
        return cached;
    }

    /// {@return `this + other`}
    public Point add(Point other) {
        var out = identity();
        new PointArithmetic().add(out, this, other.toCached());
        return out;
    }

    /// {@return `this - other`}
    public Point subtract(Point other) {
        var out = identity();
        new PointArithmetic().subtract(out, this, other.toCached());
        return out;
    }

    /// {@return `-this`}
    public Point negate() {
        var negatedX = Field.zero();
        var negatedT = Field.zero();
        Field.negate(negatedX, x);
        Field.negate(negatedT, t);
        return new Point(negatedX, y, z, negatedT);
    }

    /// {@return eight times this point, which is in the prime-order subgroup}
    public Point multiplyByCofactor() {
        var out = identity();
        new PointArithmetic().twice(out, this, 3);
        return out;
    }

    /// {@return whether this is the identity}
    public boolean isIdentity() {
        var difference = Field.zero();
        Field.subtract(difference, y, z);
        return (Field.isZero(x) & Field.isZero(difference)) == 1;
    }

    /// {@return whether this point generates the prime-order subgroup: it is in the subgroup and not the identity}
    public boolean isGenerator() {
        return !isIdentity() && PointMultiplication.multiplyPublic(Scalars.orderBytes(), this, new byte[Scalars.BYTES])
                .isIdentity();
    }
}
