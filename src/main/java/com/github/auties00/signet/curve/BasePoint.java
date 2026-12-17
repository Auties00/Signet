package com.github.auties00.signet.curve;

/// The base point `B`, whose y coordinate is 4/5, and the multiples of it that the multiplications look up.
///
/// The tables are computed when the class is first used.
final class BasePoint {
    /// The base point.
    static final Point B = basePoint();

    /// The rows of the table the constant-time multiplication reads.
    static final int ROWS = 32;

    /// `MULTIPLES[i]` holds `j * 256^i * B` for `j` from 1 to 8, as rows of [CachedPoint#load].
    static final long[][] MULTIPLES = multiples();

    /// The width of the signed digits [#ODD_MULTIPLES] serves.
    static final int PUBLIC_WIDTH = 8;

    /// `(2i + 1) * B`, for digits that are odd and below `2^7` in magnitude.
    static final CachedPoint[] ODD_MULTIPLES = oddMultiples();

    private BasePoint() {

    }

    /// {@return the point whose y coordinate is 4/5 and whose x coordinate is positive}
    private static Point basePoint() {
        var y = Field.zero();
        Field.invert(y, Field.of(5));
        Field.multiply(y, y, Field.of(4));
        return Point.ofY(y, 0);
    }

    /// Computes [#MULTIPLES].
    private static long[][] multiples() {
        var arithmetic = new PointArithmetic();
        var points = new Point[ROWS * 8];
        var start = B;
        for (var row = 0; row < ROWS; row++) {
            var step = start.toCached();
            points[row * 8] = start;
            for (var j = 1; j < 8; j++) {
                points[row * 8 + j] = Point.identity();
                arithmetic.add(points[row * 8 + j], points[row * 8 + j - 1], step);
            }
            var next = Point.identity();
            // 8 * 256^i * B, doubled five times, is 256^(i + 1) * B
            arithmetic.twice(next, points[row * 8 + 7], 5);
            start = next;
        }
        var cached = toAffine(points);
        var rows = new long[ROWS][8 * CachedPoint.LIMBS];
        for (var i = 0; i < cached.length; i++) {
            cached[i].store(rows[i / 8], i % 8);
        }
        return rows;
    }

    /// Computes [#ODD_MULTIPLES].
    private static CachedPoint[] oddMultiples() {
        var arithmetic = new PointArithmetic();
        var points = new Point[1 << PUBLIC_WIDTH - 2];
        var twice = Point.identity();
        arithmetic.twice(twice, B, true);
        var step = twice.toCached();
        points[0] = B;
        for (var i = 1; i < points.length; i++) {
            points[i] = Point.identity();
            arithmetic.add(points[i], points[i - 1], step);
        }
        return toAffine(points);
    }

    /// Scales every point to `Z = 1`, with one inversion for all of them.
    private static CachedPoint[] toAffine(Point[] points) {
        var prefixes = new long[points.length][];
        var product = Field.one();
        for (var i = 0; i < points.length; i++) {
            prefixes[i] = product.clone();
            Field.multiply(product, product, points[i].z);
        }
        var inverse = Field.zero();
        Field.invert(inverse, product);
        var out = new CachedPoint[points.length];
        var z = Field.zero();
        for (var i = points.length - 1; i >= 0; i--) {
            var point = points[i];
            Field.multiply(z, inverse, prefixes[i]);
            Field.multiply(inverse, inverse, point.z);
            var x = Field.zero();
            var y = Field.zero();
            Field.multiply(x, point.x, z);
            Field.multiply(y, point.y, z);
            out[i] = Point.ofAffine(x, y).toCached();
        }
        return out;
    }
}
