package com.github.auties00.signet.curve;

/// The additions and doublings of one multiplication, over field elements they reuse.
///
/// The formulas are those of Hisil, Wong, Carter and Dawson for extended coordinates on a twisted Edwards curve with
/// `a = -1`; they are complete, so no operand is a special case. An instance is not thread-safe. The output may be the
/// same point as an input.
final class PointArithmetic {
    /// `A`, the first of the intermediate values the formulas name.
    private final long[] a = Field.zero();

    /// `B`.
    private final long[] b = Field.zero();

    /// `C`.
    private final long[] c = Field.zero();

    /// `D`.
    private final long[] d = Field.zero();

    /// `E`.
    private final long[] e = Field.zero();

    /// `F`.
    private final long[] f = Field.zero();

    /// `G`.
    private final long[] g = Field.zero();

    /// `H`.
    private final long[] h = Field.zero();

    /// Adds `q` to `p`.
    void add(Point out, Point p, CachedPoint q) {
        Field.multiply(d, p.z, q.z2());
        addScaled(out, p, q.yPlusX(), q.yMinusX(), q.t2d());
    }

    /// Adds `q`, whose `2Z` is the constant two, to `p`.
    void addAffine(Point out, Point p, CachedPoint q) {
        Field.add(d, p.z, p.z);
        addScaled(out, p, q.yPlusX(), q.yMinusX(), q.t2d());
    }

    /// Adds a cached point whose `2Z`, times the Z coordinate of `p`, is in [#d].
    private void addScaled(Point out, Point p, long[] yPlusX, long[] yMinusX, long[] t2d) {
        Field.subtract(a, p.y, p.x);
        Field.multiply(a, a, yMinusX);
        Field.add(b, p.y, p.x);
        Field.multiply(b, b, yPlusX);
        Field.multiply(c, p.t, t2d);
        Field.subtract(e, b, a);
        Field.subtract(f, d, c);
        Field.add(g, d, c);
        Field.add(h, b, a);
        complete(out, true);
    }

    /// Subtracts `q` from `p`.
    void subtract(Point out, Point p, CachedPoint q) {
        Field.multiply(d, p.z, q.z2());
        subtractScaled(out, p, q);
    }

    /// Subtracts `q`, whose `2Z` is the constant two, from `p`.
    void subtractAffine(Point out, Point p, CachedPoint q) {
        Field.add(d, p.z, p.z);
        subtractScaled(out, p, q);
    }

    /// Adds `-q`, which is `q` with the first two coordinates swapped and the last one negated.
    private void subtractScaled(Point out, Point p, CachedPoint q) {
        Field.subtract(a, p.y, p.x);
        Field.multiply(a, a, q.yPlusX());
        Field.add(b, p.y, p.x);
        Field.multiply(b, b, q.yMinusX());
        Field.multiply(c, p.t, q.t2d());
        Field.subtract(e, b, a);
        Field.add(f, d, c);
        Field.subtract(g, d, c);
        Field.add(h, b, a);
        complete(out, true);
    }

    /// Doubles `p`.
    ///
    /// @param withT whether to compute the T coordinate, which an addition reads and a doubling does not; without it
    ///              the T coordinate of `out` is left as it was
    void twice(Point out, Point p, boolean withT) {
        Field.square(a, p.x);
        Field.square(b, p.y);
        Field.square(c, p.z);
        Field.add(c, c, c);
        Field.add(h, a, b);
        Field.add(e, p.x, p.y);
        Field.square(e, e);
        Field.subtract(e, h, e);
        Field.subtract(g, a, b);
        Field.add(f, c, g);
        complete(out, withT);
    }

    /// Computes the coordinates of a result from `E`, `F`, `G` and `H`.
    private void complete(Point out, boolean withT) {
        Field.multiply(out.x, e, f);
        Field.multiply(out.y, g, h);
        Field.multiply(out.z, f, g);
        if (withT) {
            Field.multiply(out.t, e, h);
        }
    }

    /// Doubles `p` `count` times, for a `count` of at least one, and computes the T coordinate of the result only.
    void twice(Point out, Point p, int count) {
        for (var i = 1; i < count; i++) {
            twice(out, p, false);
            p = out;
        }
        twice(out, p, true);
    }
}
