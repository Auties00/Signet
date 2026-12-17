package com.github.auties00.signet.curve;

/// A point prepared as the second operand of an addition, in the coordinates `(Y + X, Y - X, 2Z, 2dT)`.
///
/// @param yPlusX `Y + X`
/// @param yMinusX `Y - X`
/// @param z2 `2Z`, which is the constant two for an affine point
/// @param t2d `2dT`
record CachedPoint(long[] yPlusX, long[] yMinusX, long[] z2, long[] t2d) {
    /// The limbs of a point with its four coordinates laid out one after the other.
    static final int LIMBS = 4 * Field.LIMBS;

    /// Creates a point that [#load] fills in; it is none until then.
    CachedPoint() {
        this(Field.zero(), Field.zero(), Field.zero(), Field.zero());
    }

    /// Writes the limbs of the coordinates into a table row.
    void store(long[] row, int index) {
        var offset = index * LIMBS;
        System.arraycopy(yPlusX, 0, row, offset, Field.LIMBS);
        System.arraycopy(yMinusX, 0, row, offset + Field.LIMBS, Field.LIMBS);
        System.arraycopy(z2, 0, row, offset + 2 * Field.LIMBS, Field.LIMBS);
        System.arraycopy(t2d, 0, row, offset + 3 * Field.LIMBS, Field.LIMBS);
    }

    /// Loads `digit` times the point whose first eight multiples `row` holds, for a digit from -8 to 8.
    ///
    /// Reads the whole row and takes no branch on the digit.
    ///
    /// @param scratch a field element this method may overwrite
    void load(long[] row, int digit, long[] scratch) {
        var negative = digit >>> 31;
        var magnitude = (digit ^ -negative) + negative;
        var isIdentity = equal(magnitude, 0);
        for (var limb = 0; limb < Field.LIMBS; limb++) {
            // The identity is (1, 1, 2, 0)
            var first = limb == 0 ? -isIdentity : 0;
            long sum = first & 1, difference = first & 1, z = first & 2, t = 0;
            for (var i = 0; i < 8; i++) {
                var mask = -equal(magnitude, i + 1);
                var offset = i * LIMBS + limb;
                sum |= mask & row[offset];
                difference |= mask & row[offset + Field.LIMBS];
                z |= mask & row[offset + 2 * Field.LIMBS];
                t |= mask & row[offset + 3 * Field.LIMBS];
            }
            var swap = -(long) negative & (sum ^ difference);
            yPlusX[limb] = sum ^ swap;
            yMinusX[limb] = difference ^ swap;
            z2[limb] = z;
            t2d[limb] = t;
        }
        Field.negate(scratch, t2d);
        Field.select(t2d, scratch, negative);
    }

    /// {@return one when the two small non-negative values are equal, and zero otherwise}
    private static long equal(int a, int b) {
        return (a ^ b) - 1 >>> 31;
    }
}
