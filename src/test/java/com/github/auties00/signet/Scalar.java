package com.github.auties00.signet;

import java.math.BigInteger;

/// Scalar values in tests, as integers.
final class Scalar {
    /// The order of the prime subgroup.
    static final BigInteger ORDER = BigInteger.TWO.pow(252)
            .add(new BigInteger("27742317777372353535851937790883648493"));

    private Scalar() {

    }

    /// Adds the order to the 32 little-endian bytes at `offset`, which then encode the same scalar differently.
    static void addOrder(byte[] bytes, int offset) {
        var value = BigInteger.ZERO;
        for (var i = 31; i >= 0; i--) {
            value = value.shiftLeft(8).or(BigInteger.valueOf(bytes[offset + i] & 0xFF));
        }
        value = value.add(ORDER);
        for (var i = 0; i < 32; i++) {
            bytes[offset + i] = value.shiftRight(8 * i).byteValue();
        }
    }
}
