package com.github.auties00.signet.curve;

import java.util.Arrays;

/// The Edwards key pair of an X25519 private key, with the private scalar negated where that makes the x coordinate of
/// the public point positive.
///
/// Anyone can compute the same public point from the X25519 public key alone, which has no sign.
///
/// @param scalar the private scalar, below the order of the subgroup
/// @param publicKey the encoded public point, whose sign bit is zero
/// @spec https://signal.org/docs/specifications/xeddsa/ The XEdDSA and VXEdDSA Signature Schemes
public record SigningKey(byte[] scalar, byte[] publicKey) implements AutoCloseable {
    /// {@return the key pair of a clamped X25519 scalar}
    public static SigningKey of(byte[] clamped) {
        var publicKey = PointMultiplication.multiplyBase(clamped).encode();
        var sign = publicKey[Point.BYTES - 1] >>> 7 & 1;
        publicKey[Point.BYTES - 1] &= 0x7F;
        var scalar = Scalars.reduce(clamped);
        var negated = Scalars.negate(scalar);
        Scalars.select(scalar, negated, sign);
        Arrays.fill(negated, (byte) 0);
        return new SigningKey(scalar, publicKey);
    }

    /// Erases the private scalar.
    @Override
    public void close() {
        Arrays.fill(scalar, (byte) 0);
    }

    /// {@return a description without the private scalar}
    @Override
    public String toString() {
        return "SigningKey[publicKey=" + Arrays.toString(publicKey) + "]";
    }
}
