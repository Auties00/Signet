package com.github.auties00.signet.signature;

import java.security.SecureRandom;

/// The random bytes that signatures add to their nonces.
final class Randomness {
    /// The source used when the caller gives none.
    private static final SecureRandom DEFAULT = new SecureRandom();

    private Randomness() {

    }

    /// {@return `count` random bytes}
    ///
    /// @param random the source, or `null` for the default one
    static byte[] next(SecureRandom random, int count) {
        var bytes = new byte[count];
        (random == null ? DEFAULT : random).nextBytes(bytes);
        return bytes;
    }
}
