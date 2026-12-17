package com.github.auties00.signet;

import java.security.SecureRandom;
import java.util.Arrays;

/// A source of randomness that is broken: it returns the same byte forever.
public final class FixedRandom extends SecureRandom {
    private static final long serialVersionUID = 1L;

    private final byte value;

    public FixedRandom(int value) {
        this.value = (byte) value;
    }

    @Override
    public void nextBytes(byte[] bytes) {
        Arrays.fill(bytes, value);
    }
}
