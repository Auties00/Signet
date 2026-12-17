package com.github.auties00.signet;

import java.security.SecureRandom;

/// A source of randomness that fails.
final class BrokenRandom extends SecureRandom {
    private static final long serialVersionUID = 1L;

    @Override
    public void nextBytes(byte[] bytes) {
        throw new IllegalStateException("no entropy");
    }
}
