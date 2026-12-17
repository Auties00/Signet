package com.github.auties00.signet;

import java.io.Serializable;
import java.util.Arrays;

/// The server's proof that it evaluated an element with the private key of its public key.
///
/// @param challenge the 32-byte scalar `c`
/// @param response the 32-byte scalar `s`
public record VoprfProof(byte[] challenge, byte[] response) implements Serializable {
    /// The bytes of each scalar.
    public static final int SCALAR_BYTES = 32;

    /// Copies the scalars.
    ///
    /// @throws IllegalArgumentException if either is not 32 bytes long
    public VoprfProof {
        if (challenge.length != SCALAR_BYTES || response.length != SCALAR_BYTES) {
            throw new IllegalArgumentException("A proof is two scalars of " + SCALAR_BYTES + " bytes, not "
                    + challenge.length + " and " + response.length);
        }
        challenge = challenge.clone();
        response = response.clone();
    }

    @Override
    public byte[] challenge() {
        return challenge.clone();
    }

    @Override
    public byte[] response() {
        return response.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof VoprfProof that
                && Arrays.equals(challenge, that.challenge)
                && Arrays.equals(response, that.response);
    }

    @Override
    public int hashCode() {
        return 31 * Arrays.hashCode(challenge) + Arrays.hashCode(response);
    }
}
