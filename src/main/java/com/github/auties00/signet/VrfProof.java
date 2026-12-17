package com.github.auties00.signet;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;

/// A signature of a verifiable random function together with its output.
///
/// Two proofs are equal when their bytes are.
///
/// @param signature the signature, which a verifier turns into the same output
/// @param output the output, which depends only on the private key and the message; whoever has the signature can
///               compute it
public record VrfProof(byte[] signature, byte[] output) {
    /// Copies both arrays.
    public VrfProof {
        signature = signature.clone();
        output = output.clone();
    }

    @Override
    public byte[] signature() {
        return signature.clone();
    }

    @Override
    public byte[] output() {
        return output.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof VrfProof that
                && MessageDigest.isEqual(signature, that.signature)
                && MessageDigest.isEqual(output, that.output);
    }

    @Override
    public int hashCode() {
        return Objects.hash(Arrays.hashCode(signature), Arrays.hashCode(output));
    }
}
