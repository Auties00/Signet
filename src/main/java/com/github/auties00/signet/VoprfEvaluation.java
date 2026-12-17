package com.github.auties00.signet;

import java.security.PublicKey;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/// The server's reply to a blinded input.
///
/// @param element the blinded input multiplied by the server's private key
/// @param proof the proof that it was that key, or empty when the server sent none
public record VoprfEvaluation(VoprfElement element, Optional<VoprfProof> proof) implements PublicKey {
    /// Creates the reply of a server that may not prove its key.
    public VoprfEvaluation {
        Objects.requireNonNull(element, "element");
        Objects.requireNonNull(proof, "proof");
    }

    /// Creates the reply of a server that proves its key.
    ///
    /// @param element the blinded input multiplied by the server's private key
    /// @param proof the proof that it was that key
    public VoprfEvaluation(VoprfElement element, VoprfProof proof) {
        this(element, Optional.of(proof));
    }

    @Override
    public String getAlgorithm() {
        return Signet.ACS_VOPRF;
    }

    @Override
    public String getFormat() {
        return "RAW";
    }

    /// {@return the element, followed by the challenge and the response of the proof when there is one}
    @Override
    public byte[] getEncoded() {
        var encoded = element.encoded();
        if (proof.isEmpty()) {
            return encoded;
        }
        var out = Arrays.copyOf(encoded, VoprfElement.BYTES + 2 * VoprfProof.SCALAR_BYTES);
        System.arraycopy(proof.get().challenge(), 0, out, VoprfElement.BYTES, VoprfProof.SCALAR_BYTES);
        System.arraycopy(proof.get().response(), 0, out, VoprfElement.BYTES + VoprfProof.SCALAR_BYTES,
                VoprfProof.SCALAR_BYTES);
        return out;
    }
}
