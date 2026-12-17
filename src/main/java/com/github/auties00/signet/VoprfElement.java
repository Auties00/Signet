package com.github.auties00.signet;

import java.security.PublicKey;
import java.util.Arrays;
import java.util.HexFormat;

/// A point that travels between the client and the server: a blinded input, an evaluated one, or the server's public
/// key.
///
/// Whether the bytes encode a point of the prime-order subgroup is checked where the element is used, which fails with
/// [java.security.InvalidKeyException] when they do not.
///
/// @param encoded the point in the 32-byte encoding of Ed25519
public record VoprfElement(byte[] encoded) implements PublicKey {
    /// The bytes of an element.
    public static final int BYTES = 32;

    /// Copies the encoding.
    ///
    /// @throws IllegalArgumentException if `encoded` is not 32 bytes long
    public VoprfElement {
        if (encoded.length != BYTES) {
            throw new IllegalArgumentException("An element is " + BYTES + " bytes, not " + encoded.length);
        }
        encoded = encoded.clone();
    }

    @Override
    public byte[] encoded() {
        return encoded.clone();
    }

    @Override
    public String getAlgorithm() {
        return Signet.ACS_VOPRF;
    }

    @Override
    public String getFormat() {
        return "RAW";
    }

    @Override
    public byte[] getEncoded() {
        return encoded();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof VoprfElement that && Arrays.equals(encoded, that.encoded);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(encoded);
    }

    @Override
    public String toString() {
        return "VoprfElement[" + HexFormat.of().formatHex(encoded) + "]";
    }
}
