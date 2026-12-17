package com.github.auties00.signet;

import javax.crypto.SecretKey;
import java.io.NotSerializableException;
import java.io.ObjectStreamException;
import java.io.Serial;
import java.security.MessageDigest;
import java.util.Arrays;

/// The input of the oblivious function, which the client picks and the server does not see: the token, for anonymous
/// tokens.
///
/// @param value the input, of any length; a token is usually 32 random bytes
public record VoprfInput(byte[] value) implements SecretKey {
    /// Copies the input.
    public VoprfInput {
        value = value.clone();
    }

    @Override
    public byte[] value() {
        return value.clone();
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
        return value();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof VoprfInput that && MessageDigest.isEqual(value, that.value);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(value);
    }

    /// Refuses serialization, which would write the input in the clear.
    @Serial
    private Object writeReplace() throws ObjectStreamException {
        throw new NotSerializableException(VoprfInput.class.getName());
    }

    /// {@return a description without the input}
    @Override
    public String toString() {
        return "VoprfInput[" + value.length + " bytes]";
    }
}
