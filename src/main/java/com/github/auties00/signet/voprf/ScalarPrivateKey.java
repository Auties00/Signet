package com.github.auties00.signet.voprf;

import com.github.auties00.signet.Signet;
import com.github.auties00.signet.VoprfElement;
import com.github.auties00.signet.VoprfPrivateKey;
import com.github.auties00.signet.curve.PointMultiplication;
import com.github.auties00.signet.curve.Scalars;

import java.io.InvalidObjectException;
import java.io.NotSerializableException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.ObjectStreamException;
import java.io.Serial;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Optional;

/// A private key over its 32 scalar bytes, which refuses serialization.
public final class ScalarPrivateKey implements VoprfPrivateKey {
    /// The version of a serialized form that is never written.
    @Serial
    private static final long serialVersionUID = 1L;

    /// The scalar, which is zero once the key is destroyed.
    private final transient byte[] scalar;

    /// Guards [#scalar] and [#destroyed], so that no copy is taken from an array that is being erased.
    private final transient Object lock = new Object();

    /// Whether the key is destroyed.
    private transient boolean destroyed;

    /// Copies the scalar.
    public ScalarPrivateKey(byte[] scalar) {
        if (scalar.length != BYTES) {
            throw new IllegalArgumentException("A scalar is " + BYTES + " bytes, not " + scalar.length);
        }
        if (!Scalars.isCanonical(scalar, 0) || Scalars.isZero(scalar)) {
            throw new IllegalArgumentException("The scalar is not between one and the order of the subgroup");
        }
        this.scalar = scalar.clone();
    }

    /// {@return a copy of the scalar, which the caller erases, or empty once the key is destroyed}
    Optional<byte[]> copyScalar() {
        synchronized (lock) {
            return destroyed ? Optional.empty() : Optional.of(scalar.clone());
        }
    }

    @Override
    public VoprfElement publicKey() {
        var copy = copyScalar().orElseThrow(() -> new IllegalStateException("The private key is destroyed"));
        try {
            return new VoprfElement(PointMultiplication.multiplyBase(copy).encode());
        } finally {
            Arrays.fill(copy, (byte) 0);
        }
    }

    @Override
    public String getAlgorithm() {
        return Signet.ACS_VOPRF;
    }

    /// {@return `RAW`, or `null` once the key is destroyed}
    @Override
    public String getFormat() {
        return isDestroyed() ? null : "RAW";
    }

    /// {@return the scalar, or `null` once the key is destroyed}
    @Override
    public byte[] getEncoded() {
        return copyScalar().orElse(null);
    }

    @Override
    public void destroy() {
        synchronized (lock) {
            destroyed = true;
            Arrays.fill(scalar, (byte) 0);
        }
    }

    @Override
    public boolean isDestroyed() {
        synchronized (lock) {
            return destroyed;
        }
    }

    /// {@return whether `other` has the same scalar; a destroyed key equals only itself}
    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof ScalarPrivateKey that)) {
            return false;
        }
        var copy = copyScalar();
        var otherCopy = that.copyScalar();
        return copy.isPresent() && otherCopy.isPresent() && MessageDigest.isEqual(copy.get(), otherCopy.get());
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(getEncoded());
    }

    /// {@return a description without the scalar}
    @Override
    public String toString() {
        return isDestroyed() ? "Destroyed VOPRF private key" : "VOPRF private key";
    }

    /// Refuses to write the key.
    @Serial
    private void writeObject(ObjectOutputStream stream) throws ObjectStreamException {
        throw new NotSerializableException(ScalarPrivateKey.class.getName());
    }

    /// Refuses to read a key.
    @Serial
    private void readObject(ObjectInputStream stream) throws ObjectStreamException {
        throw new InvalidObjectException("A private key is not serializable");
    }
}
