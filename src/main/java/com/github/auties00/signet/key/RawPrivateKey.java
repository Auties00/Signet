package com.github.auties00.signet.key;

import com.github.auties00.signet.X25519Keys;
import com.github.auties00.signet.curve.SigningKey;

import java.io.InvalidObjectException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.ObjectStreamException;
import java.io.NotSerializableException;
import java.io.Serial;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.MessageDigest;
import java.security.interfaces.XECPrivateKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Optional;

/// An X25519 private key over its 32 raw bytes, which are kept as they were given and clamped by each use.
///
/// It refuses serialization: a private key leaves through [#getEncoded()] or [#getScalar()].
public final class RawPrivateKey implements XECPrivateKey {
    /// The version of a serialized form that is never written.
    @Serial
    private static final long serialVersionUID = 1L;

    /// The `PrivateKeyInfo` of an X25519 key up to the key itself.
    private static final byte[] PKCS8_PREFIX = HexFormat.of().parseHex("302e020100300506032b656e04220420");

    /// The bytes of the key, which are zero once it is destroyed.
    private final transient byte[] raw;

    /// Guards [#raw] and [#destroyed], so that no copy is taken from an array that is being erased.
    private final transient Object lock = new Object();

    /// Whether the key is destroyed.
    private transient boolean destroyed;

    /// Copies the bytes of the key.
    public RawPrivateKey(byte[] raw) {
        checkLength(raw);
        this.raw = raw.clone();
    }

    /// Refuses a raw key that is not 32 bytes long.
    static void checkLength(byte[] raw) {
        if (raw.length != X25519Keys.KEY_BYTES) {
            throw new IllegalArgumentException("An X25519 key is " + X25519Keys.KEY_BYTES + " bytes, not " + raw.length);
        }
    }

    /// {@return whether the parameters of a key name X25519}
    static boolean isX25519(AlgorithmParameterSpec parameters) {
        return parameters instanceof NamedParameterSpec named
                && named.getName().equalsIgnoreCase(NamedParameterSpec.X25519.getName());
    }

    /// {@return an encoding made of its constant part and the key}
    static byte[] concat(byte[] prefix, byte[] key) {
        var out = Arrays.copyOf(prefix, prefix.length + key.length);
        System.arraycopy(key, 0, out, prefix.length, key.length);
        return out;
    }

    /// {@return a clamped copy of the scalar of an X25519 key of any provider, which the caller erases}
    static byte[] clampedScalarOf(Key key) throws InvalidKeyException {
        if (!(key instanceof XECPrivateKey privateKey) || !isX25519(privateKey.getParams())) {
            throw new InvalidKeyException("Not an X25519 private key");
        }
        var scalar = privateKey.getScalar()
                .orElseThrow(() -> new InvalidKeyException("The key does not give out its scalar"));
        if (scalar.length != X25519Keys.KEY_BYTES) {
            throw new InvalidKeyException("The scalar is " + scalar.length + " bytes long");
        }
        scalar[0] &= (byte) 0xF8;
        scalar[31] &= 0x7F;
        scalar[31] |= 0x40;
        return scalar;
    }

    /// {@return the Edwards key pair of an X25519 private key of any provider, which the caller closes}
    public static SigningKey signingKeyOf(Key key) throws InvalidKeyException {
        var scalar = clampedScalarOf(key);
        try {
            return SigningKey.of(scalar);
        } finally {
            Arrays.fill(scalar, (byte) 0);
        }
    }

    /// {@return a copy of the scalar, or empty once the key is destroyed}
    @Override
    public Optional<byte[]> getScalar() {
        synchronized (lock) {
            return destroyed ? Optional.empty() : Optional.of(raw.clone());
        }
    }

    @Override
    public AlgorithmParameterSpec getParams() {
        return NamedParameterSpec.X25519;
    }

    /// {@return the name the JDK gives its X25519 keys}
    @Override
    public String getAlgorithm() {
        return "XDH";
    }

    /// {@return `PKCS#8`, or `null` once the key is destroyed}
    @Override
    public String getFormat() {
        return isDestroyed() ? null : "PKCS#8";
    }

    /// {@return the PKCS#8 encoding, or `null` once the key is destroyed}
    @Override
    public byte[] getEncoded() {
        synchronized (lock) {
            return destroyed ? null : concat(PKCS8_PREFIX, raw);
        }
    }

    @Override
    public void destroy() {
        synchronized (lock) {
            destroyed = true;
            Arrays.fill(raw, (byte) 0);
        }
    }

    @Override
    public boolean isDestroyed() {
        synchronized (lock) {
            return destroyed;
        }
    }

    /// {@return whether `other` is an X25519 private key of any provider with the same scalar; a destroyed key equals
    /// only itself}
    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof XECPrivateKey that) || !isX25519(that.getParams())) {
            return false;
        }
        var scalar = getScalar();
        var otherScalar = that.getScalar();
        return scalar.isPresent()
                && otherScalar.isPresent()
                && MessageDigest.isEqual(scalar.get(), otherScalar.get());
    }

    /// {@return the hash code the JDK gives the same key}
    @Override
    public int hashCode() {
        return Arrays.hashCode(getEncoded());
    }

    /// {@return a description without the scalar}
    @Override
    public String toString() {
        return isDestroyed() ? "Destroyed X25519 private key" : "X25519 private key";
    }

    /// Refuses to write the key.
    @Serial
    private void writeObject(ObjectOutputStream stream) throws ObjectStreamException {
        throw new NotSerializableException(RawPrivateKey.class.getName());
    }

    /// Refuses to read a key.
    @Serial
    private void readObject(ObjectInputStream stream) throws ObjectStreamException {
        throw new InvalidObjectException("A private key is not serializable");
    }
}
