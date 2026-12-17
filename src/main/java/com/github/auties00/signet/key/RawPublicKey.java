package com.github.auties00.signet.key;

import com.github.auties00.signet.X25519Keys;
import com.github.auties00.signet.curve.PointMultiplication;

import java.io.Serial;
import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyRep;
import java.security.interfaces.XECPrivateKey;
import java.security.interfaces.XECPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.util.Arrays;
import java.util.HexFormat;

/// An X25519 public key over its 32 raw bytes, kept in canonical form.
public final class RawPublicKey implements XECPublicKey {
    /// The version of the class, of which [KeyRep] is the serialized form.
    @Serial
    private static final long serialVersionUID = 1L;

    /// The `SubjectPublicKeyInfo` of an X25519 key up to the key itself.
    private static final byte[] X509_PREFIX = HexFormat.of().parseHex("302a300506032b656e032100");

    /// The order of the field.
    private static final BigInteger P = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));

    /// The canonical bytes of the key.
    private final byte[] raw;

    /// Keeps the array, which must be canonical.
    private RawPublicKey(byte[] raw) {
        this.raw = raw;
    }

    /// {@return the key with the given bytes, which are reduced to their canonical form}
    public static RawPublicKey of(byte[] raw) {
        RawPrivateKey.checkLength(raw);
        return new RawPublicKey(encode(decode(raw)));
    }

    /// {@return the public key of a private key}
    public static RawPublicKey of(XECPrivateKey privateKey) throws InvalidKeyException {
        var scalar = RawPrivateKey.clampedScalarOf(privateKey);
        try {
            return new RawPublicKey(PointMultiplication.multiplyBase(scalar).encodeMontgomery());
        } finally {
            Arrays.fill(scalar, (byte) 0);
        }
    }

    /// {@return the canonical bytes of an X25519 key of any provider}
    public static byte[] bytesOf(Key key) throws InvalidKeyException {
        return switch (key) {
            case RawPublicKey known -> known.raw.clone();
            case XECPublicKey other when RawPrivateKey.isX25519(other.getParams()) ->
                    encode(other.getU().mod(BigInteger.TWO.pow(255)).mod(P));
            case null, default -> throw new InvalidKeyException("Not an X25519 public key");
        };
    }

    /// {@return the u coordinate of 32 bytes, as RFC 7748 decodes it}
    private static BigInteger decode(byte[] raw) {
        return new BigInteger(1, reversed(raw)).clearBit(255).mod(P);
    }

    /// {@return the 32 bytes of a u coordinate below `2^255`}
    private static byte[] encode(BigInteger u) {
        var bigEndian = u.toByteArray();
        var raw = new byte[X25519Keys.KEY_BYTES];
        for (var i = 0; i < bigEndian.length; i++) {
            raw[i] = bigEndian[bigEndian.length - 1 - i];
        }
        return raw;
    }

    /// {@return the bytes in the opposite order}
    private static byte[] reversed(byte[] bytes) {
        var out = new byte[bytes.length];
        for (var i = 0; i < bytes.length; i++) {
            out[i] = bytes[bytes.length - 1 - i];
        }
        return out;
    }

    @Override
    public BigInteger getU() {
        return decode(raw);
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

    @Override
    public String getFormat() {
        return "X.509";
    }

    @Override
    public byte[] getEncoded() {
        return RawPrivateKey.concat(X509_PREFIX, raw);
    }

    /// {@return whether `other` is an X25519 public key of any provider with the same u coordinate}
    @Override
    public boolean equals(Object other) {
        if (!(other instanceof XECPublicKey that)) {
            return false;
        }
        try {
            return Arrays.equals(raw, bytesOf(that));
        } catch (InvalidKeyException _) {
            return false;
        }
    }

    /// {@return the hash code the JDK gives the same key}
    @Override
    public int hashCode() {
        return Arrays.hashCode(getEncoded());
    }

    @Override
    public String toString() {
        return "X25519 public key " + HexFormat.of().formatHex(raw);
    }

    /// {@return the encoding to serialize, as the JDK does for its own keys}
    @Serial
    private Object writeReplace() {
        return new KeyRep(KeyRep.Type.PUBLIC, getAlgorithm(), getFormat(), getEncoded());
    }
}
