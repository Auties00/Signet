package com.github.auties00.signet;

import com.github.auties00.signet.key.RawPrivateKey;
import com.github.auties00.signet.key.RawPublicKey;

import java.security.InvalidKeyException;
import java.security.interfaces.XECPrivateKey;
import java.security.interfaces.XECPublicKey;
import java.util.Objects;

/// Conversions between X25519 keys and the 32 raw bytes protocols carry them as.
///
/// The keys work with the JDK's `X25519` key agreement and key factory, and with the signatures of Signet.
///
/// @spec https://www.rfc-editor.org/rfc/rfc7748 RFC 7748: Elliptic Curves for Security
public final class X25519Keys {
    /// The bytes of a raw key, private or public.
    public static final int KEY_BYTES = 32;

    private X25519Keys() {

    }

    /// {@return the public key with the given u coordinate}
    ///
    /// @param raw the 32 bytes of the key; as RFC 7748 requires, the most significant bit is ignored and a value of
    ///            `2^255 - 19` or more is taken modulo it
    /// @throws IllegalArgumentException if `raw` is not 32 bytes long
    public static XECPublicKey publicKey(byte[] raw) {
        return RawPublicKey.of(raw);
    }

    /// {@return the private key with the given scalar}
    ///
    /// The key is also [javax.security.auth.Destroyable], and destroying it erases its copy of the bytes.
    ///
    /// @param raw the 32 bytes of the key, clamped or not: every operation clamps a copy of them first
    /// @throws IllegalArgumentException if `raw` is not 32 bytes long
    public static XECPrivateKey privateKey(byte[] raw) {
        return new RawPrivateKey(raw);
    }

    /// {@return the public key of a private key}
    ///
    /// @param privateKey an X25519 private key of any provider
    /// @throws InvalidKeyException if the key is not an X25519 key, or its provider does not give out its scalar
    public static XECPublicKey publicKeyOf(XECPrivateKey privateKey) throws InvalidKeyException {
        return RawPublicKey.of(Objects.requireNonNull(privateKey, "privateKey"));
    }

    /// {@return the 32 raw bytes of a public key}
    ///
    /// @param publicKey an X25519 public key of any provider
    /// @throws InvalidKeyException if the key is not an X25519 key
    public static byte[] toBytes(XECPublicKey publicKey) throws InvalidKeyException {
        return RawPublicKey.bytesOf(Objects.requireNonNull(publicKey, "publicKey"));
    }
}
