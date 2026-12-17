package com.github.auties00.signet;

import com.github.auties00.signet.voprf.ScalarPrivateKey;

import java.security.PrivateKey;

/// A private scalar of the oblivious function: the server's key, or the blinding factor of one token.
///
/// The key pair generator [Signet#ACS_VOPRF] creates both. The key is [javax.security.auth.Destroyable], and destroying
/// it erases its copy of the scalar.
public sealed interface VoprfPrivateKey extends PrivateKey permits ScalarPrivateKey {
    /// The bytes of a scalar.
    int BYTES = 32;

    /// {@return the key with the given scalar}
    ///
    /// @param scalar the scalar, in little-endian bytes
    /// @throws IllegalArgumentException if `scalar` is not 32 bytes long, is zero, or is not below the order of the
    ///         subgroup
    static VoprfPrivateKey of(byte[] scalar) {
        return new ScalarPrivateKey(scalar);
    }

    /// {@return the public key: the base point multiplied by the scalar}
    ///
    /// @throws IllegalStateException if the key is destroyed
    VoprfElement publicKey();
}
