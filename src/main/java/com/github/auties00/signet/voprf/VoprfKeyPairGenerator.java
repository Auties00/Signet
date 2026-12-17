package com.github.auties00.signet.voprf;

import com.github.auties00.signet.curve.Scalars;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidParameterException;
import java.security.KeyPair;
import java.security.KeyPairGeneratorSpi;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;

/// Generates the key pairs of the server and the blinding keys of the client.
public final class VoprfKeyPairGenerator extends KeyPairGeneratorSpi {
    /// The only key size, the one the JDK gives Curve25519.
    private static final int KEY_SIZE = 255;

    /// The source of the scalars.
    private SecureRandom random = new SecureRandom();

    /// Creates a generator with its own source of randomness.
    public VoprfKeyPairGenerator() {

    }

    @Override
    public void initialize(int keySize, SecureRandom random) {
        if (keySize != KEY_SIZE) {
            throw new InvalidParameterException("The key size is " + KEY_SIZE + ", not " + keySize);
        }
        useRandom(random);
    }

    /// Accepts `null` parameters only: the scheme has none.
    @Override
    public void initialize(AlgorithmParameterSpec parameters, SecureRandom random)
            throws InvalidAlgorithmParameterException {
        if (parameters != null) {
            throw new InvalidAlgorithmParameterException("The key pairs have no parameters");
        }
        useRandom(random);
    }

    /// Sets the source of randomness, or a new one for `null`.
    private void useRandom(SecureRandom random) {
        this.random = random == null ? new SecureRandom() : random;
    }

    @Override
    public KeyPair generateKeyPair() {
        var scalar = randomScalar(random);
        try {
            var privateKey = new ScalarPrivateKey(scalar);
            return new KeyPair(privateKey.publicKey(), privateKey);
        } finally {
            Arrays.fill(scalar, (byte) 0);
        }
    }

    /// {@return a uniform scalar that is not zero}
    ///
    /// @throws ProviderException if the randomness gives zero, which only happens when its source is broken
    private static byte[] randomScalar(SecureRandom random) {
        var wide = new byte[Scalars.WIDE_BYTES];
        random.nextBytes(wide);
        var scalar = Scalars.reduceAndErase(wide);
        if (Scalars.isZero(scalar)) {
            throw new ProviderException("The source of randomness returned zeros");
        }
        return scalar;
    }
}
