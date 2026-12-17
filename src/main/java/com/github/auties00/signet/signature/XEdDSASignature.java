package com.github.auties00.signet.signature;

import com.github.auties00.signet.curve.Point;
import com.github.auties00.signet.curve.PointMultiplication;
import com.github.auties00.signet.curve.Scalars;
import com.github.auties00.signet.curve.Sha512;
import com.github.auties00.signet.curve.SigningKey;
import com.github.auties00.signet.key.RawPrivateKey;
import com.github.auties00.signet.key.RawPublicKey;

import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;

/// XEdDSA over Curve25519 with SHA-512.
///
/// A signature is `R || s`. The Edwards key pair is computed once, when the object is initialized.
///
/// @implNote This implementation signs as the specification does, with the sign of the public point forced to zero,
///           which both the specification's verifier and Signal's libraries accept. It verifies the signatures of those
///           libraries too, which keep the actual sign in the unused most significant bit of `s`. It rejects an `s`
///           that is not below the order of the subgroup, as Ed25519 does, so that a signature has one encoding, and a
///           public key of small order, under which anyone can sign. Where the specification refuses a public key of
///           `2^255 - 19` or more, it takes the key modulo that, as X25519 does.
/// @spec https://signal.org/docs/specifications/xeddsa/ The XEdDSA and VXEdDSA Signature Schemes
public final class XEdDSASignature extends SignatureSpi {
    /// The bytes of a signature.
    private static final int SIGNATURE_BYTES = Point.BYTES + Scalars.BYTES;

    /// The bytes of randomness in a nonce, as many as the specification asks for.
    private static final int RANDOM_BYTES = 64;

    /// What the hash of the nonce starts with: `2^256 - 2`, which encodes no point, so that the hash shares no input
    /// with the one of the challenge.
    private static final byte[] NONCE_PREFIX = noncePrefix();

    /// The message so far.
    private final MessageBuffer message = new MessageBuffer();

    /// The key signatures are made with, or `null` when this object verifies.
    private SigningKey signingKey;

    /// The randomness of the nonces, or `null` for the default source.
    private SecureRandom random;

    /// The encoded public point with a positive x coordinate, when this object verifies.
    private byte[] publicKey;

    /// The point of [#publicKey].
    private Point publicPoint;

    /// Creates an object that is not initialized.
    public XEdDSASignature() {

    }

    /// Computes [#NONCE_PREFIX].
    private static byte[] noncePrefix() {
        var prefix = new byte[32];
        Arrays.fill(prefix, (byte) 0xFF);
        prefix[0] = (byte) 0xFE;
        return prefix;
    }

    @Override
    protected void engineInitSign(PrivateKey privateKey) throws InvalidKeyException {
        engineInitSign(privateKey, null);
    }

    @Override
    protected void engineInitSign(PrivateKey privateKey, SecureRandom random) throws InvalidKeyException {
        // A key that is refused leaves this object as it was, as the JDK's signatures do
        var key = RawPrivateKey.signingKeyOf(privateKey);
        reset();
        signingKey = key;
        this.random = random;
    }

    @Override
    protected void engineInitVerify(PublicKey key) throws InvalidKeyException {
        var encoded = Point.montgomeryToEdwards(RawPublicKey.bytesOf(key));
        var point = Point.decode(encoded, 0)
                .orElseThrow(() -> new InvalidKeyException("The public key is not on the curve"));
        if (point.multiplyByCofactor().isIdentity()) {
            throw new InvalidKeyException("The public key has small order");
        }
        reset();
        publicKey = encoded;
        publicPoint = point;
    }

    /// Forgets the message and the key.
    private void reset() {
        message.reset();
        if (signingKey != null) {
            signingKey.close();
            signingKey = null;
        }
        publicKey = null;
        publicPoint = null;
    }

    @Override
    protected void engineUpdate(byte value) {
        message.write(value);
    }

    @Override
    protected void engineUpdate(byte[] bytes, int offset, int length) {
        message.write(bytes, offset, length);
    }

    @Override
    protected byte[] engineSign() {
        try {
            return sign(signingKey.scalar(), signingKey.publicKey());
        } finally {
            message.reset();
        }
    }

    /// Signs the message with a scalar and its encoded public point.
    private byte[] sign(byte[] scalar, byte[] encodedKey) {
        var digest = Sha512.newDigest();
        digest.update(NONCE_PREFIX);
        digest.update(scalar);
        message.digestInto(digest);
        digest.update(Randomness.next(random, RANDOM_BYTES));
        var nonce = Scalars.reduceAndErase(digest.digest());
        try {
            var commitment = PointMultiplication.multiplyBase(nonce).encode();
            var challenge = challenge(commitment, encodedKey);
            var response = Scalars.multiplyAdd(challenge, scalar, nonce);
            var signature = Arrays.copyOf(commitment, SIGNATURE_BYTES);
            System.arraycopy(response, 0, signature, Point.BYTES, Scalars.BYTES);
            return signature;
        } finally {
            Arrays.fill(nonce, (byte) 0);
        }
    }

    @Override
    protected boolean engineVerify(byte[] signature) {
        try {
            return signature.length == SIGNATURE_BYTES && isValid(signature);
        } finally {
            message.reset();
        }
    }

    /// {@return whether a signature of the right length is valid}
    private boolean isValid(byte[] signature) {
        var commitment = Arrays.copyOf(signature, Point.BYTES);
        var response = Arrays.copyOfRange(signature, Point.BYTES, SIGNATURE_BYTES);
        var sign = response[Scalars.BYTES - 1] & 0x80;
        response[Scalars.BYTES - 1] &= 0x7F;
        if (!Scalars.isCanonical(response, 0)) {
            return false;
        }
        var signedKey = publicKey.clone();
        signedKey[Point.BYTES - 1] |= (byte) sign;
        var negatedPoint = sign == 0 ? publicPoint.negate() : publicPoint;
        var challenge = challenge(commitment, signedKey);
        // R = sB - hA
        var expected = PointMultiplication.multiplyPublic(challenge, negatedPoint, response).encode();
        return Arrays.equals(expected, commitment);
    }

    /// {@return the scalar `h = SHA-512(R || A || M) mod L`}
    private byte[] challenge(byte[] commitment, byte[] encodedKey) {
        var digest = Sha512.newDigest();
        digest.update(commitment);
        digest.update(encodedKey);
        message.digestInto(digest);
        return Scalars.reduce(digest.digest());
    }

    /// Accepts `null` only: the scheme has no parameters.
    @Override
    protected void engineSetParameter(AlgorithmParameterSpec parameters) throws InvalidAlgorithmParameterException {
        if (parameters != null) {
            throw new InvalidAlgorithmParameterException("XEdDSA has no parameters");
        }
    }

    @Override
    protected AlgorithmParameters engineGetParameters() {
        return null;
    }

    @Override
    @Deprecated
    protected void engineSetParameter(String name, Object value) {
        throw new InvalidParameterException("XEdDSA has no parameters");
    }

    @Override
    @Deprecated
    protected Object engineGetParameter(String name) {
        throw new InvalidParameterException("XEdDSA has no parameters");
    }
}
