package com.github.auties00.signet.signature;

import com.github.auties00.signet.Signet;
import com.github.auties00.signet.VrfProof;
import com.github.auties00.signet.VrfSignature;
import com.github.auties00.signet.curve.HashToPoint;
import com.github.auties00.signet.curve.Point;
import com.github.auties00.signet.curve.PointMultiplication;
import com.github.auties00.signet.curve.Scalars;
import com.github.auties00.signet.curve.Sha512;
import com.github.auties00.signet.curve.SigningKey;
import com.github.auties00.signet.key.RawPrivateKey;
import com.github.auties00.signet.key.RawPublicKey;

import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.Optional;

/// The verifiable random function of Signal's libraries, with an empty customization label.
///
/// With `A = aB` the public point, `M` the message and `L1` to `L4` the labels, a signature is `V || h || s`:
///
/// ```text
/// Bv     = hash_to_point(B || L1 || A || M)
/// V      = a Bv
/// R, Rv  = r B, r Bv
/// h      = SHA-512(B || L3 || R || L3 || A || Bv || V || Rv || M) mod L
/// s      = r + h a mod L
/// output = the first 32 bytes of SHA-512(B || L4 || 8V)
/// ```
///
/// A label is the count of its parts and then each part after its length: the name of the scheme, the customization
/// label and the digit.
///
/// @implNote This implementation keeps the structure of VXEdDSA, whose specification describes why it is secure; only
///           the inputs of the hashes differ.
/// @spec https://signal.org/docs/specifications/xeddsa/ The XEdDSA and VXEdDSA Signature Schemes
public final class XVEdDSASignature extends VrfSignature {
    /// The bytes of a signature.
    private static final int SIGNATURE_BYTES = Point.BYTES + 2 * Scalars.BYTES;

    /// The bytes of an output.
    private static final int OUTPUT_BYTES = 32;

    /// The bytes of randomness in a nonce.
    private static final int RANDOM_BYTES = 32;

    /// The input block of SHA-512.
    private static final int BLOCK_BYTES = 128;

    /// The encoding of the base point.
    private static final byte[] BASE = Point.base().encode();

    /// `L1`, for the point of the message.
    private static final byte[] POINT_LABEL = label('1');

    /// `L2`, for the nonce.
    private static final byte[] NONCE_LABEL = label('2');

    /// `L3`, for the challenge.
    private static final byte[] CHALLENGE_LABEL = label('3');

    /// `L4`, for the output.
    private static final byte[] OUTPUT_LABEL = label('4');

    /// The message so far.
    private final MessageBuffer message = new MessageBuffer();

    /// The key signatures are made with, or `null` when this object verifies.
    private SigningKey signingKey;

    /// The randomness of the nonces, or `null` for the default source.
    private SecureRandom random;

    /// The encoded public point, when this object verifies.
    private byte[] publicKey;

    /// The negated public point, when this object verifies.
    private Point negatedPublicPoint;

    /// Creates an object that is not initialized.
    public XVEdDSASignature() {
        super(Signet.XVEDDSA);
    }

    /// {@return the label with the given digit}
    private static byte[] label(char digit) {
        var name = "VEdDSA_25519_SHA512_Elligator2".getBytes(StandardCharsets.US_ASCII);
        var label = new byte[name.length + 5];
        label[0] = 3;
        label[1] = (byte) name.length;
        System.arraycopy(name, 0, label, 2, name.length);
        // The customization label is empty, so its length is the zero that is already there
        label[name.length + 3] = 1;
        label[name.length + 4] = (byte) digit;
        return label;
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
        var publicPoint = Point.decode(encoded, 0)
                .orElseThrow(() -> new InvalidKeyException("The public key is not on the curve"));
        if (publicPoint.multiplyByCofactor().isIdentity()) {
            throw new InvalidKeyException("The public key has small order");
        }
        reset();
        publicKey = encoded;
        negatedPublicPoint = publicPoint.negate();
    }

    /// Forgets the message and the key.
    private void reset() {
        message.reset();
        if (signingKey != null) {
            signingKey.close();
            signingKey = null;
        }
        publicKey = null;
        negatedPublicPoint = null;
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
    protected VrfProof engineSignVrf() {
        try {
            return prove(signingKey.scalar(), signingKey.publicKey());
        } finally {
            message.reset();
        }
    }

    /// Signs the message with a scalar and its encoded public point.
    private VrfProof prove(byte[] scalar, byte[] encodedKey) {
        var messagePoint = messagePoint(encodedKey);
        var outputPoint = PointMultiplication.multiply(scalar, messagePoint);
        var encodedMessagePoint = messagePoint.encode();
        var encodedOutputPoint = outputPoint.encode();
        var nonce = nonce(scalar, encodedKey, encodedMessagePoint, encodedOutputPoint);
        try {
            var commitment = PointMultiplication.multiplyBase(nonce).encode();
            var messageCommitment = PointMultiplication.multiply(nonce, messagePoint).encode();
            var challenge = challenge(commitment, encodedKey, encodedMessagePoint, encodedOutputPoint,
                    messageCommitment);
            var response = Scalars.multiplyAdd(challenge, scalar, nonce);
            var signature = Arrays.copyOf(encodedOutputPoint, SIGNATURE_BYTES);
            System.arraycopy(challenge, 0, signature, Point.BYTES, Scalars.BYTES);
            System.arraycopy(response, 0, signature, Point.BYTES + Scalars.BYTES, Scalars.BYTES);
            return new VrfProof(signature, output(outputPoint));
        } finally {
            Arrays.fill(nonce, (byte) 0);
        }
    }

    @Override
    protected Optional<byte[]> engineVerifyVrf(byte[] signature) {
        try {
            return signature.length == SIGNATURE_BYTES ? outputOf(signature) : Optional.empty();
        } finally {
            message.reset();
        }
    }

    /// {@return the output of a signature of the right length, or empty when it is not valid}
    private Optional<byte[]> outputOf(byte[] signature) {
        var encodedOutputPoint = Arrays.copyOf(signature, Point.BYTES);
        var challenge = Arrays.copyOfRange(signature, Point.BYTES, Point.BYTES + Scalars.BYTES);
        var response = Arrays.copyOfRange(signature, Point.BYTES + Scalars.BYTES, SIGNATURE_BYTES);
        var decoded = Point.decode(encodedOutputPoint, 0);
        if (decoded.isEmpty() || !Scalars.isCanonical(challenge, 0) || !Scalars.isCanonical(response, 0)) {
            return Optional.empty();
        }
        var outputPoint = decoded.get();
        var messagePoint = messagePoint(publicKey);
        if (messagePoint.isIdentity() || outputPoint.multiplyByCofactor().isIdentity()) {
            return Optional.empty();
        }
        // R = sB - hA and Rv = sBv - hV
        var commitment = PointMultiplication.multiplyPublic(challenge, negatedPublicPoint, response).encode();
        var messageCommitment = PointMultiplication
                .multiplyPublic(challenge, outputPoint.negate(), response, messagePoint)
                .encode();
        var expected = challenge(commitment, publicKey, messagePoint.encode(), encodedOutputPoint, messageCommitment);
        return Arrays.equals(expected, challenge) ? Optional.of(output(outputPoint)) : Optional.empty();
    }

    /// {@return `Bv`, the point of the message under a public key}
    private Point messagePoint(byte[] encodedKey) {
        var digest = Sha512.newDigest();
        digest.update(BASE);
        digest.update(POINT_LABEL);
        digest.update(encodedKey);
        message.digestInto(digest);
        return HashToPoint.map(digest.digest());
    }

    /// Derives the secret scalar of one signature from the private key, the message and fresh randomness.
    ///
    /// The randomness and the key each end a block of the hash of their own. A nonce that did not depend on the key
    /// would give the key away with the first signature, and two signatures of different messages with one nonce would
    /// give it away too.
    private byte[] nonce(byte[] scalar, byte[] encodedKey, byte[] messagePoint, byte[] outputPoint) {
        var digest = Sha512.newDigest();
        digest.update(BASE);
        digest.update(NONCE_LABEL);
        digest.update(Randomness.next(random, RANDOM_BYTES));
        digest.update(new byte[BLOCK_BYTES - BASE.length - NONCE_LABEL.length - RANDOM_BYTES]);
        digest.update(scalar);
        digest.update(new byte[BLOCK_BYTES - Scalars.BYTES]);
        digest.update(NONCE_LABEL);
        digest.update(encodedKey);
        digest.update(messagePoint);
        digest.update(outputPoint);
        message.digestInto(digest);
        return Scalars.reduceAndErase(digest.digest());
    }

    /// {@return the scalar `h`}
    private byte[] challenge(byte[] commitment, byte[] encodedKey, byte[] messagePoint, byte[] outputPoint,
                             byte[] messageCommitment) {
        var digest = Sha512.newDigest();
        digest.update(BASE);
        digest.update(CHALLENGE_LABEL);
        digest.update(commitment);
        digest.update(CHALLENGE_LABEL);
        digest.update(encodedKey);
        digest.update(messagePoint);
        digest.update(outputPoint);
        digest.update(messageCommitment);
        message.digestInto(digest);
        return Scalars.reduce(digest.digest());
    }

    /// {@return the output of `V`}
    private static byte[] output(Point outputPoint) {
        var hash = Sha512.hash(BASE, OUTPUT_LABEL, outputPoint.multiplyByCofactor().encode());
        return Arrays.copyOf(hash, OUTPUT_BYTES);
    }

    /// Accepts `null` only: the scheme has no parameters.
    @Override
    protected void engineSetParameter(AlgorithmParameterSpec parameters) throws InvalidAlgorithmParameterException {
        if (parameters != null) {
            throw new InvalidAlgorithmParameterException("XVEdDSA has no parameters");
        }
    }

    @Override
    protected AlgorithmParameters engineGetParameters() {
        return null;
    }

    @Override
    @Deprecated
    protected void engineSetParameter(String name, Object value) {
        throw new InvalidParameterException("XVEdDSA has no parameters");
    }

    @Override
    @Deprecated
    protected Object engineGetParameter(String name) {
        throw new InvalidParameterException("XVEdDSA has no parameters");
    }
}
