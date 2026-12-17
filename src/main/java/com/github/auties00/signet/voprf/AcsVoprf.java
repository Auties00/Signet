package com.github.auties00.signet.voprf;

import com.github.auties00.signet.VoprfElement;
import com.github.auties00.signet.VoprfEvaluation;
import com.github.auties00.signet.VoprfInput;
import com.github.auties00.signet.VoprfKeyAgreement;
import com.github.auties00.signet.VoprfProofPolicy;
import com.github.auties00.signet.curve.HashToPoint;
import com.github.auties00.signet.curve.Point;
import com.github.auties00.signet.curve.PointMultiplication;
import com.github.auties00.signet.curve.Sha512;

import javax.crypto.KeyAgreementSpi;
import javax.crypto.SecretKey;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.Objects;

/// The client and the server of the oblivious function, told apart by the first key they are given.
///
/// With `H` the hash to a point, `b` the blinding key and `K = kB` the server's public key, the client sends
/// `P = H(input) + bB`, the server replies `E = kP`, and the client computes `E - bK = k H(input)`.
///
/// @spec https://github.com/facebookresearch/acs Anonymous Credential Service (ACS)
public final class AcsVoprf extends KeyAgreementSpi {
    /// Where the exchange is.
    private enum Phase {
        /// Initialized, with no key received.
        READY,
        /// The client blinded its input and waits for the evaluation.
        BLINDED,
        /// The client has the evaluation and waits for the server's public key.
        EVALUATED,
        /// The secret is ready.
        AGREED,
        /// The client generated its secret and its blinding key is used up, or there is no key at all.
        SPENT
    }

    /// Where this exchange is.
    private Phase phase = Phase.SPENT;

    /// What a client does without a proof.
    private VoprfProofPolicy policy;

    /// The source of randomness of a server's proofs.
    private SecureRandom random;

    /// A copy of the scalar of the private key.
    private byte[] scalar;

    /// Whether a client's input was blinded with the scalar, which must not happen twice.
    private boolean client;

    /// The input of a client.
    private byte[] input;

    /// The blinded input of a client.
    private VoprfElement blinded;

    /// The point of [#blinded].
    private Point blindedPoint;

    /// The reply a client received.
    private VoprfEvaluation evaluation;

    /// The secret, from the last phase until it is generated.
    private byte[] secret;

    /// Creates an object that is not initialized.
    public AcsVoprf() {

    }

    @Override
    protected void engineInit(Key key, SecureRandom random) throws InvalidKeyException {
        init(key, VoprfProofPolicy.REQUIRED, random);
    }

    /// Accepts a [VoprfProofPolicy], or `null` for the default one.
    @Override
    protected void engineInit(Key key, AlgorithmParameterSpec parameters, SecureRandom random)
            throws InvalidKeyException, InvalidAlgorithmParameterException {
        forget();
        var requested = switch (parameters) {
            case null -> VoprfProofPolicy.REQUIRED;
            case VoprfProofPolicy chosen -> chosen;
            default -> throw new InvalidAlgorithmParameterException("The parameter is not a VoprfProofPolicy");
        };
        init(key, requested, random);
    }

    /// Starts over with a private key.
    private void init(Key key, VoprfProofPolicy policy, SecureRandom random) throws InvalidKeyException {
        forget();
        if (!(key instanceof ScalarPrivateKey privateKey)) {
            throw new InvalidKeyException("The key is not a VoprfPrivateKey");
        }
        scalar = privateKey.copyScalar().orElseThrow(() -> new InvalidKeyException("The key is destroyed"));
        client = false;
        this.policy = policy;
        this.random = random == null ? new SecureRandom() : random;
        phase = Phase.READY;
    }

    @Override
    protected Key engineDoPhase(Key key, boolean lastPhase) throws InvalidKeyException {
        return switch (phase) {
            case READY -> switch (key) {
                case VoprfInput clientInput when !lastPhase -> blind(clientInput);
                case VoprfInput presented -> derive(presented);
                case VoprfElement element when !lastPhase -> evaluate(element);
                case VoprfElement _ -> throw new IllegalStateException("An evaluation is not the last phase");
                case null, default -> throw new InvalidKeyException("The first key is an input or a blinded element");
            };
            case BLINDED -> {
                if (lastPhase) {
                    throw new IllegalStateException("The server's public key is still missing");
                }
                yield receive(key);
            }
            case EVALUATED -> {
                if (!lastPhase) {
                    throw new IllegalStateException("The server's public key is the last phase");
                }
                yield unblind(key);
            }
            case AGREED -> throw new IllegalStateException("The secret is ready");
            case SPENT -> throw new IllegalStateException("Initialize with a new blinding key first");
        };
    }

    /// Blinds the input of a client.
    private Key blind(VoprfInput clientInput) {
        client = true;
        input = clientInput.value();
        blindedPoint = HashToPoint.map(Sha512.hash(input)).add(PointMultiplication.multiplyBase(scalar));
        blinded = new VoprfElement(blindedPoint.encode());
        phase = Phase.BLINDED;
        return blinded;
    }

    /// Takes the reply of the server.
    private Key receive(Key key) throws InvalidKeyException {
        if (!(key instanceof VoprfEvaluation received)) {
            throw new InvalidKeyException("The second key of a client is a VoprfEvaluation");
        }
        if (received.proof().isEmpty() && policy == VoprfProofPolicy.REQUIRED) {
            throw new InvalidKeyException("The evaluation has no proof");
        }
        evaluation = received;
        phase = Phase.EVALUATED;
        return null;
    }

    /// Takes the public key of the server, checks its proof and computes the secret.
    private Key unblind(Key key) throws InvalidKeyException {
        if (!(key instanceof VoprfElement publicKey)) {
            throw new InvalidKeyException("The last key of a client is the server's VoprfElement");
        }
        var publicPoint = decode(publicKey, "The server's public key");
        var evaluated = evaluation.element();
        var evaluatedPoint = decode(evaluated, "The evaluated element");
        var proof = evaluation.proof();
        if (proof.isPresent() && !EqualityProof.isValid(proof.get(), publicKey, publicPoint, blinded, blindedPoint,
                evaluated, evaluatedPoint)) {
            throw new InvalidKeyException("The server's proof is not valid for its public key");
        }
        secret = secret(input, evaluatedPoint.subtract(PointMultiplication.multiply(scalar, publicPoint)));
        phase = Phase.AGREED;
        return null;
    }

    /// Evaluates a blinded element for a client.
    private Key evaluate(VoprfElement element) throws InvalidKeyException {
        var point = decode(element, "The blinded element");
        var evaluated = new VoprfElement(PointMultiplication.multiply(scalar, point).encode());
        var publicKey = new VoprfElement(PointMultiplication.multiplyBase(scalar).encode());
        var proof = EqualityProof.prove(scalar, publicKey, element, point, evaluated, random);
        return new VoprfEvaluation(evaluated, proof);
    }

    /// Computes the secret of an input a client presents.
    private Key derive(VoprfInput presented) {
        input = presented.value();
        secret = secret(input, PointMultiplication.multiply(scalar, HashToPoint.map(Sha512.hash(input))));
        phase = Phase.AGREED;
        return null;
    }

    /// {@return the secret of an input whose point, times the server's key, is `point`}
    private static byte[] secret(byte[] input, Point point) {
        return Sha512.hash(input, point.encode());
    }

    /// {@return the point of an element from the peer, which must generate the prime-order subgroup}
    private static Point decode(VoprfElement element, String name) throws InvalidKeyException {
        return Point.decode(element.encoded(), 0)
                .filter(Point::isGenerator)
                .orElseThrow(() -> new InvalidKeyException(name + " is not in the prime-order subgroup"));
    }

    @Override
    protected byte[] engineGenerateSecret() {
        if (phase != Phase.AGREED) {
            throw new IllegalStateException("The secret is not ready");
        }
        var out = secret;
        secret = null;
        if (client) {
            // A second token under the same blinding key could be linked to this one
            forget();
        } else {
            clear();
            phase = Phase.READY;
        }
        return out;
    }

    @Override
    protected int engineGenerateSecret(byte[] target, int offset) throws ShortBufferException {
        Objects.checkFromToIndex(offset, target.length, target.length);
        if (phase == Phase.AGREED && target.length - offset < VoprfKeyAgreement.SECRET_BYTES) {
            throw new ShortBufferException("The secret is " + VoprfKeyAgreement.SECRET_BYTES + " bytes");
        }
        var out = engineGenerateSecret();
        System.arraycopy(out, 0, target, offset, out.length);
        erase(out);
        return VoprfKeyAgreement.SECRET_BYTES;
    }

    @Override
    protected SecretKey engineGenerateSecret(String algorithm) {
        var out = engineGenerateSecret();
        try {
            return new SecretKeySpec(out, algorithm);
        } finally {
            erase(out);
        }
    }

    /// Forgets everything, the private key included.
    private void forget() {
        clear();
        erase(scalar);
        scalar = null;
        phase = Phase.SPENT;
    }

    /// Forgets everything but the private key.
    private void clear() {
        erase(input);
        erase(secret);
        input = null;
        secret = null;
        blinded = null;
        blindedPoint = null;
        evaluation = null;
    }

    /// Overwrites an array, if there is one, with zeros.
    private static void erase(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
