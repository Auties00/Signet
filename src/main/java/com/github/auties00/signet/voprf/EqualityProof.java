package com.github.auties00.signet.voprf;

import com.github.auties00.signet.VoprfElement;
import com.github.auties00.signet.VoprfProof;
import com.github.auties00.signet.curve.Point;
import com.github.auties00.signet.curve.PointMultiplication;
import com.github.auties00.signet.curve.Scalars;
import com.github.auties00.signet.curve.Sha512;

import java.security.SecureRandom;
import java.util.Arrays;

/// The proof that `K = kB` and `E = kP` have the same `k`, for the base point `B` and a blinded element `P`.
///
/// With a random `r`, the proof is `c = SHA-512(B || K || P || E || rB || rP) mod L` and `s = r - c k mod L`.
///
/// @spec https://github.com/facebookresearch/acs Anonymous Credential Service (ACS)
final class EqualityProof {
    /// The encoding of the base point.
    private static final byte[] BASE = Point.base().encode();

    /// The bytes of randomness in a nonce.
    private static final int RANDOM_BYTES = 32;

    private EqualityProof() {

    }

    /// Proves that `evaluated` is `blinded` multiplied by the private key of `publicKey`.
    static VoprfProof prove(byte[] privateKey, VoprfElement publicKey, VoprfElement blinded, Point blindedPoint,
                            VoprfElement evaluated, SecureRandom random) {
        // The nonce also depends on the key and the element, so that a weak source of randomness does not repeat it
        var fresh = new byte[RANDOM_BYTES];
        random.nextBytes(fresh);
        var nonce = Scalars.reduceAndErase(Sha512.hash(fresh, privateKey, blinded.encoded()));
        Arrays.fill(fresh, (byte) 0);
        try {
            var challenge = challenge(publicKey, blinded, evaluated,
                    PointMultiplication.multiplyBase(nonce),
                    PointMultiplication.multiply(nonce, blindedPoint));
            var response = Scalars.multiplyAdd(Scalars.negate(challenge), privateKey, nonce);
            return new VoprfProof(challenge, response);
        } finally {
            Arrays.fill(nonce, (byte) 0);
        }
    }

    /// {@return whether the proof is valid for the three elements, whose points the caller decoded}
    static boolean isValid(VoprfProof proof, VoprfElement publicKey, Point publicPoint, VoprfElement blinded,
                           Point blindedPoint, VoprfElement evaluated, Point evaluatedPoint) {
        var challenge = proof.challenge();
        var response = proof.response();
        if (!Scalars.isCanonical(challenge, 0) || !Scalars.isCanonical(response, 0)) {
            return false;
        }
        // rB = sB + cK and rP = sP + cE
        var expected = challenge(publicKey, blinded, evaluated,
                PointMultiplication.multiplyPublic(challenge, publicPoint, response),
                PointMultiplication.multiplyPublic(challenge, evaluatedPoint, response, blindedPoint));
        return Arrays.equals(expected, challenge);
    }

    /// {@return the scalar `c`}
    private static byte[] challenge(VoprfElement publicKey, VoprfElement blinded, VoprfElement evaluated,
                                    Point baseCommitment, Point blindedCommitment) {
        return Scalars.reduce(Sha512.hash(BASE, publicKey.encoded(), blinded.encoded(), evaluated.encoded(),
                baseCommitment.encode(), blindedCommitment.encode()));
    }
}
