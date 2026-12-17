package com.github.auties00.signet;

import com.github.auties00.signet.curve.HashToPoint;
import com.github.auties00.signet.curve.Point;
import com.github.auties00.signet.curve.PointMultiplication;
import com.github.auties00.signet.curve.Scalars;
import com.github.auties00.signet.curve.Sha512;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.XECPublicKey;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the verifiable random function against signatures and outputs of Signal's Java library.
@DisplayName("XVEdDSA")
class XVEdDSATest {
    private static final byte[] MESSAGE = "message".getBytes();

    private KeyPair keys;

    private VrfSignature engine;

    @BeforeEach
    void create() throws Exception {
        keys = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        engine = (VrfSignature) Signature.getInstance(Signet.XVEDDSA, Signet.provider());
    }

    private VrfProof sign(byte[] message, SecureRandom random) throws Exception {
        engine.initSign(keys.getPrivate(), random);
        engine.update(message);
        return engine.signVrf();
    }

    @Test
    @DisplayName("gives the verifier the output the signer got")
    void roundTrip() throws Exception {
        for (var length = 0; length < 300; length += 13) {
            create();
            var message = new byte[length];
            new SecureRandom().nextBytes(message);
            var proof = sign(message, null);
            assertEquals(96, proof.signature().length);
            assertEquals(32, proof.output().length);
            engine.initVerify(keys.getPublic());
            engine.update(message);
            assertArrayEquals(proof.output(), engine.verifyVrf(proof.signature()).orElseThrow());
        }
    }

    @Test
    @DisplayName("gives the outputs of Signal's library for its signatures")
    void knownSignatures() throws Exception {
        for (var row : Vectors.read("xveddsa.tsv")) {
            engine.initVerify(X25519Keys.publicKey(row[0]));
            engine.update(row[1]);
            assertArrayEquals(row[3], engine.verifyVrf(row[2]).orElseThrow());
        }
    }

    @Test
    @DisplayName("gives one output for a key and a message, whatever the randomness")
    void uniqueOutput() throws Exception {
        var first = sign(MESSAGE, null);
        var second = sign(MESSAGE, null);
        assertArrayEquals(first.output(), second.output());
        assertNotEquals(first, second);
        assertFalse(Arrays.equals(first.output(), sign("other".getBytes(), null).output()));
    }

    /// Computes `R = sB - hA`, the only public trace of the nonce.
    private byte[] commitment(VrfProof proof) throws Exception {
        var signature = proof.signature();
        var publicKey = Point.montgomeryToEdwards(X25519Keys.toBytes((XECPublicKey) keys.getPublic()));
        return PointMultiplication.multiplyPublic(Arrays.copyOfRange(signature, 32, 64),
                Point.decode(publicKey, 0).orElseThrow().negate(), Arrays.copyOfRange(signature, 64, 96)).encode();
    }

    // The response is r + h a, so an r that repeats, or that anyone can compute, gives the private key away
    @Test
    @DisplayName("derives the nonce from the key, the message and the randomness")
    void nonces() throws Exception {
        var zeros = new FixedRandom(0);
        var proof = sign(MESSAGE, zeros);
        assertEquals(proof, sign(MESSAGE, zeros));
        var first = commitment(proof);
        assertFalse(Arrays.equals(first, commitment(sign("other".getBytes(), zeros))));
        assertFalse(Arrays.equals(first, commitment(sign(MESSAGE, new FixedRandom(1)))));
        assertFalse(Arrays.equals(commitment(sign(MESSAGE, null)), commitment(sign(MESSAGE, null))));
        create();
        assertFalse(Arrays.equals(first, commitment(sign(MESSAGE, zeros))));
    }

    /// The public key and the message point reach the nonce too, and change with the key, so the test above passes
    /// without the private scalar in it. This one computes the nonce an observer would.
    @Test
    @DisplayName("keeps the private scalar in the nonce")
    void nonceIsSecret() throws Exception {
        var signature = sign(MESSAGE, new FixedRandom(0)).signature();
        var label = "\3\36VEdDSA_25519_SHA512_Elligator2\0\1".getBytes(StandardCharsets.ISO_8859_1);
        var base = Point.base().encode();
        var publicKey = Point.montgomeryToEdwards(X25519Keys.toBytes((XECPublicKey) keys.getPublic()));
        var messagePoint = HashToPoint.map(Sha512.hash(base, label, new byte[]{'1'}, publicKey, MESSAGE)).encode();
        var outputPoint = Arrays.copyOf(signature, 32);
        for (var scalar : new byte[][]{new byte[0], new byte[32]}) {
            var guess = Scalars.reduce(Sha512.hash(base, label, new byte[]{'2'}, new byte[32], new byte[29], scalar,
                    new byte[96], label, new byte[]{'2'}, publicKey, messagePoint, outputPoint, MESSAGE));
            assertFalse(Arrays.equals(PointMultiplication.multiplyBase(guess).encode(),
                    commitment(new VrfProof(signature, new byte[0]))));
        }
    }

    @Test
    @DisplayName("refuses a scalar with the order of the subgroup added")
    void malleated() throws Exception {
        var signature = sign(MESSAGE, null).signature();
        engine.initVerify(keys.getPublic());
        for (var offset : new int[]{32, 64}) {
            var changed = signature.clone();
            Scalar.addOrder(changed, offset);
            engine.update(MESSAGE);
            assertTrue(engine.verifyVrf(changed).isEmpty());
        }
    }

    @Test
    @DisplayName("keeps its key when it is initialized with one it refuses")
    void failedInitialization() throws Exception {
        var ed25519 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        engine.initSign(keys.getPrivate());
        assertThrows(InvalidKeyException.class, () -> engine.initSign(ed25519.getPrivate()));
        assertThrows(InvalidKeyException.class, () -> engine.initVerify(ed25519.getPublic()));
        engine.update(MESSAGE);
        var signature = engine.sign();
        engine.initVerify(keys.getPublic());
        assertThrows(InvalidKeyException.class, () -> engine.initVerify(ed25519.getPublic()));
        engine.update(MESSAGE);
        assertTrue(engine.verify(signature));
    }

    @Test
    @DisplayName("refuses a signature with any bit changed")
    void changedSignature() throws Exception {
        var signature = sign(MESSAGE, null).signature();
        engine.initVerify(keys.getPublic());
        for (var bit = 0; bit < signature.length * 8; bit++) {
            var changed = signature.clone();
            changed[bit / 8] ^= (byte) (1 << bit % 8);
            engine.update(MESSAGE);
            assertTrue(engine.verifyVrf(changed).isEmpty(), "bit " + bit);
        }
    }

    @Test
    @DisplayName("refuses another message, another key and another length")
    void changedInputs() throws Exception {
        var signature = sign(MESSAGE, null).signature();
        engine.initVerify(keys.getPublic());
        engine.update("Message".getBytes());
        assertTrue(engine.verifyVrf(signature).isEmpty());
        engine.update(MESSAGE);
        assertTrue(engine.verifyVrf(Arrays.copyOf(signature, 95)).isEmpty());
        engine.update(MESSAGE);
        assertTrue(engine.verifyVrf(new byte[96]).isEmpty());
        engine.initVerify(KeyPairGenerator.getInstance("X25519").generateKeyPair().getPublic());
        engine.update(MESSAGE);
        assertTrue(engine.verifyVrf(signature).isEmpty());
    }

    @Test
    @DisplayName("works as a plain signature, and each call ends the message")
    void plainSignature() throws Exception {
        engine.initSign(keys.getPrivate());
        engine.update(MESSAGE);
        var signature = engine.sign();
        engine.initVerify(keys.getPublic());
        engine.update(MESSAGE);
        assertTrue(engine.verify(signature));
        assertTrue(engine.verifyVrf(signature).isEmpty(), "the second call is about the empty message");
        engine.update(MESSAGE);
        assertTrue(engine.verifyVrf(signature).isPresent());
    }

    @Test
    @DisplayName("refuses to work before it is initialized, or for the other purpose")
    void states() throws Exception {
        assertThrows(SignatureException.class, () -> engine.signVrf());
        assertThrows(SignatureException.class, () -> engine.verifyVrf(new byte[96]));
        engine.initSign(keys.getPrivate());
        assertThrows(SignatureException.class, () -> engine.verifyVrf(new byte[96]));
        engine.initVerify(keys.getPublic());
        assertThrows(SignatureException.class, () -> engine.signVrf());
    }

    @Test
    @DisplayName("refuses a public key of small order")
    void smallOrder() {
        assertThrows(InvalidKeyException.class, () -> engine.initVerify(X25519Keys.publicKey(new byte[32])));
        var one = new byte[32];
        one[0] = 1;
        assertThrows(InvalidKeyException.class, () -> engine.initVerify(X25519Keys.publicKey(one)));
    }
}
