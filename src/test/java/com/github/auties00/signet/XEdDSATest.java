package com.github.auties00.signet;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.XECPublicKey;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.NamedParameterSpec;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks XEdDSA against the JDK's Ed25519, which verifies the same signatures once the key is converted, and against
/// signatures of Signal's Java library.
@DisplayName("XEdDSA")
class XEdDSATest {
    private static final BigInteger P = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));

    private static final byte[] MESSAGE = "message".getBytes();

    private KeyPair keys;

    @BeforeEach
    void generateKeys() throws Exception {
        keys = KeyPairGenerator.getInstance("X25519").generateKeyPair();
    }

    private static byte[] sign(PrivateKey key, byte[] message, SecureRandom random) throws Exception {
        var signer = Signature.getInstance(Signet.XEDDSA, Signet.provider());
        signer.initSign(key, random);
        signer.update(message);
        return signer.sign();
    }

    private static boolean verify(PublicKey key, byte[] message, byte[] signature) throws Exception {
        var verifier = Signature.getInstance(Signet.XEDDSA, Signet.provider());
        verifier.initVerify(key);
        verifier.update(message);
        return verifier.verify(signature);
    }

    /// Verifies with the JDK alone, as the birational map of the specification allows.
    private static boolean verifyWithEd25519(XECPublicKey key, byte[] message, byte[] signature) throws Exception {
        var u = key.getU();
        var y = u.subtract(BigInteger.ONE).multiply(u.add(BigInteger.ONE).modInverse(P)).mod(P);
        var point = new EdECPoint(signature[63] < 0, y);
        var verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(KeyFactory.getInstance("Ed25519")
                .generatePublic(new EdECPublicKeySpec(NamedParameterSpec.ED25519, point)));
        verifier.update(message);
        var unsigned = signature.clone();
        unsigned[63] &= 0x7F;
        return verifier.verify(unsigned);
    }

    @Test
    @DisplayName("signs what it and the JDK's Ed25519 verify")
    void roundTrip() throws Exception {
        var random = new SecureRandom();
        for (var length = 0; length < 300; length += 7) {
            generateKeys();
            var message = new byte[length];
            random.nextBytes(message);
            var signature = sign(keys.getPrivate(), message, null);
            assertEquals(64, signature.length);
            assertTrue(verify(keys.getPublic(), message, signature));
            assertTrue(verifyWithEd25519((XECPublicKey) keys.getPublic(), message, signature));
        }
    }

    @Test
    @DisplayName("verifies the signatures of Signal's library, with either sign")
    void knownSignatures() throws Exception {
        var signs = new boolean[2];
        for (var row : Vectors.read("xeddsa.tsv")) {
            var publicKey = X25519Keys.publicKey(row[1]);
            signs[row[3][63] < 0 ? 1 : 0] = true;
            assertTrue(verify(publicKey, row[2], row[3]));
            assertTrue(verifyWithEd25519(publicKey, row[2], row[3]));
            var own = sign(X25519Keys.privateKey(row[0]), row[2], null);
            assertTrue(verify(publicKey, row[2], own));
        }
        assertArrayEquals(new boolean[]{true, true}, signs);
    }

    @Test
    @DisplayName("refuses a signature with any bit changed")
    void changedSignature() throws Exception {
        var signature = sign(keys.getPrivate(), MESSAGE, null);
        for (var bit = 0; bit < signature.length * 8; bit++) {
            var changed = signature.clone();
            changed[bit / 8] ^= (byte) (1 << bit % 8);
            assertFalse(verify(keys.getPublic(), MESSAGE, changed), "bit " + bit);
        }
    }

    @Test
    @DisplayName("refuses another message, another key and another length")
    void changedInputs() throws Exception {
        var signature = sign(keys.getPrivate(), MESSAGE, null);
        assertFalse(verify(keys.getPublic(), "Message".getBytes(), signature));
        assertFalse(verify(KeyPairGenerator.getInstance("X25519").generateKeyPair().getPublic(), MESSAGE, signature));
        assertFalse(verify(keys.getPublic(), MESSAGE, Arrays.copyOf(signature, 63)));
        assertFalse(verify(keys.getPublic(), MESSAGE, Arrays.copyOf(signature, 65)));
        assertFalse(verify(keys.getPublic(), MESSAGE, new byte[0]));
    }

    @Test
    @DisplayName("refuses a response with the order of the subgroup added")
    void malleated() throws Exception {
        var signature = sign(keys.getPrivate(), MESSAGE, null);
        Scalar.addOrder(signature, 32);
        assertFalse(verify(keys.getPublic(), MESSAGE, signature));
    }

    @Test
    @DisplayName("never shares a commitment between messages or keys, not even with a broken source of randomness")
    void nonces() throws Exception {
        var zeros = new FixedRandom(0);
        var first = sign(keys.getPrivate(), MESSAGE, zeros);
        assertArrayEquals(first, sign(keys.getPrivate(), MESSAGE, zeros));
        assertCommitmentsDiffer(first, sign(keys.getPrivate(), "other".getBytes(), zeros));
        assertCommitmentsDiffer(first, sign(keys.getPrivate(), MESSAGE, new FixedRandom(1)));
        generateKeys();
        assertCommitmentsDiffer(first, sign(keys.getPrivate(), MESSAGE, zeros));
        assertCommitmentsDiffer(sign(keys.getPrivate(), MESSAGE, null), sign(keys.getPrivate(), MESSAGE, null));
    }

    private static void assertCommitmentsDiffer(byte[] first, byte[] second) {
        assertFalse(Arrays.equals(first, 0, 32, second, 0, 32));
    }

    @Test
    @DisplayName("starts a new message after each signature, and after a verification that fails")
    void reuse() throws Exception {
        var engine = Signature.getInstance(Signet.XEDDSA, Signet.provider());
        engine.initSign(keys.getPrivate());
        engine.update(MESSAGE);
        var signature = engine.sign();
        engine.update(MESSAGE[0]);
        engine.update(MESSAGE, 1, MESSAGE.length - 1);
        var again = engine.sign();

        engine.initVerify(keys.getPublic());
        engine.update(MESSAGE);
        assertTrue(engine.verify(signature));
        engine.update(MESSAGE);
        assertFalse(engine.verify(new byte[64]));
        engine.update(MESSAGE);
        assertFalse(engine.verify(new byte[3]));
        engine.update(MESSAGE);
        assertTrue(engine.verify(again));
    }

    @Test
    @DisplayName("refuses keys of other algorithms and points that are not on the curve")
    void invalidKeys() throws Exception {
        var signature = Signature.getInstance(Signet.XEDDSA, Signet.provider());
        var ed25519 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var x448 = KeyPairGenerator.getInstance("X448").generateKeyPair();
        for (var pair : new KeyPair[]{ed25519, x448}) {
            assertThrows(InvalidKeyException.class, () -> signature.initSign(pair.getPrivate()));
            assertThrows(InvalidKeyException.class, () -> signature.initVerify(pair.getPublic()));
        }
        var notOnCurve = new byte[32];
        notOnCurve[0] = 2;
        assertThrows(InvalidKeyException.class, () -> signature.initVerify(X25519Keys.publicKey(notOnCurve)));
        assertThrows(SignatureException.class, () -> signature.update(MESSAGE));
    }

    @Test
    @DisplayName("signs with a private key that is not clamped as with its clamped form")
    void unclamped() throws Exception {
        var raw = new byte[32];
        Arrays.fill(raw, (byte) 0x37);
        var privateKey = X25519Keys.privateKey(raw);
        assertTrue(verify(X25519Keys.publicKeyOf(privateKey), MESSAGE, sign(privateKey, MESSAGE, null)));
    }

    @Test
    @DisplayName("keeps its key when it is initialized with one it refuses")
    void failedInitialization() throws Exception {
        var engine = Signature.getInstance(Signet.XEDDSA, Signet.provider());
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
    @DisplayName("forgets the message when the source of randomness fails, and the source with the next key")
    void failedRandomness() throws Exception {
        var engine = Signature.getInstance(Signet.XEDDSA, Signet.provider());
        engine.initSign(keys.getPrivate(), new BrokenRandom());
        engine.update("pay 1".getBytes());
        assertThrows(IllegalStateException.class, engine::sign);
        engine.initSign(keys.getPrivate(), new FixedRandom(0));
        engine.update("00".getBytes());
        assertTrue(verify(keys.getPublic(), "00".getBytes(), engine.sign()));
        engine.initSign(keys.getPrivate(), new BrokenRandom());
        engine.initSign(keys.getPrivate());
        assertEquals(64, engine.sign().length);
    }

    @Test
    @DisplayName("refuses a public key of small order, under which anyone can sign")
    void smallOrder() throws Exception {
        var engine = Signature.getInstance(Signet.XEDDSA, Signet.provider());
        assertThrows(InvalidKeyException.class, () -> engine.initVerify(X25519Keys.publicKey(new byte[32])));
    }
}
