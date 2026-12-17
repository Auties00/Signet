package com.github.auties00.signet;

import com.github.auties00.signet.curve.Point;
import com.github.auties00.signet.curve.PointMultiplication;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import javax.crypto.KeyAgreement;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.DestroyFailedException;
import java.io.ByteArrayOutputStream;
import java.io.NotSerializableException;
import java.io.ObjectOutputStream;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs the client against the server, and both against known answers of other implementations.
@DisplayName("VoprfKeyAgreement")
class VoprfKeyAgreementTest {
    private static final VoprfInput TOKEN = new VoprfInput("token".getBytes());

    private static KeyPair generate() throws Exception {
        return KeyPairGenerator.getInstance(Signet.ACS_VOPRF, Signet.provider()).generateKeyPair();
    }

    private static KeyAgreement agreement(KeyPair keys) throws Exception {
        var agreement = VoprfKeyAgreement.newInstance();
        agreement.init(keys.getPrivate());
        return agreement;
    }

    private static VoprfEvaluation evaluate(KeyPair server, VoprfElement blinded) throws Exception {
        return (VoprfEvaluation) agreement(server).doPhase(blinded, false);
    }

    @Test
    @DisplayName("gives the client the secret the server derives from the token")
    void roundTrip() throws Exception {
        var server = generate();
        for (var i = 0; i < 20; i++) {
            var value = new byte[i * 5];
            new SecureRandom().nextBytes(value);
            var token = new VoprfInput(value);
            var client = agreement(generate());
            var blinded = (VoprfElement) client.doPhase(token, false);
            assertNull(client.doPhase(evaluate(server, blinded), false));
            assertNull(client.doPhase(server.getPublic(), true));
            var issuer = agreement(server);
            assertNull(issuer.doPhase(token, true));
            var secret = client.generateSecret();
            assertEquals(VoprfKeyAgreement.SECRET_BYTES, secret.length);
            assertArrayEquals(issuer.generateSecret(), secret);
        }
    }

    @Test
    @DisplayName("computes the elements, proofs and secrets of other implementations")
    void knownAnswers() throws Exception {
        for (var row : Vectors.read("acs-voprf.tsv")) {
            var token = new VoprfInput(row[0]);
            var client = VoprfKeyAgreement.newInstance();
            client.init(VoprfPrivateKey.of(row[2]));
            assertEquals(new VoprfElement(row[5]), client.doPhase(token, false));
            var evaluated = new VoprfElement(row[6]);
            client.doPhase(new VoprfEvaluation(evaluated, new VoprfProof(row[7], row[8])), false);
            client.doPhase(new VoprfElement(row[4]), true);
            assertArrayEquals(row[9], client.generateSecret());

            var serverKey = VoprfPrivateKey.of(row[3]);
            assertEquals(new VoprfElement(row[4]), serverKey.publicKey());
            var server = VoprfKeyAgreement.newInstance();
            server.init(serverKey);
            assertEquals(evaluated, ((VoprfEvaluation) server.doPhase(new VoprfElement(row[5]), false)).element());
            server.doPhase(token, true);
            assertArrayEquals(row[9], server.generateSecret());
        }
    }

    @Test
    @DisplayName("works through the provider too, except on the Oracle JDK, which refuses it")
    void provider() throws Exception {
        if (System.getProperty("java.runtime.name").startsWith("Java(TM)")) {
            assertThrows(SecurityException.class,
                    () -> KeyAgreement.getInstance(Signet.ACS_VOPRF, Signet.provider()));
            return;
        }
        var server = generate();
        var client = KeyAgreement.getInstance(Signet.ACS_VOPRF, Signet.provider());
        client.init(generate().getPrivate());
        var blinded = (VoprfElement) client.doPhase(TOKEN, false);
        client.doPhase(evaluate(server, blinded), false);
        client.doPhase(server.getPublic(), true);
        assertEquals("HmacSHA512", client.generateSecret("HmacSHA512").getAlgorithm());
    }

    @Nested
    @DisplayName("as a client")
    class Client {
        @Test
        @DisplayName("refuses a proof for another key, another element or another evaluation")
        void invalidProof() throws Exception {
            var server = generate();
            var blindingKey = generate();
            var blinded = (VoprfElement) agreement(blindingKey).doPhase(TOKEN, false);
            var valid = evaluate(server, blinded);
            var unrelated = evaluate(server, (VoprfElement) agreement(generate()).doPhase(TOKEN, false));
            var proof = valid.proof().orElseThrow();
            var changed = proof.response();
            changed[0] ^= 1;
            for (var evaluation : new VoprfEvaluation[]{
                    unrelated,
                    new VoprfEvaluation(unrelated.element(), proof),
                    new VoprfEvaluation(valid.element(), unrelated.proof()),
                    new VoprfEvaluation(valid.element(), new VoprfProof(proof.challenge(), changed)),
                    evaluate(generate(), blinded)}) {
                var client = agreement(blindingKey);
                client.doPhase(TOKEN, false);
                client.doPhase(evaluation, false);
                assertThrows(InvalidKeyException.class, () -> client.doPhase(server.getPublic(), true));
                assertThrows(IllegalStateException.class, client::generateSecret);
            }
            var client = agreement(blindingKey);
            client.doPhase(TOKEN, false);
            client.doPhase(valid, false);
            assertThrows(InvalidKeyException.class, () -> client.doPhase(generate().getPublic(), true));
            client.doPhase(server.getPublic(), true);
            assertEquals(64, client.generateSecret().length);
        }

        @Test
        @DisplayName("requires a proof unless it is told otherwise, and then still checks one")
        void policy() throws Exception {
            var server = generate();
            var strict = agreement(generate());
            var evaluated = evaluate(server, (VoprfElement) strict.doPhase(TOKEN, false));
            var unproven = new VoprfEvaluation(evaluated.element(), Optional.empty());
            assertThrows(InvalidKeyException.class, () -> strict.doPhase(unproven, false));

            var lenient = VoprfKeyAgreement.newInstance();
            lenient.init(generate().getPrivate(), VoprfProofPolicy.OPTIONAL);
            var blinded = (VoprfElement) lenient.doPhase(TOKEN, false);
            lenient.doPhase(new VoprfEvaluation(evaluate(server, blinded).element(), Optional.empty()), false);
            lenient.doPhase(server.getPublic(), true);
            var issuer = agreement(server);
            issuer.doPhase(TOKEN, true);
            assertArrayEquals(issuer.generateSecret(), lenient.generateSecret());

            lenient.init(generate().getPrivate(), VoprfProofPolicy.OPTIONAL);
            blinded = (VoprfElement) lenient.doPhase(TOKEN, false);
            lenient.doPhase(evaluate(generate(), blinded), false);
            assertThrows(InvalidKeyException.class, () -> lenient.doPhase(server.getPublic(), true));
        }

        @Test
        @DisplayName("uses a blinding key once")
        void blindingKeyOnce() throws Exception {
            var server = generate();
            var client = agreement(generate());
            client.doPhase(evaluate(server, (VoprfElement) client.doPhase(TOKEN, false)), false);
            client.doPhase(server.getPublic(), true);
            client.generateSecret();
            assertThrows(IllegalStateException.class, () -> client.doPhase(TOKEN, false));
            assertThrows(IllegalStateException.class, client::generateSecret);
            client.init(generate().getPrivate());
            assertInstanceOf(VoprfElement.class, client.doPhase(TOKEN, false));
        }

        @Test
        @DisplayName("refuses phases out of order")
        void order() throws Exception {
            var server = generate();
            var fresh = VoprfKeyAgreement.newInstance();
            assertThrows(IllegalStateException.class, () -> fresh.doPhase(TOKEN, false));
            var client = agreement(generate());
            assertThrows(IllegalStateException.class, client::generateSecret);
            var blinded = (VoprfElement) client.doPhase(TOKEN, false);
            var evaluation = evaluate(server, blinded);
            assertThrows(InvalidKeyException.class, () -> client.doPhase(TOKEN, false));
            assertThrows(IllegalStateException.class, () -> client.doPhase(evaluation, true));
            client.doPhase(evaluation, false);
            assertThrows(IllegalStateException.class, () -> client.doPhase(server.getPublic(), false));
            assertThrows(InvalidKeyException.class, () -> client.doPhase(evaluation, true));
            client.doPhase(server.getPublic(), true);
            assertThrows(IllegalStateException.class, () -> client.doPhase(server.getPublic(), true));
            assertThrows(ShortBufferException.class, () -> client.generateSecret(new byte[70], 7));
            assertEquals(64, client.generateSecret(new byte[70], 6));
        }

        @Test
        @DisplayName("refuses an evaluation or a public key with a component outside the subgroup")
        void subgroup() throws Exception {
            var server = generate();
            for (var which = 0; which < 2; which++) {
                var client = VoprfKeyAgreement.newInstance();
                client.init(generate().getPrivate(), VoprfProofPolicy.OPTIONAL);
                var evaluated = evaluate(server, (VoprfElement) client.doPhase(TOKEN, false)).element();
                var publicKey = (VoprfElement) server.getPublic();
                client.doPhase(new VoprfEvaluation(which == 0 ? shift(evaluated) : evaluated, Optional.empty()), false);
                var last = which == 0 ? publicKey : shift(publicKey);
                assertThrows(InvalidKeyException.class, () -> client.doPhase(last, true));
            }
        }

        /// Adds a point of order 8.
        private static VoprfElement shift(VoprfElement element) {
            var small = Point.decode(HexFormat.of()
                    .parseHex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), 0).orElseThrow();
            return new VoprfElement(Point.decode(element.encoded(), 0).orElseThrow().add(small).encode());
        }

        @Test
        @DisplayName("refuses a proof with the order of the subgroup added to a scalar")
        void malleatedProof() throws Exception {
            var server = generate();
            for (var which = 0; which < 2; which++) {
                var client = agreement(generate());
                var evaluation = evaluate(server, (VoprfElement) client.doPhase(TOKEN, false));
                var challenge = evaluation.proof().orElseThrow().challenge();
                var response = evaluation.proof().orElseThrow().response();
                Scalar.addOrder(which == 0 ? challenge : response, 0);
                client.doPhase(new VoprfEvaluation(evaluation.element(), new VoprfProof(challenge, response)), false);
                assertThrows(InvalidKeyException.class, () -> client.doPhase(server.getPublic(), true));
            }
        }

        // A key that is half erased, or zero, would send a token that is not blinded
        @Test
        @DisplayName("never uses a key that is being destroyed")
        void concurrentDestroy() throws Exception {
            var expected = new HashSet<Key>();
            var server = VoprfKeyAgreement.newInstance();
            for (var i = 0; i < 3000; i++) {
                var keys = generate();
                expected.clear();
                expected.add(agreement(keys).doPhase(TOKEN, false));
                var destroyer = Thread.ofPlatform().start(() -> {
                    try {
                        keys.getPrivate().destroy();
                    } catch (DestroyFailedException exception) {
                        throw new AssertionError(exception);
                    }
                });
                try {
                    server.init(keys.getPrivate());
                    assertTrue(expected.contains(server.doPhase(TOKEN, false)));
                } catch (InvalidKeyException _) {
                    // Destroyed first
                }
                destroyer.join();
            }
        }

        @Test
        @DisplayName("keeps the secret when there is no room for it, and forgets the key when it is refused parameters")
        void failures() throws Exception {
            var server = agreement(generate());
            server.doPhase(TOKEN, true);
            assertThrows(IndexOutOfBoundsException.class, () -> server.generateSecret(new byte[64], -1));
            assertEquals(64, server.generateSecret(new byte[64], 0));
            assertThrows(InvalidAlgorithmParameterException.class,
                    () -> server.init(generate().getPrivate(), new ECGenParameterSpec("secp256r1")));
            assertThrows(IllegalStateException.class, () -> server.doPhase(TOKEN, true));
        }

        @Test
        @DisplayName("blinds a token differently each time")
        void unlinkable() throws Exception {
            assertNotEquals(agreement(generate()).doPhase(TOKEN, false), agreement(generate()).doPhase(TOKEN, false));
        }
    }

    @Nested
    @DisplayName("as a server")
    class Server {
        @Test
        @DisplayName("evaluates any number of elements, and derives any number of secrets")
        void reuse() throws Exception {
            var server = agreement(generate());
            var blinded = (VoprfElement) agreement(generate()).doPhase(TOKEN, false);
            var first = (VoprfEvaluation) server.doPhase(blinded, false);
            var second = (VoprfEvaluation) server.doPhase(blinded, false);
            assertEquals(first.element(), second.element());
            assertNotEquals(first.proof(), second.proof());
            server.doPhase(TOKEN, true);
            var secret = server.generateSecret();
            server.doPhase(TOKEN, true);
            assertArrayEquals(secret, server.generateSecret());
            assertThrows(IllegalStateException.class, () -> server.doPhase(blinded, true));
        }

        // The response is r - c k, so an r that repeats gives the private key away
        @Test
        @DisplayName("derives the nonce of a proof from its key, the element and the randomness")
        void nonces() throws Exception {
            var keys = generate();
            var first = (VoprfElement) agreement(generate()).doPhase(TOKEN, false);
            var second = (VoprfElement) agreement(generate()).doPhase(TOKEN, false);
            var commitments = new HashSet<String>();
            commitments.add(commitment(keys, first, new FixedRandom(0)));
            assertFalse(commitments.add(commitment(keys, first, new FixedRandom(0))));
            assertTrue(commitments.add(commitment(keys, first, new FixedRandom(1))));
            assertTrue(commitments.add(commitment(keys, second, new FixedRandom(0))));
            assertTrue(commitments.add(commitment(generate(), first, new FixedRandom(0))));
        }

        /// Computes `rB = sB + cK`, the public trace of the nonce.
        private static String commitment(KeyPair keys, VoprfElement blinded, SecureRandom random) throws Exception {
            var server = VoprfKeyAgreement.newInstance();
            server.init(keys.getPrivate(), random);
            var proof = ((VoprfEvaluation) server.doPhase(blinded, false)).proof().orElseThrow();
            var publicPoint = Point.decode(keys.getPublic().getEncoded(), 0).orElseThrow();
            return HexFormat.of().formatHex(PointMultiplication
                    .multiplyPublic(proof.challenge(), publicPoint, proof.response())
                    .encode());
        }

        @Test
        @DisplayName("refuses elements outside the prime-order subgroup, which would leak bits of its key")
        void invalidElements() throws Exception {
            var server = agreement(generate());
            for (var hex : new String[]{
                    // The identity, a point of order 8, no point at all, and a value above p
                    "01" + "00".repeat(31),
                    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
                    "02" + "00".repeat(31),
                    "ee" + "ff".repeat(30) + "7f"}) {
                var element = new VoprfElement(HexFormat.of().parseHex(hex));
                assertThrows(InvalidKeyException.class, () -> server.doPhase(element, false));
            }
        }
    }

    @Test
    @DisplayName("refuses other keys and parameters")
    void invalidArguments() throws Exception {
        var agreement = VoprfKeyAgreement.newInstance();
        var x25519 = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        assertThrows(InvalidKeyException.class, () -> agreement.init(x25519.getPrivate()));
        var keys = generate();
        assertThrows(InvalidAlgorithmParameterException.class,
                () -> agreement.init(keys.getPrivate(), new ECGenParameterSpec("secp256r1")));
        agreement.init(keys.getPrivate());
        assertThrows(InvalidKeyException.class, () -> agreement.doPhase(new SecretKeySpec(new byte[1], "X"), false));
        keys.getPrivate().destroy();
        assertThrows(InvalidKeyException.class, () -> agreement.init(keys.getPrivate()));
        assertThrows(IllegalStateException.class, () -> ((VoprfPrivateKey) keys.getPrivate()).publicKey());
        var generator = KeyPairGenerator.getInstance(Signet.ACS_VOPRF, Signet.provider());
        assertThrows(InvalidParameterException.class, () -> generator.initialize(256));
    }

    @Test
    @DisplayName("refuses scalars of zero and of the order and more")
    void invalidScalars() {
        assertThrows(IllegalArgumentException.class, () -> VoprfPrivateKey.of(new byte[32]));
        assertThrows(IllegalArgumentException.class, () -> VoprfPrivateKey.of(new byte[31]));
        var order = HexFormat.of().parseHex("edd3f55c1a631258d69cf7a2def9de14" + "00".repeat(15) + "10");
        assertThrows(IllegalArgumentException.class, () -> VoprfPrivateKey.of(order));
        order[0]--;
        assertArrayEquals(order, VoprfPrivateKey.of(order).getEncoded());
    }

    @Test
    @DisplayName("refuses to generate a key from zeros, and to serialize an input")
    void refusals() throws Exception {
        var generator = KeyPairGenerator.getInstance(Signet.ACS_VOPRF, Signet.provider());
        generator.initialize(255, new FixedRandom(0));
        assertThrows(ProviderException.class, generator::generateKeyPair);
        try (var stream = new ObjectOutputStream(new ByteArrayOutputStream())) {
            assertThrows(NotSerializableException.class, () -> stream.writeObject(TOKEN));
        }
    }

    @Test
    @DisplayName("encodes an evaluation as its element and its proof")
    void encoding() {
        var element = new byte[32];
        Arrays.fill(element, (byte) 1);
        var challenge = new byte[32];
        Arrays.fill(challenge, (byte) 2);
        var response = new byte[32];
        Arrays.fill(response, (byte) 3);
        var evaluation = new VoprfEvaluation(new VoprfElement(element), new VoprfProof(challenge, response));
        assertEquals("01".repeat(32) + "02".repeat(32) + "03".repeat(32),
                HexFormat.of().formatHex(evaluation.getEncoded()));
        assertEquals(evaluation, new VoprfEvaluation(new VoprfElement(element), new VoprfProof(challenge, response)));
        assertArrayEquals(element, new VoprfEvaluation(new VoprfElement(element), Optional.empty()).getEncoded());
    }
}
