package com.github.auties00.signet;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.KeyAgreement;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.NotSerializableException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.XECPrivateKey;
import java.security.interfaces.XECPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the raw keys and the JDK's are interchangeable.
@DisplayName("X25519Keys")
class X25519KeysTest {
    private static byte[] agree(PrivateKey privateKey, PublicKey publicKey) throws Exception {
        var agreement = KeyAgreement.getInstance("X25519");
        agreement.init(privateKey);
        agreement.doPhase(publicKey, true);
        return agreement.generateSecret();
    }

    @Test
    @DisplayName("agree on the same secret as the JDK's keys")
    void agreement() throws Exception {
        var generator = KeyPairGenerator.getInstance("X25519");
        for (var i = 0; i < 20; i++) {
            var own = generator.generateKeyPair();
            var peer = generator.generateKeyPair();
            var privateKey = X25519Keys.privateKey(((XECPrivateKey) own.getPrivate()).getScalar().orElseThrow());
            var publicKey = X25519Keys.publicKey(X25519Keys.toBytes((XECPublicKey) peer.getPublic()));
            assertArrayEquals(agree(own.getPrivate(), peer.getPublic()), agree(privateKey, publicKey));
            assertEquals(own.getPublic(), X25519Keys.publicKeyOf(privateKey));
        }
    }

    @Test
    @DisplayName("are encoded, compared and hashed as the JDK's")
    void encodings() throws Exception {
        var pair = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        var publicKey = X25519Keys.publicKey(X25519Keys.toBytes((XECPublicKey) pair.getPublic()));
        var privateKey = X25519Keys.privateKey(((XECPrivateKey) pair.getPrivate()).getScalar().orElseThrow());
        assertInterchangeable(pair.getPublic(), publicKey);
        assertInterchangeable(pair.getPrivate(), privateKey);
        var factory = KeyFactory.getInstance("X25519");
        assertEquals(publicKey, factory.generatePublic(new X509EncodedKeySpec(publicKey.getEncoded())));
        assertEquals(privateKey, factory.generatePrivate(new PKCS8EncodedKeySpec(privateKey.getEncoded())));
        assertEquals(publicKey, factory.translateKey(publicKey));
    }

    private static void assertInterchangeable(Key expected, Key actual) {
        assertArrayEquals(expected.getEncoded(), actual.getEncoded());
        assertEquals(expected.getAlgorithm(), actual.getAlgorithm());
        assertEquals(expected.getFormat(), actual.getFormat());
        assertEquals(expected, actual);
        assertEquals(actual, expected);
        assertEquals(expected.hashCode(), actual.hashCode());
    }

    @Test
    @DisplayName("reduce a public key to its canonical form")
    void canonical() throws Exception {
        var raw = new byte[32];
        raw[0] = 9;
        raw[31] = (byte) 0x80;
        assertEquals(BigInteger.valueOf(9), X25519Keys.publicKey(raw).getU());
        Arrays.fill(raw, (byte) 0xFF);
        var eighteen = X25519Keys.publicKey(raw);
        assertEquals(BigInteger.valueOf(18), eighteen.getU());
        assertEquals(18, X25519Keys.toBytes(eighteen)[0]);
    }

    @Test
    @DisplayName("do not share their bytes")
    void copies() {
        var raw = new byte[32];
        raw[5] = 1;
        var privateKey = X25519Keys.privateKey(raw);
        raw[5] = 2;
        privateKey.getScalar().orElseThrow()[5] = 3;
        assertEquals(1, privateKey.getScalar().orElseThrow()[5]);
    }

    @Test
    @DisplayName("refuse other lengths and other curves")
    void invalid() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> X25519Keys.publicKey(new byte[31]));
        assertThrows(IllegalArgumentException.class, () -> X25519Keys.privateKey(new byte[33]));
        var x448 = KeyPairGenerator.getInstance("X448").generateKeyPair();
        assertThrows(InvalidKeyException.class, () -> X25519Keys.toBytes((XECPublicKey) x448.getPublic()));
        assertThrows(InvalidKeyException.class, () -> X25519Keys.publicKeyOf((XECPrivateKey) x448.getPrivate()));
    }

    @Test
    @DisplayName("give nothing out once a private key is destroyed")
    void destroy() throws Exception {
        var raw = new byte[32];
        raw[5] = 1;
        var privateKey = X25519Keys.privateKey(raw);
        privateKey.destroy();
        assertTrue(privateKey.isDestroyed());
        assertTrue(privateKey.getScalar().isEmpty());
        assertNull(privateKey.getEncoded());
        assertThrows(InvalidKeyException.class, () -> X25519Keys.publicKeyOf(privateKey));
        assertNotEquals(privateKey, X25519Keys.privateKey(new byte[32]));
    }

    @Test
    @DisplayName("serialize a public key, and refuse to serialize a private one")
    void serialization() throws Exception {
        var raw = new byte[32];
        raw[0] = 9;
        var publicKey = X25519Keys.publicKey(raw);
        var bytes = new ByteArrayOutputStream();
        try (var stream = new ObjectOutputStream(bytes)) {
            stream.writeObject(publicKey);
        }
        try (var stream = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
            assertEquals(publicKey, stream.readObject());
        }
        try (var stream = new ObjectOutputStream(new ByteArrayOutputStream())) {
            assertThrows(NotSerializableException.class, () -> stream.writeObject(X25519Keys.privateKey(raw)));
        }
    }
}
