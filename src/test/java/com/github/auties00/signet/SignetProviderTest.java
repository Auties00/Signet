package com.github.auties00.signet;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ServiceLoader;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("The provider")
class SignetProviderTest {
    @Test
    @DisplayName("is always the same object, and names itself")
    void instance() throws Exception {
        assertSame(Signet.provider(), Signet.provider());
        assertEquals("Signet", Signet.provider().getName());
        assertSame(Signet.provider(), Signature.getInstance(Signet.XEDDSA, Signet.provider()).getProvider());
    }

    @Test
    @DisplayName("is found by the service loader")
    void serviceLoader() {
        assertTrue(ServiceLoader.load(Provider.class).stream()
                .anyMatch(provider -> provider.get().getName().equals("Signet")));
    }

    @Test
    @DisplayName("serves its algorithms by name once it is registered")
    void registration() throws Exception {
        assertTrue(Security.addProvider(Signet.provider()) > 0);
        try {
            assertInstanceOf(VrfSignature.class, Signature.getInstance(Signet.XVEDDSA));
            var keys = KeyPairGenerator.getInstance("X25519").generateKeyPair();
            var signer = Signature.getInstance(Signet.XEDDSA);
            signer.initSign(keys.getPrivate());
            assertEquals(64, signer.sign().length);
            assertInstanceOf(VoprfPrivateKey.class,
                    KeyPairGenerator.getInstance(Signet.ACS_VOPRF).generateKeyPair().getPrivate());
        } finally {
            Security.removeProvider("Signet");
        }
    }

    @Test
    @DisplayName("has signatures without parameters")
    void parameters() throws Exception {
        for (var algorithm : new String[]{Signet.XEDDSA, Signet.XVEDDSA}) {
            var signature = Signature.getInstance(algorithm, Signet.provider());
            assertNull(signature.getParameters());
            signature.setParameter(null);
            assertThrows(InvalidAlgorithmParameterException.class,
                    () -> signature.setParameter(new ECGenParameterSpec("secp256r1")));
        }
    }
}
