package com.github.auties00.signet;

import com.github.auties00.signet.provider.SignetProvider;

import java.security.Provider;

/// The provider of Signet and the names of its algorithms.
///
/// {@snippet lang = java:
/// var keys = KeyPairGenerator.getInstance("X25519").generateKeyPair();
///
/// var signer = Signature.getInstance(Signet.XEDDSA, Signet.provider());
/// signer.initSign(keys.getPrivate());
/// signer.update(message);
/// var signature = signer.sign();
///
/// var verifier = Signature.getInstance(Signet.XEDDSA, Signet.provider());
/// verifier.initVerify(keys.getPublic());
/// verifier.update(message);
/// var valid = verifier.verify(signature);
///}
///
/// # Registration
///
/// Passing [#provider()] to `getInstance` needs no registration. An application that prefers the names alone registers
/// the provider with [java.security.Security#addProvider(Provider)].
public final class Signet {
    /// The name of the signature scheme XEdDSA over Curve25519 with SHA-512, which signs with X25519 keys.
    ///
    /// A signature is 64 bytes. With its sign bit cleared, it is a valid Ed25519 signature of the Edwards form of the
    /// public key. Verification also accepts the signatures of earlier Signal libraries, which keep the sign of the
    /// public point in the most significant bit.
    ///
    /// @spec https://signal.org/docs/specifications/xeddsa/ The XEdDSA and VXEdDSA Signature Schemes
    public static final String XEDDSA = "XEdDSA";

    /// The name of the verifiable random function of Signal's libraries, whose signatures are [VrfSignature] objects.
    ///
    /// A signature is 96 bytes and its output is 32 bytes.
    ///
    /// @apiNote This is the labelled variant Signal's libraries implement, not the VXEdDSA of the published
    ///          specification: the two hash different inputs, so neither verifies the signatures of the other.
    public static final String XVEDDSA = "XVEdDSA";

    /// The name of the verifiable oblivious pseudorandom function of Meta's Anonymous Credential Service over the
    /// Ed25519 curve, as a key agreement and as the key pair generator of its keys.
    ///
    /// @apiNote This is the variant that blinds by addition, not one of the suites of RFC 9497. On the Oracle JDK, which
    ///          only takes key agreements from signed providers, [VoprfKeyAgreement#newInstance()] is the way to get
    ///          one; it works on every JDK.
    public static final String ACS_VOPRF = "ACS-VOPRF";

    private Signet() {

    }

    /// {@return the provider, always the same object}
    public static Provider provider() {
        return SignetProvider.INSTANCE;
    }
}
