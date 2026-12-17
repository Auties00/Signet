package com.github.auties00.signet;

import com.github.auties00.signet.voprf.UncheckedKeyAgreement;

import javax.crypto.KeyAgreement;
import javax.crypto.KeyAgreementSpi;
import java.security.Provider;

/// The verifiable oblivious pseudorandom function [Signet#ACS_VOPRF], as a key agreement.
///
/// A client and a server compute `SHA-512(input || k H(input))`, where `k` is the server's private key, while the server
/// learns neither the input nor the result. For anonymous tokens the input is the token: the server signs it blindly
/// for a client it knows, and later accepts it from a client it cannot recognise.
///
/// # Client
///
/// The client is initialized with a private key that blinds one input and is not used again. A failed initialization
/// leaves the object without a key. Phases in another order
/// than this one throw [IllegalStateException].
///
/// {@snippet lang = java:
/// var blindingKey = KeyPairGenerator.getInstance(Signet.ACS_VOPRF, Signet.provider()).generateKeyPair().getPrivate();
/// var client = VoprfKeyAgreement.newInstance();
/// client.init(blindingKey);
/// var blinded = (VoprfElement) client.doPhase(new VoprfInput(token), false); // to the server
/// client.doPhase(new VoprfEvaluation(evaluated, proof), false);              // its reply
/// client.doPhase(serverPublicKey, true);                                     // its public key
/// var secret = client.generateSecret();
///}
///
/// The last phase checks the proof against the server's public key, and throws [java.security.InvalidKeyException] when
/// it is not valid. The proof is worth as much as the client's trust in that key: a key that arrives with the
/// evaluation proves nothing unless the client compares it with the one it expects, or with what other clients get.
/// Initializing with [VoprfProofPolicy#OPTIONAL] accepts an evaluation without a proof.
///
/// # Server
///
/// The server is initialized with its private key. `doPhase(blinded, false)` returns the [VoprfEvaluation] of a blinded
/// input, with its proof, any number of times. `doPhase(new VoprfInput(token), true)` followed by [#generateSecret()]
/// computes the secret of a token a client presents.
///
/// @spec https://github.com/facebookresearch/acs Anonymous Credential Service (ACS)
public abstract class VoprfKeyAgreement extends KeyAgreement {
    /// The bytes of the secret.
    public static final int SECRET_BYTES = 64;

    /// Creates a key agreement over an implementation.
    ///
    /// @param implementation the implementation
    /// @param provider the provider it belongs to
    protected VoprfKeyAgreement(KeyAgreementSpi implementation, Provider provider) {
        super(implementation, provider, Signet.ACS_VOPRF);
    }

    /// {@return a key agreement that is not initialized}
    ///
    /// @apiNote The Oracle JDK refuses `KeyAgreement.getInstance` for a provider whose JAR is not signed with a
    ///          certificate Oracle issued, which Signet's is not. This method works there too.
    public static VoprfKeyAgreement newInstance() {
        return new UncheckedKeyAgreement();
    }
}
