package com.github.auties00.signet;

import java.security.Signature;
import java.security.SignatureException;
import java.util.Optional;

/// A signature that also proves the output of a verifiable random function.
///
/// The output is unique for a private key and a message, and looks random to anyone who has not seen a signature of
/// that message. [#signVrf()] and [#verifyVrf(byte\[\])] return it; [#sign()] and [#verify(byte\[\])] do the same work
/// and leave it out, for callers that only need a signature.
///
/// `Signature.getInstance` returns objects of this type for [Signet#XVEDDSA]:
///
/// {@snippet lang = java:
/// var verifier = (VrfSignature) Signature.getInstance(Signet.XVEDDSA, Signet.provider());
/// verifier.initVerify(publicKey);
/// verifier.update(message);
/// var output = verifier.verifyVrf(signature);
///}
///
/// As with any [Signature], each of the four methods ends the message and starts a new one with the same key, so a
/// second call without another `update` is about the empty message.
public abstract class VrfSignature extends Signature {
    /// Creates a signature object that is not initialized.
    ///
    /// @param algorithm the standard name of the algorithm
    protected VrfSignature(String algorithm) {
        super(algorithm);
    }

    /// Signs the message and returns the signature with its output.
    ///
    /// @return the signature and the output
    /// @throws SignatureException if this object is not initialized for signing
    public final VrfProof signVrf() throws SignatureException {
        if (state != SIGN) {
            throw new SignatureException("object not initialized for signing");
        }
        return engineSignVrf();
    }

    /// Verifies a signature of the message and returns its output.
    ///
    /// @param signature the signature
    /// @return the output, or empty when the signature is not valid, whatever is wrong with it
    /// @throws SignatureException if this object is not initialized for verification
    public final Optional<byte[]> verifyVrf(byte[] signature) throws SignatureException {
        if (state != VERIFY) {
            throw new SignatureException("object not initialized for verification");
        }
        return engineVerifyVrf(signature);
    }

    /// Signs the message.
    ///
    /// @return the signature and the output
    /// @throws SignatureException if the message cannot be signed
    /// @implSpec Resets this object to the state it was in after it was initialized, also when it throws.
    protected abstract VrfProof engineSignVrf() throws SignatureException;

    /// Verifies a signature of the message.
    ///
    /// @param signature the signature
    /// @return the output, or empty when the signature is not valid
    /// @throws SignatureException if the signature cannot be verified for another reason
    /// @implSpec Resets this object to the state it was in after it was initialized, also when it throws.
    protected abstract Optional<byte[]> engineVerifyVrf(byte[] signature) throws SignatureException;

    @Override
    protected final byte[] engineSign() throws SignatureException {
        return engineSignVrf().signature();
    }

    @Override
    protected final boolean engineVerify(byte[] signature) throws SignatureException {
        return engineVerifyVrf(signature).isPresent();
    }
}
