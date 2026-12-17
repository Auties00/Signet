package com.github.auties00.signet;

import java.security.spec.AlgorithmParameterSpec;

/// What a client does about a server that sends no proof, as the parameter of [VoprfKeyAgreement].
///
/// A proof that is present is always checked.
public enum VoprfProofPolicy implements AlgorithmParameterSpec {
    /// An evaluation without a proof is refused. The default.
    REQUIRED,

    /// An evaluation without a proof is accepted.
    ///
    /// A server can then use a different key for each client, and recognise a token it signed when it comes back.
    OPTIONAL
}
