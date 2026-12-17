/// Signet, the Curve25519 signature and token schemes the JDK does not have, as a JCA provider.
///
/// The JDK agrees on keys with X25519 and signs with Ed25519, each with keys of its own. Signet signs with X25519 keys
/// (XEdDSA), proves verifiable random outputs with them (XVEdDSA), and evaluates the oblivious pseudorandom function
/// behind anonymous tokens (ACS-VOPRF).
///
/// @provides java.security.Provider the provider `Signet`
module com.github.auties00.signet {
    exports com.github.auties00.signet;

    provides java.security.Provider with com.github.auties00.signet.provider.SignetProvider;
}
