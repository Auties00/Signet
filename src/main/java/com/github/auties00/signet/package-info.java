/// The contracts of Signet: the provider and its algorithm names in [Signet][com.github.auties00.signet.Signet], the
/// signatures with a random output, the key agreement of the oblivious function, and the keys they take.
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException]. Byte arrays are copied on the way in and on the way out.
///
/// Engine objects ([java.security.Signature], [javax.crypto.KeyAgreement]) are not thread-safe; keys, values and the
/// provider are.
package com.github.auties00.signet;
