package com.github.auties00.signet.curve;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/// The hash function of every scheme.
public final class Sha512 {
    private Sha512() {

    }

    /// {@return a new digest}
    public static MessageDigest newDigest() {
        try {
            return MessageDigest.getInstance("SHA-512");
        } catch (NoSuchAlgorithmException exception) {
            throw new AssertionError("The JDK has no SHA-512", exception);
        }
    }

    /// {@return the digest of the concatenation of `parts`}
    public static byte[] hash(byte[]... parts) {
        var digest = newDigest();
        for (var part : parts) {
            digest.update(part);
        }
        return digest.digest();
    }
}
