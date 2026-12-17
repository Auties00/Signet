package com.github.auties00.signet.signature;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;

/// The message of a signature, kept whole because the schemes hash it more than once.
final class MessageBuffer extends ByteArrayOutputStream {
    /// Adds the whole message to a digest, without copying it.
    void digestInto(MessageDigest digest) {
        digest.update(buf, 0, count);
    }
}
