package com.github.auties00.signet.curve;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;

/// Reads and writes the little-endian 64-bit words that field elements and scalars are encoded with.
final class LittleEndian {
    /// Views a `byte[]` as little-endian `long` values at any offset.
    private static final VarHandle LONG = MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.LITTLE_ENDIAN);

    private LittleEndian() {

    }

    /// {@return the word at `offset`}
    static long getLong(byte[] source, int offset) {
        return (long) LONG.get(source, offset);
    }

    /// Writes a word at `offset`.
    static void putLong(byte[] target, int offset, long value) {
        LONG.set(target, offset, value);
    }
}
