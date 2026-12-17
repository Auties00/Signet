package com.github.auties00.signet;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/// Reads the known answers of `src/test/resources`, whose `README.md` says where they come from.
public final class Vectors {
    private Vectors() {

    }

    /// {@return the rows of a tab-separated file of hexadecimal values, where `-` is an empty value}
    public static List<byte[][]> read(String name) {
        try (var stream = Vectors.class.getResourceAsStream(name)) {
            return new String(stream.readAllBytes(), StandardCharsets.US_ASCII)
                    .lines()
                    .map(line -> Arrays.stream(line.split("\t"))
                            .map(value -> value.equals("-") ? new byte[0] : HexFormat.of().parseHex(value))
                            .toArray(byte[][]::new))
                    .toList();
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
    }
}
