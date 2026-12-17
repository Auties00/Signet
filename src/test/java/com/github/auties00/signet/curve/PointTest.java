package com.github.auties00.signet.curve;

import com.github.auties00.signet.Vectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.EdECPublicKey;
import java.security.interfaces.XECPrivateKey;
import java.security.interfaces.XECPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Compares points with the JDK's Ed25519 and X25519, and the multiplications with one another.
@DisplayName("Point")
class PointTest {
    /// A point of order 8, whose cofactor multiple is the identity.
    private static final byte[] ORDER_8 = HexFormat.of()
            .parseHex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");

    private static final byte[] ZERO = new byte[Scalars.BYTES];

    private final Random random = new Random(3);

    private static void clamp(byte[] scalar) {
        scalar[0] &= (byte) 0xF8;
        scalar[31] &= 0x7F;
        scalar[31] |= 0x40;
    }

    /// Scalars below `2^255` that exercise the limits of the signed digits, then random ones.
    private List<byte[]> scalars() {
        var scalars = new ArrayList<byte[]>();
        for (var value : new long[]{0, 1, 2, 7, 8, 9, 15, 16, 127, 128, 129, 255, 256}) {
            scalars.add(ScalarsTest.encode(BigInteger.valueOf(value), Scalars.BYTES));
        }
        for (var pattern : new int[]{0x77, 0x78, 0x87, 0x88, 0xFF}) {
            var scalar = new byte[Scalars.BYTES];
            Arrays.fill(scalar, (byte) pattern);
            scalar[31] &= 0x7F;
            scalars.add(scalar);
        }
        for (var offset = -2; offset <= 2; offset++) {
            scalars.add(ScalarsTest.encode(Scalars.order().add(BigInteger.valueOf(offset)), Scalars.BYTES));
        }
        for (var i = 0; i < 40; i++) {
            var scalar = new byte[Scalars.BYTES];
            random.nextBytes(scalar);
            scalar[31] &= 0x7F;
            scalars.add(scalar);
        }
        return scalars;
    }

    @Test
    @DisplayName("multiplies the base point as the JDK's Ed25519 does")
    void ed25519() throws Exception {
        var generator = KeyPairGenerator.getInstance("Ed25519");
        for (var i = 0; i < 50; i++) {
            var pair = generator.generateKeyPair();
            var seed = ((EdECPrivateKey) pair.getPrivate()).getBytes().orElseThrow();
            var scalar = Arrays.copyOf(Sha512.hash(seed), Scalars.BYTES);
            clamp(scalar);
            var expected = ((EdECPublicKey) pair.getPublic()).getPoint();
            var encoded = PointMultiplication.multiplyBase(scalar).encode();
            assertEquals(expected.isXOdd(), encoded[31] < 0);
            encoded[31] &= 0x7F;
            assertEquals(expected.getY(), ScalarsTest.decode(encoded));
        }
    }

    @Test
    @DisplayName("converts to the u coordinate of the JDK's X25519, and back")
    void x25519() throws Exception {
        var generator = KeyPairGenerator.getInstance("X25519");
        for (var i = 0; i < 50; i++) {
            var pair = generator.generateKeyPair();
            var scalar = ((XECPrivateKey) pair.getPrivate()).getScalar().orElseThrow();
            clamp(scalar);
            var point = PointMultiplication.multiplyBase(scalar);
            var u = point.encodeMontgomery();
            assertEquals(((XECPublicKey) pair.getPublic()).getU(), ScalarsTest.decode(u));
            var encoded = point.encode();
            encoded[31] &= 0x7F;
            assertArrayEquals(encoded, Point.montgomeryToEdwards(u));
        }
    }

    @Test
    @DisplayName("gives the same product with every multiplication")
    void multiplications() {
        var point = HashToPoint.map(Sha512.hash(new byte[]{1}));
        var other = HashToPoint.map(Sha512.hash(new byte[]{2}));
        for (var a : scalars()) {
            var reduced = Scalars.reduce(a);
            var base = PointMultiplication.multiplyBase(a).encode();
            assertArrayEquals(base, PointMultiplication.multiplyBase(reduced).encode());
            assertArrayEquals(base, PointMultiplication.multiply(a, Point.base()).encode());
            assertArrayEquals(base, PointMultiplication.multiplyPublic(ZERO, point, reduced).encode());
            assertArrayEquals(base, PointMultiplication.multiplyPublic(reduced, Point.base(), ZERO).encode());

            var b = Scalars.reduce(scalars().get(random.nextInt(50)));
            var product = PointMultiplication.multiply(a, point);
            assertArrayEquals(product.add(PointMultiplication.multiplyBase(b)).encode(),
                    PointMultiplication.multiplyPublic(reduced, point, b).encode());
            assertArrayEquals(product.add(PointMultiplication.multiply(b, other)).encode(),
                    PointMultiplication.multiplyPublic(reduced, point, b, other).encode());
            assertTrue(product.subtract(product).isIdentity());
            assertTrue(product.add(product.negate()).isIdentity());
        }
    }

    @Test
    @DisplayName("distributes over the addition of scalars")
    void distributive() {
        var point = HashToPoint.map(Sha512.hash(new byte[]{3}));
        var one = ScalarsTest.encode(BigInteger.ONE, Scalars.BYTES);
        for (var a : scalars()) {
            var b = scalars().getLast();
            var sum = Scalars.multiplyAdd(one, a, b);
            assertArrayEquals(PointMultiplication.multiply(a, point).add(PointMultiplication.multiply(b, point)).encode(),
                    PointMultiplication.multiply(sum, point).encode());
        }
    }

    @Test
    @DisplayName("decodes what it encodes")
    void decode() {
        for (var scalar : scalars()) {
            var encoded = PointMultiplication.multiplyBase(scalar).encode();
            assertArrayEquals(encoded, Point.decode(encoded, 0).orElseThrow().encode());
        }
        assertEquals("58" + "66".repeat(31), HexFormat.of().formatHex(Point.base().encode()));
    }

    @Test
    @DisplayName("refuses encodings of no point, values of p and more, and a negative zero")
    void decodeInvalid() {
        var notOnCurve = new byte[Point.BYTES];
        notOnCurve[0] = 2;
        assertTrue(Point.decode(notOnCurve, 0).isEmpty());
        var tooLarge = new byte[Point.BYTES];
        Arrays.fill(tooLarge, (byte) 0xFF);
        // p + 1, which would be the identity
        tooLarge[0] = (byte) 0xEE;
        tooLarge[31] = 0x7F;
        assertTrue(Point.decode(tooLarge, 0).isEmpty());
        var negativeZero = new byte[Point.BYTES];
        negativeZero[0] = 1;
        assertTrue(Point.decode(negativeZero, 0).orElseThrow().isIdentity());
        negativeZero[31] = (byte) 0x80;
        assertTrue(Point.decode(negativeZero, 0).isEmpty());
    }

    @Test
    @DisplayName("tells the prime-order subgroup from the rest of the curve")
    void subgroup() {
        var small = Point.decode(ORDER_8, 0).orElseThrow();
        assertFalse(small.isIdentity());
        assertTrue(small.multiplyByCofactor().isIdentity());
        assertFalse(small.isGenerator());
        assertTrue(Point.base().isGenerator());
        assertFalse(Point.base().add(small).isGenerator());
        assertFalse(Point.identity().isGenerator());
    }

    @Test
    @DisplayName("hashes to the known points, all in the subgroup")
    void hashToPoint() {
        for (var row : Vectors.read("acs-voprf.tsv")) {
            var point = HashToPoint.map(Sha512.hash(row[0]));
            assertArrayEquals(row[1], point.encode());
            assertTrue(point.isGenerator());
        }
    }
}
