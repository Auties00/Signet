package com.github.auties00.signet.bench;

import com.github.auties00.signet.Signet;
import com.github.auties00.signet.VrfProof;
import com.github.auties00.signet.VrfSignature;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/// Signs and verifies a message of 200 bytes, next to the JDK's Ed25519.
///
/// `sign` keeps its signer, which has the Edwards key pair ready; `initAndSign` computes it for each signature. The
/// verifications set the key every time, as a caller with many peers does.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 5, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(2)
public class SignatureBenchmark {
    private final byte[] message = new byte[200];

    private KeyPair x25519;

    private KeyPair ed25519;

    private Signature xeddsaSigner;

    private Signature xeddsaVerifier;

    private VrfSignature vrfSigner;

    private VrfSignature vrfVerifier;

    private Signature jdkSigner;

    private Signature jdkVerifier;

    private byte[] xeddsaSignature;

    private byte[] vrfSignature;

    private byte[] jdkSignature;

    @Setup
    public void setup() throws GeneralSecurityException {
        x25519 = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        ed25519 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        xeddsaSigner = Signature.getInstance(Signet.XEDDSA, Signet.provider());
        xeddsaSigner.initSign(x25519.getPrivate());
        xeddsaVerifier = Signature.getInstance(Signet.XEDDSA, Signet.provider());
        vrfSigner = (VrfSignature) Signature.getInstance(Signet.XVEDDSA, Signet.provider());
        vrfSigner.initSign(x25519.getPrivate());
        vrfVerifier = (VrfSignature) Signature.getInstance(Signet.XVEDDSA, Signet.provider());
        jdkSigner = Signature.getInstance("Ed25519");
        jdkSigner.initSign(ed25519.getPrivate());
        jdkVerifier = Signature.getInstance("Ed25519");
        xeddsaSignature = xeddsaSign();
        vrfSignature = vrfSign().signature();
        jdkSignature = jdkEd25519Sign();
    }

    @Benchmark
    public byte[] xeddsaSign() throws GeneralSecurityException {
        xeddsaSigner.update(message);
        return xeddsaSigner.sign();
    }

    @Benchmark
    public byte[] xeddsaInitAndSign() throws GeneralSecurityException {
        xeddsaSigner.initSign(x25519.getPrivate());
        return xeddsaSign();
    }

    @Benchmark
    public boolean xeddsaVerify() throws GeneralSecurityException {
        xeddsaVerifier.initVerify(x25519.getPublic());
        xeddsaVerifier.update(message);
        return xeddsaVerifier.verify(xeddsaSignature);
    }

    @Benchmark
    public VrfProof vrfSign() throws GeneralSecurityException {
        vrfSigner.update(message);
        return vrfSigner.signVrf();
    }

    @Benchmark
    public Optional<byte[]> vrfVerify() throws GeneralSecurityException {
        vrfVerifier.initVerify(x25519.getPublic());
        vrfVerifier.update(message);
        return vrfVerifier.verifyVrf(vrfSignature);
    }

    @Benchmark
    public byte[] jdkEd25519Sign() throws GeneralSecurityException {
        jdkSigner.update(message);
        return jdkSigner.sign();
    }

    @Benchmark
    public boolean jdkEd25519Verify() throws GeneralSecurityException {
        jdkVerifier.initVerify(ed25519.getPublic());
        jdkVerifier.update(message);
        return jdkVerifier.verify(jdkSignature);
    }
}
