package com.github.auties00.signet.bench;

import com.github.auties00.signet.Signet;
import com.github.auties00.signet.VoprfElement;
import com.github.auties00.signet.VoprfEvaluation;
import com.github.auties00.signet.VoprfInput;
import com.github.auties00.signet.VoprfKeyAgreement;
import com.github.auties00.signet.X25519Keys;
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

import javax.crypto.KeyAgreement;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.XECPrivateKey;
import java.security.interfaces.XECPublicKey;
import java.util.concurrent.TimeUnit;

/// The public key of a private key, the JDK's key agreement over raw keys, and each step of the oblivious function.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 5, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(2)
public class KeyBenchmark {
    private final VoprfInput token = new VoprfInput(new byte[32]);

    private XECPrivateKey privateKey;

    private byte[] rawPrivateKey;

    private byte[] rawPublicKey;

    private KeyPair blindingKeys;

    private KeyPair serverKeys;

    private KeyAgreement client;

    private KeyAgreement server;

    private VoprfElement blinded;

    private VoprfEvaluation evaluation;

    @Setup
    public void setup() throws GeneralSecurityException {
        var pair = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        privateKey = (XECPrivateKey) pair.getPrivate();
        rawPrivateKey = privateKey.getScalar().orElseThrow();
        rawPublicKey = X25519Keys.toBytes((XECPublicKey) pair.getPublic());
        var generator = KeyPairGenerator.getInstance(Signet.ACS_VOPRF, Signet.provider());
        blindingKeys = generator.generateKeyPair();
        serverKeys = generator.generateKeyPair();
        client = VoprfKeyAgreement.newInstance();
        server = VoprfKeyAgreement.newInstance();
        server.init(serverKeys.getPrivate());
        blinded = (VoprfElement) voprfBlind();
        evaluation = (VoprfEvaluation) voprfEvaluate();
    }

    @Benchmark
    public XECPublicKey x25519PublicKey() throws GeneralSecurityException {
        return X25519Keys.publicKeyOf(privateKey);
    }

    @Benchmark
    public byte[] jdkX25519AgreementOfRawKeys() throws GeneralSecurityException {
        var agreement = KeyAgreement.getInstance("X25519");
        agreement.init(X25519Keys.privateKey(rawPrivateKey));
        agreement.doPhase(X25519Keys.publicKey(rawPublicKey), true);
        return agreement.generateSecret();
    }

    @Benchmark
    public Key voprfBlind() throws GeneralSecurityException {
        client.init(blindingKeys.getPrivate());
        return client.doPhase(token, false);
    }

    @Benchmark
    public Key voprfEvaluate() throws GeneralSecurityException {
        return server.doPhase(blinded, false);
    }

    /// Includes [#voprfBlind()], without which there is nothing to unblind.
    @Benchmark
    public byte[] voprfBlindAndUnblind() throws GeneralSecurityException {
        voprfBlind();
        client.doPhase(evaluation, false);
        client.doPhase(serverKeys.getPublic(), true);
        return client.generateSecret();
    }
}
