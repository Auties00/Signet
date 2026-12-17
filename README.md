# Signet

<a href="https://github.com/Auties00/Signet/actions/workflows/ci.yml"><img src="https://github.com/Auties00/Signet/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<img src="https://img.shields.io/badge/Java-26-c22f3c" alt="Java 26">
<img src="https://img.shields.io/badge/license-MIT-57606a" alt="MIT license">

The JDK agrees on keys with X25519 and signs with Ed25519. Signet is a JCA provider, in pure Java and without
dependencies, for three schemes built on the same curve:

- **XEdDSA** signs with X25519 keys, so one key pair serves for key agreement and signatures.
- **XVEdDSA** is a verifiable random function: each signature proves an output that only the holder of the key can
  compute in advance.
- **ACS-VOPRF** is the oblivious function behind anonymous tokens: a server signs a token without seeing it.

## Sign with an X25519 key

```java
var keys = KeyPairGenerator.getInstance("X25519").generateKeyPair();

var signer = Signature.getInstance("XEdDSA", Signet.provider());
signer.initSign(keys.getPrivate());
signer.update(message);
var signature = signer.sign();

var verifier = Signature.getInstance("XEdDSA", Signet.provider());
verifier.initVerify(keys.getPublic());
verifier.update(message);
var valid = verifier.verify(signature);
```

A signer computes the Edwards form of its key once, so keeping it makes the next signature about twice as fast.

## Install

Signet needs Java 26 and is a single module, `com.github.auties00.signet`, with no dependencies. It is on Maven Central:

```xml
<dependency>
    <groupId>com.github.auties00</groupId>
    <artifactId>signet</artifactId>
    <version>0.1.0</version>
</dependency>
```

Gradle: `implementation("com.github.auties00:signet:0.1.0")`.

Passing `Signet.provider()` to `getInstance` needs no registration. `Security.addProvider(Signet.provider())` makes the
names available without it.

## Use raw keys

Protocols carry X25519 keys as 32 bytes. `X25519Keys` turns them into keys the JDK and Signet both accept:

```java
var agreement = KeyAgreement.getInstance("X25519");
agreement.init(X25519Keys.privateKey(privateBytes));
agreement.doPhase(X25519Keys.publicKey(peerBytes), true);
var secret = agreement.generateSecret();
```

## Prove a random output

```java
var signer = (VrfSignature) Signature.getInstance("XVEdDSA", Signet.provider());
signer.initSign(privateKey);
signer.update(message);
var proof = signer.signVrf();            // proof.signature() and proof.output()

var verifier = (VrfSignature) Signature.getInstance("XVEdDSA", Signet.provider());
verifier.initVerify(publicKey);
verifier.update(message);
var output = verifier.verifyVrf(proof.signature());   // the same output, or empty
```

The output is the same every time for a key and a message. It looks random to anyone who has not seen a signature of
that message.

> [!IMPORTANT]
> XVEdDSA is the variant that Signal's libraries implement. The VXEdDSA of the
> [published specification](https://signal.org/docs/specifications/xeddsa/) hashes different inputs, and neither
> verifies the signatures of the other.

## Get a token signed blindly

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: blinded token
    S->>C: evaluation, proof and public key
    Note over C: checks the proof, removes the blinding
    C-->>S: later, and anonymously: token, with a MAC under the secret
    Note over S: derives the same secret from the token
```

The client blinds each token with a key it uses once:

```java
var generator = KeyPairGenerator.getInstance("ACS-VOPRF", Signet.provider());

var client = VoprfKeyAgreement.newInstance();
client.init(generator.generateKeyPair().getPrivate());
var blinded = (VoprfElement) client.doPhase(new VoprfInput(token), false);

client.doPhase(new VoprfEvaluation(evaluated, proof), false);
client.doPhase(serverPublicKey, true);
var secret = client.generateSecret();
```

The server evaluates what it receives, and derives the secret of a token that comes back:

```java
var server = VoprfKeyAgreement.newInstance();
server.init(serverPrivateKey);
var evaluation = (VoprfEvaluation) server.doPhase(blinded, false);

server.doPhase(new VoprfInput(token), true);
var secret = server.generateSecret();
```

> [!NOTE]
> The Oracle JDK refuses `KeyAgreement.getInstance` for providers that are not signed with a certificate it issued.
> `VoprfKeyAgreement.newInstance()` returns the same key agreement on every JDK.

> [!WARNING]
> The proof shows that the server used the private key of the public key the client was given. A client that takes that
> public key from the same reply has to compare it with the one other clients get, or a server can give each client its
> own.

<details>
<summary>Compatibility</summary>

- XEdDSA signs as the specification does, and its signatures are valid Ed25519 signatures of the converted key. It also
  verifies the signatures of Signal's earlier libraries, which keep the sign of the public key in the last bit.
- ACS-VOPRF is the variant of Meta's [Anonymous Credential Service](https://github.com/facebookresearch/acs) that blinds
  by addition over Ed25519. It is not one of the suites of RFC 9497.
- The test suite checks each scheme against another implementation: the JDK's Ed25519 and X25519, and known answers
  listed in [src/test/resources](src/test/resources/com/github/auties00/signet/README.md).

</details>

<details>
<summary>Side channels</summary>

Operations on private keys, nonces, blinding keys and tokens take no branch and read no memory that depends on them.
That holds for the Java code; the JVM's compiler makes no promise of its own. Signet has not been audited.

</details>

## Benchmarks

`jmh` holds the benchmarks, next to the JDK's X25519 and Ed25519:

```sh
mvn -DskipTests install
mvn -f jmh/pom.xml package
java -jar jmh/target/benchmarks.jar
```

## License

[MIT](LICENSE)
