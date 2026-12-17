# Known answers

Each file is tab-separated, one case per line, with values in hexadecimal and `-` for an empty one. No value belongs to
a real account: every key, message and token comes from a seeded generator.

- `xeddsa.tsv`: private key, public key, message, signature. Made by `com.github.auties00:curve25519:3.0.1`, the Java
  port of Signal's library, which keeps the sign of the public point in the signature.
- `xveddsa.tsv`: public key, message, signature, output. Made by the same library.
- `acs-voprf.tsv`: input, hash to point, blinding key, server key, server public key, blinded element, evaluated
  element, challenge, response, secret. The elements come from a JavaScript client of the service; the proofs and the
  secrets from a separate model of the protocol in Python, which also recomputes every element.
