# Changelog

All notable changes to hanko-swift are recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-12-29

First tagged release. The package has been consumed from a branch until now,
which means a consumer's build could change without a commit on its side; a
version is what makes that stop.

### Added

Three library products, each usable on its own:

- **HankoCore** — the wire types, `Codable` against the Go reference in
  `protocol/types.go`, protocol version `hanko/v0.1`.
  - `HankoSigil` — an operator identity: id, subject, Ed25519 public key,
    validity window, metadata, and a `fingerprint`.
  - `HankoCapabilityToken` — a scoped, nonced, time-bounded grant bound to a
    sigil id.
  - `HankoAttestationEnvelope` — a signed set of capability tokens, with
    `unsignedBody()` for recomputing the signing input.
  - `HankoRevocationEntry`, `HankoVerifyError`.
- **HankoCrypto** — the primitives, over `Data` rather than a particular
  framework's key type, so stored bytes are the interface.
  - `HankoEd25519` — `generateKeyPair()`, `keyPair(fromSeed:)`, `sign(_:privateKey:)`,
    `verify(signature:message:publicKey:)`. Keys are 32 raw bytes and
    signatures 64; every wrong length is refused rather than coerced.
  - `HankoCanonicalJSON` — the deterministic encoding signatures are taken
    over, so two peers sign the same bytes.
  - `HankoNonce`.
- **HankoBroker** — verification against stored state: `HankoVerifier`,
  `HankoStore` with `InMemoryHankoStore`, `HankoNonceCache`, `HankoScope`.

### Platforms

macOS 14+, iOS 17+, swift-tools-version 6.0.

### Notes for consumers

- `HankoEd25519.keyPair(fromSeed:)` takes the 32-byte private key and returns
  the matching public key, so a consumer that persists only the private bytes
  can rebuild the pair after a restart without a migration.
- The module layout supersedes the earlier single-module v0.1 rewrite; the
  names carry a `Hanko` prefix (`HankoSigil`, not `Sigil`).

[0.1.0]: https://github.com/obyw-one/hanko-swift/releases/tag/0.1.0
