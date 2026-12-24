# Changelog

## 0.1.0 — unreleased

**The first tagged release.** Everything below already exists on `main` and
`develop`; this entry describes what a consumer gets by pinning the tag
instead of a branch, and nothing in it is new work.

**Why it is worth cutting.** This package has no tags, so every consumer pins
`branch: "main"`. That is not a loose pin, it is an unbounded one — no floor,
no ceiling, and the resolved revision changes with the hour. It has already
cost a downstream repository a build: shikki-client was broken at a commit
nobody touched when `Sigil`, `CapabilityToken` and `RevocationEntry` were
renamed to `HankoSigil`, `HankoCapabilityToken` and `HankoRevocationEntry` on
`main`. A tag makes that rename a version bump a consumer chooses, rather than
a surprise it discovers.

**`HankoCore` — the protocol wire types** (#2, `9b83fb3`, `d629c00`).
`HankoSigil`, `HankoCapabilityToken`, `HankoRevocationEntry`,
`HankoAttestationEnvelope` and `HankoVerifyError`, mirroring
`protocol/types.go` from `gh:FJ-Studios/hanko`. Every public type carries the
`Hanko` prefix; that is the naming as released, and the one a consumer coming
from an older `main` revision has to adopt.

**`HankoCrypto` — the crypto layer** (#2). `HankoEd25519` for signing and
verification, `HankoCanonicalJSON` for the byte-exact canonical form the
signature is taken over, and `HankoNonce`. Canonicalisation matching the Go
implementation is the load-bearing part: a signature made here must verify
there, so the two canonicalisers have to agree byte for byte.

**`HankoBroker` — verification** (#2, `b0afb54`). `HankoVerifier` runs the
pipeline fail-fast in the order the Go reference uses: envelope expiry,
Ed25519 signature over the canonical body, sigil revocation, per-capability
expiry / revocation / audience, requested scope against the capabilities, then
nonce replay. The outcome is `.ok(HankoSigil)` or `.denied(HankoVerifyError)`;
only infrastructure faults — store errors, canonicalisation errors — throw, so
a denial is never an exception. `HankoStore` with `InMemoryHankoStore`,
`HankoNonceCache` and `HankoScope` complete the module.

**Three products, split in W4** (`b0afb54`, `760e0d3`). `HankoCore`,
`HankoCrypto` and `HankoBroker` are separate libraries, so a consumer that only
needs the wire types does not link the broker. The `760e0d3` merge promoted the
modular layout over the single-module v0.1 reference.

**Platforms: macOS 14, iOS 17.** Both are declared, which is worth stating
because several fleet packages declare only macOS and are therefore
unresolvable for any iOS consumer. This one is not.

**Tests: 31 `@Test` cases** across `HankoCoreTests`, `HankoCryptoTests` and
`HankoBrokerTests`, written for parity with the Go reference implementation.

### Not in this release

**There is no `LICENSE` file.** Absent one, the repository is
all-rights-reserved by default, which means a contributor may not legally touch
it and a consumer has no grant. That is a decision for the operator and is
deliberately not made here — the open question is recorded in the fleet
licensing chain (decision `ff231ad5` opened a gate on source-available versus
copyleft for broker internals and was never closed; `093291be` lists the
unlicensed repositories). Tagging 0.1.0 does not depend on resolving it, but
publishing the package to anyone outside the fleet does.

**There is no `README`.** The doc comments carry the spec references
(`hanko-v0.1-protocol §2.1`, `protocol/types.go`, `broker/verifier.go`).
