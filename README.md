# twomlspq-swift

Swift-native **Two-MLS-PQ** (post-quantum MLS) built on
[swift-mls](https://github.com/germ-network/swift-mls).

The package has two library products:

- **`TwoMLSPQCrypto`** — the **`0xFDEA` ML-KEM-768 cipher-suite provider**, a
  conformer to swift-mls's `MLS.CipherSuiteProvider` for the private-range
  suite `MLS_128_ML_KEM_768_AES128GCM_SHA256_Ed25519`. It supplies the
  ML-KEM-768 KEM and RFC 9180 base-mode HPKE over it, and reuses swift-mls
  suite-1's symmetric stack (HKDF-SHA256 / AES-128-GCM / SHA-256 / Ed25519)
  unchanged.
- **`TwoMLSPQSession`** — the Two-MLS-PQ session layer: establishment and
  invitations, the §A.3 PQ bootstrap, the §A.4 PQ ratchet and §A.5 re-key (both
  self-driven), header encryption and the §A.1 envelope, persistence and
  restore, and migration from the deployed Rust engine.

## Requirements

The package's link floor is iOS 18 / macOS 15 (swift-mls's floor). Both
products use CryptoKit's ML-KEM-768, so their provider and session types
(`MLKEM768KEM`, `TwoMLSSession`, `Invitation` and the rest of the session API)
are `@available(iOS 26, macOS 26)`.

## Cipher suite

| Role | Value | Suite |
|------|-------|-------|
| Classical | `0x0003` | `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` (curve25519ChaCha) |
| Post-quantum | `0xFDEA` | `MLS_128_ML_KEM_768_AES128GCM_SHA256_Ed25519` (FIPS 203, private range) |

Public keys (1184 B) and ciphertexts (1088 B) are the standard FIPS 203 wire
format. The private key is CryptoKit's 96-byte `integrityCheckedRepresentation`
(seed-bearing), which is **not** interchangeable with other providers' secret
formats.

## Message sizes

On-wire size of each frame kind is measured and recorded in
[`docs/protocol/message-sizes.md`](docs/protocol/message-sizes.md), the Swift
counterpart of the Rust reference's `benches/sizes.rs`. Reproduce with:

```sh
swift test --filter PayloadSizesTests
```

## Authenticating the initiator

The engine does not authenticate who sent a welcome. Anyone holding a published
combiner key package can seal a §A.1 envelope to it, and `Invitation.receive`
checks only that the Group_A creator's id equals the return key package's id —
both of which the sender chooses. The creator leaf is fresh, so verifying the
return key package's key authenticates nothing about the creator.

A host that accepts invitations MUST:

- authenticate the initiator with something that binds this welcome — a
  signature over the welcome bytes and the return key package, or a transport
  that authenticates the sender of this envelope;
- pass the authenticated id as `expectedRemoteClientID` to `Invitation.receive`,
  which throws `.remoteIdentityMismatch` for any other id;
- do both before calling `receive`, which consumes that remote's slot, after
  which the session decrypts the initiator's frames.

The expectation binds ids, not keys: if the host's authentication does not cover
this welcome, a replayed proof of a victim's id still matches an attacker's own
welcome under that id. The bare envelope shape carries no authentication of its
own; accept it only from an authenticated transport. Passing `nil` trusts an id
the sender chose.

## License

Dual-licensed under [Apache 2.0](LICENSE-APACHE) and [MIT](LICENSE-MIT).
