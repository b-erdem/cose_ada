# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-07

- Enforce critical parameters on the layer that processes them. Validate
  header order, duplicate keys and nested values. Bind verification to the
  protected wire bytes, including signer and recipient headers.

- Corrected the COSE algorithm identifier for HMAC 512/512 to 7. Earlier
  versions emitted 4, which RFC 9053 assigns to HMAC 256/64. Regenerate
  affected messages with the original payload and key. Changing the header
  bytes invalidates the existing tag.

## [0.1.0] - 2026-04-30

Initial public release.

### Added
- All six COSE message types per RFC 9052: `COSE_Sign1`, `COSE_Sign`,
  `COSE_Mac0`, `COSE_Mac`, `COSE_Encrypt0`, `COSE_Encrypt`.
- `crit` header enforcement (RFC 9052 §3.1). Every verify and decrypt
  path calls `COSE.Headers.Validate_Crit` on the decoded protected
  header; any label outside the recognised common-header range
  fails the operation with `COSE_Err_Critical_Unknown` before any
  cryptographic check runs. Oversized `crit` arrays
  (> `Max_Crit_Labels` = 16) are rejected with
  `COSE_Err_Invalid_Message`. Adds `Crit_Count` and `Crit_Labels`
  fields to `Header_Map`.
- EdDSA / Ed25519 signing and verification via SPARKNaCl (alg -8).
- HMAC-SHA-256 and HMAC-SHA-512 MAC via hmac_ada (alg 5, 4).
- ChaCha20-Poly1305 AEAD via SPARKNaCl (alg 24).
- Encode / decode of the ES256 algorithm identifier (alg -7); full
  sign/verify integration with p256_ada is deferred.
- Canonical `Sig_structure` builder following RFC 9052 §4.4.
- Fail-closed `COSE_Status` result surface; no exceptions escape the
  public API.
- `pragma SPARK_Mode` on all child packages. `SPARK_Mode (Off)` only
  on the bodies that call into SPARKNaCl and on conversion helpers
  between `Storage_Array` and `SPARKNaCl.Byte_Seq`.
- Storage_Elements-based byte-buffer API (no `Ada.Streams`
  dependency).
- Nested `tests/` crate hosts test mains, Python interop helpers, and
  `gnatprove` as dev-only dependencies via a local `path` pin to the
  top-level crate. The published crate has zero dev-only dependencies.
- Depends on `cbor_ada ~0.2.0`, `hmac_ada ~0.2.0`, and
  `sparknacl ^4.0.1` (all from the Alire community index).

### Fixed
- Removed redundant `pragma Assume` statements in `COSE.Headers`
  (`Map_Hdr'Length`, `Key_Enc'Length`, `V'Length` bounds). The bounds
  are already guaranteed by `CBOR.Encoding`'s postconditions; the
  prover picks them up from the specs, so the assumes were unnecessary.

[Unreleased]: https://github.com/b-erdem/cose_ada/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/b-erdem/cose_ada/releases/tag/v0.1.0
