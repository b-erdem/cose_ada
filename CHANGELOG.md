# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-04-27

### Changed
- Bumped `hmac_ada` dependency to `~0.2.0`. The new release makes
  `HMAC_SHA256.HMAC_Digest` a distinct array type, so the default `=`
  is constant-time by default. Adapted `COSE.Mac0` and `COSE.Mac` to
  use explicit conversions when copying tags into `Byte_Array` and
  when calling `HMAC_SHA256.Equal`.
- Bumped `cbor_ada` dependency to `~0.2.0`.
- Tests, gnatprove, and the Python interop helpers moved into a
  nested `tests/` crate that depends on the published crate via a
  local `path` pin (per the
  [Alire crate-testing pattern](https://github.com/alire-project/alire/blob/master/doc/catalog-format-spec.md#using-pins-for-crate-testing)).
  The published crate now has zero dev-only dependencies.
- Build/test/proof commands run from inside `tests/`. CI updated to
  match.

### Fixed
- `COSE.Sign` body was missing a `use type Interfaces.Unsigned_8`
  clause needed for the `SV_Value = CBOR.Simple_Null` comparison.

## [0.1.0] - 2026-04-16

Initial public release.

### Added
- All six COSE message types per RFC 9052: `COSE_Sign1`, `COSE_Sign`,
  `COSE_Mac0`, `COSE_Mac`, `COSE_Encrypt0`, `COSE_Encrypt`.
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

### Fixed
- Removed redundant `pragma Assume` statements in `COSE.Headers`
  (`Map_Hdr'Length`, `Key_Enc'Length`, `V'Length` bounds). The bounds
  are already guaranteed by `CBOR.Encoding`'s postconditions; the
  prover picks them up from the specs, so the assumes were unnecessary.

[Unreleased]: https://github.com/b-erdem/cose_ada/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/b-erdem/cose_ada/releases/tag/v0.1.0
