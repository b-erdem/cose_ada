# Security Policy

## Supported Versions

Only the latest released minor version receives security fixes.

| Version | Supported |
| ------- | --------- |
| 0.2.x   | yes       |
| < 0.2   | no        |

## Reporting a Vulnerability

Please report suspected security issues privately by emailing
**brserdem@proton.me** with `[cose_ada security]` in the subject line.

If possible, include:
- a clear description of the issue,
- a minimal reproduction (sample COSE message or key / payload pair),
- the commit / tag you tested against,
- your assessment of impact.

Please do not open a public GitHub issue for security reports.

### Response timeline

- Acknowledgement: within 7 days.
- Initial assessment: within 14 days.
- Fix + coordinated disclosure: target 90 days, sooner for high-severity
  issues.

## Security Properties and Scope

`cose_ada` implements RFC 9052 / 9053 message formats for signing,
MAC, and encryption. It delegates the cryptographic primitives to
audited external crates (SPARKNaCl for Ed25519 and ChaCha20-Poly1305,
`hmac_ada` for HMAC-SHA-256/512).

- Verification and decryption check the protected bytes against the parsed
  algorithm and critical labels, including for caller-constructed records.
  MAC and MAC0 retain their unprotected algorithm fallback for an empty
  protected map.
- A critical label must occur in the same protected map and its operation
  must process it. This profile supports critical `alg` on MAC, AEAD and
  signature layers that select the algorithm. COSE_Sign selects it on
  the signer. Direct-key recipients support no critical parameters.
  The decoder rejects duplicate map keys, empty critical arrays and
  `crit` in an unprotected map. It skips complete optional extension
  values. Labels may be integers or definite-length UTF-8 text strings.
  [RFC 9052 §3.1](https://www.rfc-editor.org/rfc/rfc9052.html#section-3.1)
- **Structured errors**: every public procedure returns a
  `COSE_Status` value; a malformed CBOR input, unrecognised algorithm,
  unknown `crit` label, length overflow, or signature failure produces
  a distinct status, never an unhandled exception.
- **No heap allocation**: all buffers are caller-provided or
  stack-resident.
- **No `Unchecked_Conversion`, no `pragma Suppress`, no
  `System.Address` usage** in the COSE core.
- **Bounded buffers**: `Max_Payload_Length`, `Max_Protected_Len`,
  `Max_Signature_Length`, `Max_Message_Length` etc. bound every
  Storage_Array slice the library touches.

### Known limitations (as of v0.2.0)

- **Full SPARK proof is not complete.** The current posture is flow
  analysis only. The `alire.toml` `long-description` previously
  implied a stronger guarantee; that claim was removed for 0.1.0 and
  will be re-introduced only when a clean proof run is reproducible
  in CI.
- **Counter signatures (RFC 9054) are not implemented.**
- **ES256 / ECDSA-P-256 signing and verification are not yet
  integrated** with `p256_ada`; the algorithm identifier encode /
  decode works, but the signature path is not wired up in v0.2.0.
- **No formal constant-time claim**. Constant-time behaviour is
  inherited from SPARKNaCl and `hmac_ada`; `cose_ada` adds no
  secret-dependent branches of its own but does not formally verify
  this.

## Hardening Recommendations

- Build with `-gnata` (or `pragma Assertion_Policy (Check)`) if you
  are not using SPARK to verify preconditions statically.
- Validate Ed25519 public keys (length = 32) and ECDSA public keys
  (length = 64, X||Y on curve) at your application layer before
  calling `Verify`.
- Do not log keys, tags, or intermediate MAC/signature inputs.
