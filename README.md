# cose_ada

COSE (CBOR Object Signing and Encryption, [RFC 9052](https://datatracker.ietf.org/doc/html/rfc9052) / [RFC 9053](https://datatracker.ietf.org/doc/html/rfc9053)) library for Ada 2022 with partial SPARK coverage.

No heap allocation, suitable for embedded and safety-critical systems.

## Features

- Six COSE message types: `COSE_Sign1`, `COSE_Sign`, `COSE_Mac0`,
  `COSE_Mac`, `COSE_Encrypt0`, `COSE_Encrypt`.
- Algorithms:
  - EdDSA / Ed25519 (alg -8) — signing, via SPARKNaCl.
  - HMAC-SHA-256 (alg 5) and HMAC-SHA-512 (alg 4) — MAC, via
    [hmac_ada](https://github.com/b-erdem/hmac_ada).
  - ChaCha20-Poly1305 (alg 24) — AEAD, via SPARKNaCl.
  - ES256 / ECDSA P-256 (alg -7) — encode/decode only in v0.1.0;
    sign/verify integration with `p256_ada` is on the roadmap.
- Canonical `Sig_structure` built exactly per RFC 9052 §4.4.
- Strict bounds checking: protected header length, payload length,
  signature length, all constrained by compile-time configurable
  `Max_*` constants.
- Fail-closed decoder: any malformed CBOR, any unrecognised algorithm,
  any length mismatch returns a structured `COSE_Status` error; no
  exceptions escape the API.
- Streaming-friendly byte-buffer API based on
  `System.Storage_Elements.Storage_Array` (no `Ada.Streams`
  dependency — usable on Light and ZFP runtimes).

## Requirements

- GNAT 15.1 or later (Ada 2022 container aggregates, Storage_Elements).
- [Alire](https://alire.ada.dev/) to resolve dependencies.
- For SPARK flow analysis: `gnatprove` 15.1 or later.

## Installation

Sibling checkouts of [`cbor_ada`](https://github.com/b-erdem/cbor_ada)
and [`hmac_ada`](https://github.com/b-erdem/hmac_ada) are required at
`../cbor_ada` and `../hmac_ada` until those crates are published to
the Alire community index; the `[[pins]]` block in `alire.toml` is
set up accordingly.

```
alr with cose_ada
```

## Usage

### COSE_Sign1 (EdDSA)

```ada
with COSE;
with COSE.Sign1;

procedure Example is
   SK_Seed : constant COSE.Byte_Array (1 .. 32) := (others => 16#42#);
   PK      : COSE.Byte_Array (1 .. 32);
   Payload : constant COSE.Byte_Array := (1 .. 11 => 16#48#);
   Msg     : COSE.COSE_Sign1_Message;
   Status  : COSE.COSE_Status;
begin
   COSE.Sign1.Derive_Public_Key (SK_Seed, PK);
   COSE.Sign1.Create
     (Payload      => Payload,
      SK_Seed      => SK_Seed,
      External_AAD => (1 .. 0 => 0),
      Msg          => Msg,
      Status       => Status);

   COSE.Sign1.Verify
     (Msg          => Msg,
      PK_Bytes     => PK,
      External_AAD => (1 .. 0 => 0),
      Status       => Status);
end Example;
```

### COSE_Mac0 (HMAC-SHA-256)

See `tests/src/test_cose_mac0.adb` for a complete example.

## SPARK status

- Child packages (`COSE.Sign1`, `COSE.Headers`, `COSE.Codec_Utils`,
  etc.) declare `pragma SPARK_Mode`. Bodies that interface with
  SPARKNaCl use `SPARK_Mode (Off)` in matching blocks.
- Current analysis posture is **flow analysis**; a clean full-proof
  Level 2 run across the whole crate is work in progress. Do not rely
  on marketing copy that implies otherwise.

## Building, Testing, and Proving

The published crate has no dev-only dependencies. Tests and
`gnatprove` live in the nested `tests/` crate, which depends on the
top-level crate via a local `path` pin (see
[Alire docs](https://github.com/alire-project/alire/blob/master/doc/catalog-format-spec.md#using-pins-for-crate-testing)).

```
# Build the library
alr build

# Build and run tests
cd tests
alr build
./bin/test_cose_sign1
./bin/test_cose_mac0
./bin/test_cose_mac
./bin/test_cose_sign
./bin/test_cose_encrypt0
./bin/test_cose_encrypt
./bin/test_interop

# Run SPARK flow analysis
cd tests
alr exec -- gnatprove -P ../cose_ada.gpr -j0 --mode=flow
```

`test_interop.adb` exchanges messages with a reference Python COSE
implementation via the helper scripts `tests/interop_generate.py` and
`tests/interop_verify_ada.py`.

## Security

See [SECURITY.md](SECURITY.md) for the vulnerability-reporting policy,
supported versions, and the scope of security claims. Key points:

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
- **No formal constant-time claim** beyond what the underlying
  primitives (`hmac_ada`, SPARKNaCl) provide.

## License

Apache-2.0 — see [LICENSE](LICENSE).
