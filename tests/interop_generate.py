#!/usr/bin/env python3
"""Generate COSE interop test vectors for Ada library validation.

Outputs hex-encoded CBOR for each message type that the Ada test can decode+verify.
"""
import cbor2
import hashlib
import hmac

# Shared test payload
payload = b"This is the content."

# ---- COSE_Mac0 (HS256) ----
# Key from RFC 9052 examples
key_256 = bytes([
    0x84, 0x9b, 0x57, 0x21, 0x9d, 0xae, 0x48, 0xde,
    0x64, 0x6d, 0x07, 0xdb, 0xb5, 0x33, 0x56, 0x6e,
    0x97, 0x6a, 0x9b, 0x2f, 0x57, 0x5a, 0x12, 0xb8,
    0xa1, 0xe4, 0xc5, 0x9b, 0x02, 0x41, 0x5e, 0x72,
])

# Build protected header: {1: 5} (alg: HS256)
protected_encoded = cbor2.dumps({1: 5})

# Build MAC_structure: ["MAC0", protected, external_aad, payload]
mac_structure = cbor2.dumps(["MAC0", protected_encoded, b"", payload])

# Compute HMAC-SHA-256
tag = hmac.new(key_256, mac_structure, hashlib.sha256).digest()

# Build COSE_Mac0: Tag(17) [protected, {}, payload, tag]
mac0_msg = cbor2.CBORTag(17, [protected_encoded, {}, payload, tag])
mac0_cbor = cbor2.dumps(mac0_msg)

print("COSE_Mac0_HS256:")
print(mac0_cbor.hex())
print(f"  tag_hex: {tag.hex()}")
print(f"  protected_hex: {protected_encoded.hex()}")
print()

# ---- COSE_Mac0 (HS512) ----
# RFC 9053 section 3.1 assigns HMAC 512/512 the identifier 7.
key_512 = bytes(range(64))
protected_512 = cbor2.dumps({1: 7})
structure_512 = cbor2.dumps(["MAC0", protected_512, b"", payload])
tag_512 = hmac.digest(key_512, structure_512, "sha512")
msg_512 = cbor2.CBORTag(17, [protected_512, {}, payload, tag_512])
print("COSE_Mac0_HS512:")
print(cbor2.dumps(msg_512).hex())
print()

# ---- COSE_Sign1 (EdDSA) ----
# We can't easily sign with Ed25519 from pure Python cose lib matching our seed,
# so instead let's have our Ada test encode a message and verify in Python.
# The interop_verify.py script will handle that.

# ---- Summary ----
print("=== Interop vectors generated ===")
print(f"Mac0 CBOR length: {len(mac0_cbor)} bytes")
