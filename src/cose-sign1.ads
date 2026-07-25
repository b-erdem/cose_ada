--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

--  COSE_Sign1 (RFC 9052 Section 4.3) -- single signer.
--
--  Create: builds a COSE_Sign1 message with EdDSA (Ed25519) signature.
--  Verify: validates the signature against the payload + public key.
--  Encode: serializes a COSE_Sign1 message to CBOR.
--  Decode: parses CBOR into a COSE_Sign1 message.

with CBOR;
with CBOR.Decoding;

package COSE.Sign1 is

   pragma SPARK_Mode;

   use type Interfaces.Unsigned_64;

   --  Ed25519 key sizes
   Ed25519_SK_Seed_Len : constant := 32;
   Ed25519_PK_Len      : constant := 32;
   Ed25519_Sig_Len     : constant := 64;

   --  Create a COSE_Sign1 message with EdDSA (Ed25519).
   --
   --  SK_Seed: 32-byte secret key seed (raw random bytes).
   --  The Ed25519 keypair is derived internally.
   procedure Create
     (Payload      : Byte_Array;
      SK_Seed      : Byte_Array;
      External_AAD : Byte_Array;
      Msg          : out COSE_Sign1_Message;
      Status       : out COSE_Status)
     with Pre => Payload'First >= 0
                 and then Payload'Length <= Max_Payload_Length
                 and then SK_Seed'First >= 0
                 and then SK_Seed'Length = Ed25519_SK_Seed_Len
                 and then External_AAD'First >= 0;

   --  Verify a COSE_Sign1 message with EdDSA (Ed25519).
   --
   --  PK_Bytes: 32-byte Ed25519 public key.
   procedure Verify
     (Msg          : COSE_Sign1_Message;
      PK_Bytes     : Byte_Array;
      External_AAD : Byte_Array;
      Status       : out COSE_Status)
     with Pre => PK_Bytes'First >= 0
                 and then PK_Bytes'Length = Ed25519_PK_Len
                 and then External_AAD'First >= 0
                 and then Msg.Payload_Length >= 0
                 and then Msg.Payload_Length <= Max_Payload_Length
                 and then Msg.Protected_Len >= 0
                 and then Msg.Protected_Len <= Max_Protected_Len
                 and then Msg.Signature_Length = Ed25519_Sig_Len;

   --  Encode a COSE_Sign1 message to CBOR bytes.
   --
   --  Produces: CBOR_Tag(18) [protected_bstr, {}, payload_bstr, sig_bstr]
   procedure Encode
     (Msg    : COSE_Sign1_Message;
      Output : out Byte_Array;
      Length : out Offset;
      Status : out COSE_Status)
     with Pre  => Output'First = 1
                  and then Output'Length >= Max_Message_Length
                  and then Msg.Payload_Length >= 0
                  and then Msg.Payload_Length <= Max_Payload_Length
                  and then Msg.Protected_Len >= 0
                  and then Msg.Protected_Len <= Max_Protected_Len
                  and then Msg.Signature_Length >= 0
                  and then Msg.Signature_Length <= Max_Signature_Length,
          Post => (if Status = COSE_OK then
                     Length >= 0 and then Length <= Output'Length);

   --  Decode CBOR bytes into a COSE_Sign1 message.
   procedure Decode
     (Data   : Byte_Array;
      Msg    : out COSE_Sign1_Message;
      Status : out COSE_Status)
     with Pre  => Data'First >= 0
                  and then Data'Last <= CBOR.Decoding.Max_Data_Length,
          Post => (if Status = COSE_OK then
                     Msg.Protected_Len >= 0
                     and then Msg.Protected_Len <= Max_Protected_Len
                     and then Msg.Payload_Length >= 0
                     and then Msg.Payload_Length <= Max_Payload_Length
                     and then Msg.Signature_Length >= 0
                     and then Msg.Signature_Length <= Max_Signature_Length);

   --  Derive Ed25519 public key from a 32-byte seed.
   --  Convenience function for tests and key management.
   procedure Derive_Public_Key
     (SK_Seed  : Byte_Array;
      PK_Bytes : out Byte_Array)
     with Pre => SK_Seed'First >= 0
                 and then SK_Seed'Length = Ed25519_SK_Seed_Len
                 and then PK_Bytes'First >= 0
                 and then PK_Bytes'Length = Ed25519_PK_Len;

end COSE.Sign1;
