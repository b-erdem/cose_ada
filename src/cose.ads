--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

--  COSE (RFC 9052/9053) core types and constants for Ada/SPARK.
--
--  This root package defines the algorithm identifiers, header map
--  type, message record types, and buffer utilities used by all
--  child packages (COSE.Headers, COSE.Mac0, COSE.Sign1, etc.).
--
--  No heap allocation.  All buffers are bounded stack arrays.

with System.Storage_Elements;
with Interfaces;  --  Visible to child packages (COSE.Mac0 etc.)
pragma Warnings (Off, Interfaces);

package COSE is

   pragma Pure;
   pragma SPARK_Mode;

   package SSE renames System.Storage_Elements;
   subtype Byte is SSE.Storage_Element;
   subtype Byte_Array is SSE.Storage_Array;
   subtype Offset is SSE.Storage_Offset;

   use type Offset;

   ---------------------------------------------------------------------------
   --  Algorithm identifiers (RFC 9053 Section 2)
   ---------------------------------------------------------------------------

   --  CBOR integer values for the "alg" header parameter (label 1).
   --  Negative values are encoded as CBOR negative integers.
   type Algorithm_Id is
     (Alg_HS256,          --  HMAC-SHA-256, CBOR value  5
      Alg_HS512,          --  HMAC-SHA-512, CBOR value  7  (stretch)
      Alg_EdDSA,          --  EdDSA,        CBOR value -8
      Alg_ES256,          --  ECDSA/P-256,  CBOR value -7  (stretch)
      Alg_ChaCha20_Poly,  --  ChaCha20/Poly1305, CBOR value 24
      Alg_None);          --  No algorithm set

   ---------------------------------------------------------------------------
   --  Buffer limits
   ---------------------------------------------------------------------------

   Max_Protected_Len  : constant := 32;
   --  Protected header serialized size. {1: 5} = 3 bytes CBOR.

   Max_Payload_Length  : constant := 4096;
   --  Maximum payload size.

   Max_Tag_Length      : constant := 64;
   --  HMAC tag or signature output max length.

   Max_Signature_Length : constant := 128;
   --  Ed25519 = 64 bytes, ECDSA P-256 = 64 bytes, with headroom.

   --  Maximum serialized COSE message size.
   --  Protected(32) + Unprotected(64) + Payload(4096) + Tag/Sig(128)
   --  + CBOR overhead(64) = ~4384, round up.
   Max_Message_Length  : constant := 8192;

   --  Maximum structure-to-be-signed/MACed buffer size.
   --  "Mac0" or "Signature1" context(12) + protected(32) +
   --  external_aad(0 typical) + payload(4096) + CBOR overhead(64)
   Max_Structure_Length : constant := 8192;

   ---------------------------------------------------------------------------
   --  Header map
   ---------------------------------------------------------------------------

   Max_Crit_Labels : constant := 16;

   type Crit_Label_Array is
     array (1 .. Max_Crit_Labels) of Interfaces.Unsigned_64;

   type Header_Map is record
      Alg         : Algorithm_Id := Alg_None;
      Crit_Count  : Natural := 0;
      Crit_Labels : Crit_Label_Array := [others => 0];
   end record;

   ---------------------------------------------------------------------------
   --  COSE_Mac0 message (RFC 9052 Section 6.2)
   ---------------------------------------------------------------------------

   type COSE_Mac0_Message is record
      Protected_Header   : Header_Map;
      Protected_Encoded  : Byte_Array (1 .. Max_Protected_Len)
                             := [others => 0];
      Protected_Len      : Offset := 0;
      Unprotected_Header : Header_Map;
      Payload            : Byte_Array (1 .. Max_Payload_Length)
                             := [others => 0];
      Payload_Length     : Offset := 0;
      Tag                : Byte_Array (1 .. Max_Tag_Length)
                             := [others => 0];
      Tag_Length         : Offset := 0;
   end record;

   ---------------------------------------------------------------------------
   --  COSE_Sign1 message (RFC 9052 Section 4.3)
   ---------------------------------------------------------------------------

   type COSE_Sign1_Message is record
      Protected_Header   : Header_Map;
      Protected_Encoded  : Byte_Array (1 .. Max_Protected_Len)
                             := [others => 0];
      Protected_Len      : Offset := 0;
      Unprotected_Header : Header_Map;
      Payload            : Byte_Array (1 .. Max_Payload_Length)
                             := [others => 0];
      Payload_Length     : Offset := 0;
      Signature          : Byte_Array (1 .. Max_Signature_Length)
                             := [others => 0];
      Signature_Length   : Offset := 0;
   end record;

   ---------------------------------------------------------------------------
   --  COSE_Encrypt0 message (RFC 9052 Section 5.3)
   ---------------------------------------------------------------------------

   Max_IV_Length : constant := 16;
   --  Nonce/IV max. ChaCha20-Poly1305 uses 12 bytes.

   Max_Ciphertext_Length : constant := Max_Payload_Length + 16;
   --  Payload + 16-byte Poly1305 tag appended.

   type COSE_Encrypt0_Message is record
      Protected_Header   : Header_Map;
      Protected_Encoded  : Byte_Array (1 .. Max_Protected_Len)
                             := [others => 0];
      Protected_Len      : Offset := 0;
      Unprotected_Header : Header_Map;
      IV                 : Byte_Array (1 .. Max_IV_Length)
                             := [others => 0];
      IV_Length          : Offset := 0;
      Ciphertext         : Byte_Array (1 .. Max_Ciphertext_Length)
                             := [others => 0];
      Ciphertext_Length  : Offset := 0;
   end record;

   ---------------------------------------------------------------------------
   --  Multi-recipient constants and types (Phase 4)
   ---------------------------------------------------------------------------

   Max_Signers    : constant := 8;
   Max_Recipients : constant := 8;

   --  COSE_Signature sub-structure for COSE_Sign (RFC 9052 Section 4.1)
   type COSE_Signer is record
      Protected_Header   : Header_Map;
      Protected_Encoded  : Byte_Array (1 .. Max_Protected_Len)
                             := [others => 0];
      Protected_Len      : Offset := 0;
      Unprotected_Header : Header_Map;
      Signature          : Byte_Array (1 .. Max_Signature_Length)
                             := [others => 0];
      Signature_Length   : Offset := 0;
   end record;

   type Signer_Index is range 1 .. Max_Signers;
   type Signer_Array is array (Signer_Index) of COSE_Signer;

   --  COSE_Sign message (RFC 9052 Section 4.1)
   --  Tag 98: [protected, unprotected, payload, [+COSE_Signature]]
   type COSE_Sign_Message is record
      Protected_Header   : Header_Map;
      Protected_Encoded  : Byte_Array (1 .. Max_Protected_Len)
                             := [others => 0];
      Protected_Len      : Offset := 0;
      Unprotected_Header : Header_Map;
      Payload            : Byte_Array (1 .. Max_Payload_Length)
                             := [others => 0];
      Payload_Length     : Offset := 0;
      Signers            : Signer_Array;
      Signer_Count       : Offset range 0 .. Max_Signers := 0;
   end record;

   --  COSE_recipient sub-structure for COSE_Mac and COSE_Encrypt
   type COSE_Recipient is record
      Protected_Header   : Header_Map;
      Protected_Encoded  : Byte_Array (1 .. Max_Protected_Len)
                             := [others => 0];
      Protected_Len      : Offset := 0;
      Unprotected_Header : Header_Map;
      Ciphertext         : Byte_Array (1 .. Max_Ciphertext_Length)
                             := [others => 0];
      Ciphertext_Length  : Offset := 0;
   end record;

   type Recipient_Index is range 1 .. Max_Recipients;
   type Recipient_Array is array (Recipient_Index) of COSE_Recipient;

   --  COSE_Mac message (RFC 9052 Section 6.1)
   --  Tag 97: [protected, unprotected, payload, tag, [+COSE_recipient]]
   type COSE_Mac_Message is record
      Protected_Header   : Header_Map;
      Protected_Encoded  : Byte_Array (1 .. Max_Protected_Len)
                             := [others => 0];
      Protected_Len      : Offset := 0;
      Unprotected_Header : Header_Map;
      Payload            : Byte_Array (1 .. Max_Payload_Length)
                             := [others => 0];
      Payload_Length     : Offset := 0;
      Tag                : Byte_Array (1 .. Max_Tag_Length)
                             := [others => 0];
      Tag_Length         : Offset := 0;
      Recipients         : Recipient_Array;
      Recipient_Count    : Offset range 0 .. Max_Recipients := 0;
   end record;

   --  COSE_Encrypt message (RFC 9052 Section 5.1)
   --  Tag 96: [protected, unprotected, ciphertext, [+COSE_recipient]]
   type COSE_Encrypt_Message is record
      Protected_Header   : Header_Map;
      Protected_Encoded  : Byte_Array (1 .. Max_Protected_Len)
                             := [others => 0];
      Protected_Len      : Offset := 0;
      Unprotected_Header : Header_Map;
      IV                 : Byte_Array (1 .. Max_IV_Length)
                             := [others => 0];
      IV_Length          : Offset := 0;
      Ciphertext         : Byte_Array (1 .. Max_Ciphertext_Length)
                             := [others => 0];
      Ciphertext_Length  : Offset := 0;
      Recipients         : Recipient_Array;
      Recipient_Count    : Offset range 0 .. Max_Recipients := 0;
   end record;

   ---------------------------------------------------------------------------
   --  Status codes
   ---------------------------------------------------------------------------

   type COSE_Status is
     (COSE_OK,
      COSE_Err_Invalid_Algorithm,
      COSE_Err_Buffer_Too_Small,
      COSE_Err_Invalid_Message,
      COSE_Err_Verification_Failed,
      COSE_Err_CBOR_Encode,
      COSE_Err_CBOR_Decode,
      COSE_Err_Missing_Header,
      COSE_Err_Payload_Too_Large,
      COSE_Err_Key_Too_Short,
      COSE_Err_Decryption_Failed,
      COSE_Err_Critical_Unknown);

   ---------------------------------------------------------------------------
   --  Write_Buffer: accumulator for building byte sequences
   ---------------------------------------------------------------------------

   type Write_Buffer (Capacity : Offset) is record
      Data   : Byte_Array (1 .. Capacity) := [others => 0];
      Length : Offset := 0;
   end record;

   function Space_Left (Buf : Write_Buffer) return Offset is
     (Buf.Capacity - Buf.Length)
     with Pre => Buf.Capacity >= 0
                 and then Buf.Length >= 0
                 and then Buf.Length <= Buf.Capacity;

   procedure Append
     (Buf    : in Out Write_Buffer;
      Chunk  : Byte_Array;
      Status : out COSE_Status)
     with Pre  => Buf.Capacity >= 0
                  and then Buf.Length >= 0
                  and then Buf.Length <= Buf.Capacity
                  and then Chunk'First >= 0
                  and then Chunk'Last < Offset'Last,
          Post => Buf.Capacity = Buf.Capacity'Old
                  and then Buf.Length >= 0
                  and then Buf.Length <= Buf.Capacity
                  and then (if Status = COSE_OK then
                              Buf.Length = Buf.Length'Old + Chunk'Length
                            else
                              Buf.Length = Buf.Length'Old);

private

   --  IANA COSE Algorithms registry, HMAC 512/512.
   HMAC_512_512_Id : constant := 7;

end COSE;
