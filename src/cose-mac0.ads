--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

--  COSE_Mac0 (RFC 9052 Section 6.2) — single-recipient MAC.
--
--  Create: builds a COSE_Mac0 message with HMAC-SHA-256 or HMAC-SHA-512 tag.
--  Verify: validates the tag against the payload + key.
--  Encode: serializes a COSE_Mac0 message to CBOR.
--  Decode: parses CBOR into a COSE_Mac0 message.

with CBOR;
with CBOR.Decoding;
with HMAC_SHA256;
with SHA256;

package COSE.Mac0 is

   pragma SPARK_Mode;

   use type Interfaces.Unsigned_64;

   --  Minimum HMAC key length in bytes (128 bits per RFC 2104).
   Min_Key_Length : constant := 16;

   --  Create a COSE_Mac0 message using HMAC-SHA-256 or HMAC-SHA-512.
   --
   --  Builds the Mac_structure ["Mac0", protected, external_aad, payload],
   --  computes the HMAC over its CBOR serialization, and assembles
   --  the complete COSE_Mac0 message record.
   --
   --  Alg selects the algorithm: Alg_HS256 (default) or Alg_HS512.
   procedure Create
     (Payload      : Byte_Array;
      Key          : Byte_Array;
      External_AAD : Byte_Array;
      Msg          : out COSE_Mac0_Message;
      Status       : out COSE_Status;
      Alg          : Algorithm_Id := Alg_HS256)
     with Pre => Payload'First >= 0
                 and then Payload'Length <= Max_Payload_Length
                 and then Key'First >= 0
                 and then Key'Length >= Min_Key_Length
                 and then Key'Last <= HMAC_SHA256.Max_Data_Length
                 and then Interfaces.Unsigned_64 (Key'Length) <=
                   SHA256.Max_Message_Bytes
                 and then External_AAD'First >= 0;

   --  Verify a COSE_Mac0 message using HMAC-SHA-256 or HMAC-SHA-512.
   --
   --  Rebuilds the Mac_structure from the message, recomputes the tag,
   --  and compares using constant-time comparison.
   procedure Verify
     (Msg          : COSE_Mac0_Message;
      Key          : Byte_Array;
      External_AAD : Byte_Array;
      Status       : out COSE_Status)
     with Pre => Key'First >= 0
                 and then Key'Length >= Min_Key_Length
                 and then Key'Last <= HMAC_SHA256.Max_Data_Length
                 and then Interfaces.Unsigned_64 (Key'Length) <=
                   SHA256.Max_Message_Bytes
                 and then External_AAD'First >= 0
                 and then Msg.Payload_Length >= 0
                 and then Msg.Payload_Length <= Max_Payload_Length
                 and then Msg.Protected_Len >= 0
                 and then Msg.Protected_Len <= Max_Protected_Len
                 and then Msg.Tag_Length > 0
                 and then Msg.Tag_Length <= Max_Tag_Length;

   --  Encode a COSE_Mac0 message to CBOR bytes.
   --
   --  Produces: CBOR_Tag(17) [protected_bstr, {}, payload_bstr, tag_bstr]
   procedure Encode
     (Msg    : COSE_Mac0_Message;
      Output : out Byte_Array;
      Length : out Offset;
      Status : out COSE_Status)
     with Pre  => Output'First = 1
                  and then Output'Length >= Max_Message_Length
                  and then Msg.Payload_Length >= 0
                  and then Msg.Payload_Length <= Max_Payload_Length
                  and then Msg.Protected_Len >= 0
                  and then Msg.Protected_Len <= Max_Protected_Len
                  and then Msg.Tag_Length >= 0
                  and then Msg.Tag_Length <= Max_Tag_Length,
          Post => (if Status = COSE_OK then
                     Length >= 0 and then Length <= Output'Length);

   --  Decode CBOR bytes into a COSE_Mac0 message.
   procedure Decode
     (Data   : Byte_Array;
      Msg    : out COSE_Mac0_Message;
      Status : out COSE_Status)
     with Pre  => Data'First >= 0
                  and then Data'Last <= CBOR.Decoding.Max_Data_Length,
          Post => (if Status = COSE_OK then
                     Msg.Protected_Len >= 0
                     and then Msg.Protected_Len <= Max_Protected_Len
                     and then Msg.Payload_Length >= 0
                     and then Msg.Payload_Length <= Max_Payload_Length
                     and then Msg.Tag_Length >= 0
                     and then Msg.Tag_Length <= Max_Tag_Length);

end COSE.Mac0;
