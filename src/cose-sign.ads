--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

--  COSE_Sign (RFC 9052 Section 4.1) — multi-signer.
--
--  Create: builds a COSE_Sign message with one EdDSA signer.
--  Add_Signer: adds an additional signer to an existing message.
--  Verify: validates a specific signer's signature.
--  Encode: serializes a COSE_Sign message to CBOR.
--  Decode: parses CBOR into a COSE_Sign message.

with CBOR;
with CBOR.Decoding;

package COSE.Sign is

   pragma SPARK_Mode;

   --  Create a COSE_Sign message with the first signer (EdDSA/Ed25519).
   procedure Create
     (Payload      : Byte_Array;
      SK_Seed      : Byte_Array;
      External_AAD : Byte_Array;
      Msg          : out COSE_Sign_Message;
      Status       : out COSE_Status)
     with Pre => Payload'First >= 0
                 and then Payload'Length <= Max_Payload_Length
                 and then SK_Seed'First >= 0
                 and then SK_Seed'Length = 32
                 and then External_AAD'First >= 0;

   --  Add an additional EdDSA signer to the message.
   procedure Add_Signer
     (Msg          : in out COSE_Sign_Message;
      SK_Seed      : Byte_Array;
      External_AAD : Byte_Array;
      Status       : out COSE_Status)
     with Pre => SK_Seed'First >= 0
                 and then SK_Seed'Length = 32
                 and then External_AAD'First >= 0
                 and then Msg.Payload_Length >= 0
                 and then Msg.Payload_Length <= Max_Payload_Length
                 and then Msg.Protected_Len >= 0
                 and then Msg.Protected_Len <= Max_Protected_Len;

   --  Verify a specific signer's signature.
   procedure Verify
     (Msg          : COSE_Sign_Message;
      Signer_Idx   : Signer_Index;
      PK_Bytes     : Byte_Array;
      External_AAD : Byte_Array;
      Status       : out COSE_Status)
     with Pre => PK_Bytes'First >= 0
                 and then PK_Bytes'Length = 32
                 and then External_AAD'First >= 0
                 and then Msg.Payload_Length >= 0
                 and then Msg.Payload_Length <= Max_Payload_Length
                 and then Msg.Protected_Len >= 0
                 and then Msg.Protected_Len <= Max_Protected_Len;

   --  Encode a COSE_Sign message to CBOR.
   procedure Encode
     (Msg    : COSE_Sign_Message;
      Output : out Byte_Array;
      Length : out Offset;
      Status : out COSE_Status)
     with Pre  => Output'First = 1
                  and then Output'Length >= Max_Message_Length
                  and then Msg.Payload_Length >= 0
                  and then Msg.Payload_Length <= Max_Payload_Length
                  and then Msg.Protected_Len >= 0
                  and then Msg.Protected_Len <= Max_Protected_Len,
          Post => (if Status = COSE_OK then
                     Length >= 0 and then Length <= Output'Length);

   --  Decode CBOR into a COSE_Sign message.
   procedure Decode
     (Data   : Byte_Array;
      Msg    : out COSE_Sign_Message;
      Status : out COSE_Status)
     with Pre  => Data'First >= 0
                  and then Data'Last <= CBOR.Decoding.Max_Data_Length,
          Post => (if Status = COSE_OK then
                     Msg.Protected_Len >= 0
                     and then Msg.Protected_Len <= Max_Protected_Len
                     and then Msg.Payload_Length >= 0
                     and then Msg.Payload_Length <= Max_Payload_Length
                     and then Msg.Signer_Count >= 0
                     and then Msg.Signer_Count <= Max_Signers);

end COSE.Sign;
