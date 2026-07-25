--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

--  COSE_Encrypt (RFC 9052 Section 5.1) — multi-recipient encryption.
--
--  Create: encrypts payload with ChaCha20-Poly1305, one direct recipient.
--  Add_Recipient: adds an additional direct-key recipient.
--  Open: decrypts and authenticates.
--  Encode: serializes a COSE_Encrypt message to CBOR.
--  Decode: parses CBOR into a COSE_Encrypt message.

with CBOR;
with CBOR.Decoding;

package COSE.Encrypt is

   pragma SPARK_Mode;

   use type Interfaces.Unsigned_64;

   ChaCha20_Key_Len   : constant := 32;
   ChaCha20_Nonce_Len : constant := 12;
   Poly1305_Tag_Len   : constant := 16;

   procedure Create
     (Payload      : Byte_Array;
      Key          : Byte_Array;
      Nonce        : Byte_Array;
      External_AAD : Byte_Array;
      Msg          : out COSE_Encrypt_Message;
      Status       : out COSE_Status)
     with Pre => Payload'First >= 0
                 and then Payload'Length <= Max_Payload_Length
                 and then Key'First >= 0
                 and then Key'Length = ChaCha20_Key_Len
                 and then Nonce'First >= 0
                 and then Nonce'Length = ChaCha20_Nonce_Len
                 and then External_AAD'First >= 0;

   procedure Add_Recipient
     (Msg    : in out COSE_Encrypt_Message;
      Status : out COSE_Status)
     with Pre => Msg.Recipient_Count >= 0;

   procedure Open
     (Msg              : COSE_Encrypt_Message;
      Key              : Byte_Array;
      External_AAD     : Byte_Array;
      Plaintext        : out Byte_Array;
      Plaintext_Length : out Offset;
      Status           : out COSE_Status)
     with Pre => Key'First >= 0
                 and then Key'Length = ChaCha20_Key_Len
                 and then External_AAD'First >= 0
                 and then Plaintext'First = 1
                 and then Plaintext'Length >= Max_Payload_Length
                 and then Msg.Ciphertext_Length >= Poly1305_Tag_Len
                 and then Msg.Ciphertext_Length <= Max_Ciphertext_Length
                 and then Msg.IV_Length = ChaCha20_Nonce_Len
                 and then Msg.Protected_Len >= 0
                 and then Msg.Protected_Len <= Max_Protected_Len,
          Post => (if Status = COSE_OK then
                     Plaintext_Length >= 0
                     and then Plaintext_Length <= Max_Payload_Length);

   procedure Encode
     (Msg    : COSE_Encrypt_Message;
      Output : out Byte_Array;
      Length : out Offset;
      Status : out COSE_Status)
     with Pre  => Output'First = 1
                  and then Output'Length >= Max_Message_Length
                  and then Msg.Ciphertext_Length >= 0
                  and then Msg.Ciphertext_Length <= Max_Ciphertext_Length
                  and then Msg.Protected_Len >= 0
                  and then Msg.Protected_Len <= Max_Protected_Len
                  and then Msg.IV_Length >= 0
                  and then Msg.IV_Length <= Max_IV_Length
                  and then Msg.Recipient_Count >= 0,
          Post => (if Status = COSE_OK then
                     Length >= 0 and then Length <= Output'Length);

   procedure Decode
     (Data   : Byte_Array;
      Msg    : out COSE_Encrypt_Message;
      Status : out COSE_Status)
     with Pre  => Data'First >= 0
                  and then Data'Last <= CBOR.Decoding.Max_Data_Length,
          Post => (if Status = COSE_OK then
                     Msg.Protected_Len >= 0
                     and then Msg.Protected_Len <= Max_Protected_Len
                     and then Msg.IV_Length >= 0
                     and then Msg.IV_Length <= Max_IV_Length
                     and then Msg.Ciphertext_Length >= 0
                     and then Msg.Ciphertext_Length <= Max_Ciphertext_Length
                     and then Msg.Recipient_Count >= 0
                     and then Msg.Recipient_Count <= Max_Recipients);

end COSE.Encrypt;
