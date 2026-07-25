--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

--  COSE_Encrypt0 (RFC 9052 Section 5.3) -- direct encryption.
--
--  Uses ChaCha20-Poly1305 (RFC 8439) via SPARKNaCl.
--
--  Create: encrypts payload, produces COSE_Encrypt0 message.
--  Open:   decrypts and authenticates, returns plaintext.
--  Encode: serializes COSE_Encrypt0 message to CBOR.
--  Decode: parses CBOR into COSE_Encrypt0 message.

with CBOR;
with CBOR.Decoding;

package COSE.Encrypt0 is

   pragma SPARK_Mode;

   use type Interfaces.Unsigned_64;

   --  ChaCha20-Poly1305 parameters
   ChaCha20_Key_Len   : constant := 32;
   ChaCha20_Nonce_Len : constant := 12;
   Poly1305_Tag_Len   : constant := 16;

   --  Create a COSE_Encrypt0 message with ChaCha20-Poly1305.
   --
   --  Key:   32-byte symmetric key.
   --  Nonce: 12-byte nonce (MUST be unique per key).
   --  The ciphertext includes the 16-byte Poly1305 tag appended.
   procedure Create
     (Payload      : Byte_Array;
      Key          : Byte_Array;
      Nonce        : Byte_Array;
      External_AAD : Byte_Array;
      Msg          : out COSE_Encrypt0_Message;
      Status       : out COSE_Status)
     with Pre => Payload'First >= 0
                 and then Payload'Length <= Max_Payload_Length
                 and then Key'First >= 0
                 and then Key'Length = ChaCha20_Key_Len
                 and then Nonce'First >= 0
                 and then Nonce'Length = ChaCha20_Nonce_Len
                 and then External_AAD'First >= 0;

   --  Decrypt and authenticate a COSE_Encrypt0 message.
   --
   --  On success, Plaintext contains the decrypted payload and
   --  Plaintext_Length its length.
   --  Returns COSE_Err_Decryption_Failed if the tag check fails.
   procedure Open
     (Msg              : COSE_Encrypt0_Message;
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

   --  Encode a COSE_Encrypt0 message to CBOR bytes.
   --
   --  Produces: CBOR_Tag(16) [protected_bstr, {5: iv_bstr}, ct_bstr]
   procedure Encode
     (Msg    : COSE_Encrypt0_Message;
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
                  and then Msg.IV_Length <= Max_IV_Length,
          Post => (if Status = COSE_OK then
                     Length >= 0 and then Length <= Output'Length);

   --  Decode CBOR bytes into a COSE_Encrypt0 message.
   procedure Decode
     (Data   : Byte_Array;
      Msg    : out COSE_Encrypt0_Message;
      Status : out COSE_Status)
     with Pre  => Data'First >= 0
                  and then Data'Last <= CBOR.Decoding.Max_Data_Length,
          Post => (if Status = COSE_OK then
                     Msg.Protected_Len >= 0
                     and then Msg.Protected_Len <= Max_Protected_Len
                     and then Msg.IV_Length >= 0
                     and then Msg.IV_Length <= Max_IV_Length
                     and then Msg.Ciphertext_Length >= 0
                     and then Msg.Ciphertext_Length <= Max_Ciphertext_Length);

end COSE.Encrypt0;
