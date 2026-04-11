--  Copyright (C) 2025 Baris Erdem <baris@erdem.dev>
--  SPDX-License-Identifier: Apache-2.0

--  COSE header parameter encoding and decoding.
--
--  Protected headers are CBOR maps wrapped in a byte string.
--  For example, {1: 5} (alg = HS256) encodes to the CBOR map
--  A1 01 05 (3 bytes), then wrapped as byte string 43 A1 01 05.
--
--  This package handles:
--    - Encoding a Header_Map to its CBOR-serialized protected form
--    - Decoding a CBOR-serialized protected header back to Header_Map

with CBOR;
with CBOR.Decoding;

package COSE.Headers is

   pragma SPARK_Mode;

   use type CBOR.UInt64;
   use type CBOR.Decode_Status;
   use type CBOR.Major_Type;

   --  COSE header labels (RFC 9052 Section 3.1)
   Label_Alg : constant := 1;
   Label_Crit : constant := 2;
   Label_Content_Type : constant := 3;
   Label_Kid : constant := 4;
   Label_IV : constant := 5;
   Label_Partial_IV : constant := 6;

   --  Encode the algorithm from a Header_Map into CBOR map bytes.
   --  Result goes into Protected_Encoded/Protected_Len of the message.
   --  If Alg = Alg_None, produces an empty byte string (zero-length bstr).
   procedure Encode_Protected
     (Hdr    : Header_Map;
      Output : out Byte_Array;
      Length : out Offset;
      Status : out COSE_Status)
     with Pre  => Output'First = 1
                  and then Output'Length >= Max_Protected_Len,
          Post => (if Status = COSE_OK then
                     Length >= 0 and then Length <= Output'Length);

   --  Decode a CBOR-encoded protected header map.
   --  Input is the raw map bytes (NOT the wrapping byte string).
   procedure Decode_Protected
     (Data   : Byte_Array;
      Hdr    : out Header_Map;
      Status : out COSE_Status)
     with Pre => Data'First >= 0
                 and then Data'Last <= CBOR.Decoding.Max_Data_Length;

end COSE.Headers;
