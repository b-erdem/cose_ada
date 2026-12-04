--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

--  Private helpers shared by the six COSE message modules (Mac0, Mac,
--  Sign1, Sign, Encrypt0, Encrypt).  These live here so that CBOR_Append
--  and Ref_Is_Valid are defined exactly once (see review finding #9).

with CBOR;
with CBOR.Decoding;

private package COSE.Codec_Utils is

   pragma SPARK_Mode;

   use type CBOR.Item_Count;

   --  Append a CBOR-encoded chunk to a Write_Buffer, rejecting arrays
   --  whose bounds violate the Append precondition.  CBOR encoding
   --  functions return arrays whose 'First the prover cannot see is
   --  >= 0, so we validate at runtime and return COSE_Err_CBOR_Encode
   --  on violation (finding #6: no pragma Assume).
   procedure CBOR_Append
     (Buf    : in out Write_Buffer;
      Chunk  : Byte_Array;
      Status : out COSE_Status)
     with Pre  => Buf.Capacity >= 0
                  and then Buf.Length >= 0
                  and then Buf.Length <= Buf.Capacity,
          Post => Buf.Capacity = Buf.Capacity'Old
                  and then Buf.Length >= 0
                  and then Buf.Length <= Buf.Capacity;

   --  RFC 9052 uses an empty bstr in the cryptographic structure whenever
   --  the wire header is an empty map.
   function Protected_Length (Data : Byte_Array) return Offset
     with Pre => Data'First >= 0 and then Data'Last <= CBOR.Decoding.Max_Data_Length,
          Post => Protected_Length'Result in 0 .. Data'Length;

   type Header_Use is (Body_Protected, Recipient_Protected, Unprotected);

   --  Read one complete header map and advance Next to the following byte.
   procedure Read_Header_Map
     (Data : Byte_Array; Context : Header_Use; Hdr : out Header_Map;
      IV : out CBOR.String_Ref; Next : out Offset; Status : out COSE_Status)
     with Always_Terminates,
          Pre => Data'First >= 0 and then Data'Last <= CBOR.Decoding.Max_Data_Length,
          Post => Hdr.Crit_Count <= Max_Crit_Labels;

   procedure Read_Unprotected
     (Data : Byte_Array; R : CBOR.Decode_All_Result; Idx : in out CBOR.Item_Count;
      Hdr : out Header_Map; IV : out CBOR.String_Ref; Status : out COSE_Status)
     with Pre => Idx >= 1 and then Data'First >= 0 and then Data'Last <= CBOR.Decoding.Max_Data_Length;

   procedure Read_Unprotected
     (Data : Byte_Array; R : CBOR.Decode_All_Result; Idx : in out CBOR.Item_Count;
      Hdr : out Header_Map; Status : out COSE_Status)
     with Pre => Idx >= 1 and then Data'First >= 0 and then Data'Last <= CBOR.Decoding.Max_Data_Length;

   --  Reconcile the public record with the bytes covered by the signature,
   --  MAC or AEAD. Callers may construct these records directly.
   function Check_Headers
     (Encoded : Byte_Array; Length : Offset; Cached, Unprot : Header_Map;
      Context : Header_Use := Body_Protected) return COSE_Status
     with Pre => Encoded'First = 1 and then Encoded'Last <= CBOR.Decoding.Max_Data_Length;

   --  Runtime-safe check that a CBOR String_Ref points inside a Data
   --  buffer.  Mirrors the logic of the Ghost function
   --  CBOR.Decoding.Valid_String_Ref but is callable at runtime.
   function Ref_Is_Valid
     (Data : Byte_Array;
      Ref  : CBOR.String_Ref)
      return Boolean
   is
     (Data'First >= 0
      and then Data'Last <= CBOR.Decoding.Max_Data_Length
      and then (if Ref.Length > 0 then
                   Ref.First >= Data'First
                   and then Ref.First <= Data'Last
                   and then Ref.Length <= Data'Last
                   and then Data'Last - Ref.First >= Ref.Length - 1));

end COSE.Codec_Utils;
