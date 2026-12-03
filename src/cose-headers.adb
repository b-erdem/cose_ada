--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

with CBOR.Encoding;
with COSE.Codec_Utils;

package body COSE.Headers is

   pragma SPARK_Mode;

   --  Map Algorithm_Id to its CBOR integer value.
   --  Positive values: HS256=5, HS512=7
   --  Negative values: EdDSA=-8 (encoded as CBOR neg int with arg 7),
   --                   ES256=-7 (encoded as CBOR neg int with arg 6)

   procedure Encode_Alg
     (Alg    : Algorithm_Id;
      Output : out Byte_Array;
      Length : out Offset;
      Status : out COSE_Status)
     with Pre  => Output'First = 1
                  and then Output'Length >= 16,
          Post => (if Status = COSE_OK then
                     Length >= 0 and then Length <= Output'Length)
   is
      use CBOR.Encoding;

      --  Map_Hdr'Length and Key_Enc'Length are bounded to 1 .. 9
      --  by the postconditions on CBOR.Encoding.Encode_Map /
      --  Encode_Unsigned (see cbor-encoding.ads). No pragma Assume
      --  is needed; the prover picks up the bounds from the specs.
      Map_Hdr  : constant Byte_Array := Encode_Map (1);
      Key_Enc  : constant Byte_Array :=
        Encode_Unsigned (CBOR.UInt64 (Label_Alg));
      Val_Enc  : Byte_Array (1 .. 9) := [others => 0];
      Val_Len  : Offset;
   begin
      Output := [others => 0];

      case Alg is
         when Alg_HS256 =>
            declare
               V : constant Byte_Array := Encode_Unsigned (5);
            begin
               Val_Enc (1 .. V'Length) := V;
               Val_Len := V'Length;
            end;
         when Alg_HS512 =>
            declare
               V : constant Byte_Array := Encode_Unsigned (HMAC_512_512_Id);
            begin
               Val_Enc (1 .. V'Length) := V;
               Val_Len := V'Length;
            end;
         when Alg_EdDSA =>
            --  -8 = CBOR negative int with argument 7 (encoding: -1 - 7 = -8)
            declare
               V : constant Byte_Array := Encode_Negative (7);
            begin
               Val_Enc (1 .. V'Length) := V;
               Val_Len := V'Length;
            end;
         when Alg_ES256 =>
            --  -7 = CBOR negative int with argument 6
            declare
               V : constant Byte_Array := Encode_Negative (6);
            begin
               Val_Enc (1 .. V'Length) := V;
               Val_Len := V'Length;
            end;
         when Alg_ChaCha20_Poly =>
            --  24 = ChaCha20/Poly1305 (CBOR: 18 18 = 2 bytes)
            declare
               V : constant Byte_Array := Encode_Unsigned (24);
            begin
               Val_Enc (1 .. V'Length) := V;
               Val_Len := V'Length;
            end;
         when Alg_None =>
            Length := 0;
            Status := COSE_OK;
            return;
      end case;

      --  Build: map(1) || uint(1) || alg_value
      declare
         Total : constant Offset :=
           Map_Hdr'Length + Key_Enc'Length + Val_Len;
      begin
         if Total > Output'Length then
            Length := 0;
            Status := COSE_Err_Buffer_Too_Small;
            return;
         end if;

         Output (1 .. Map_Hdr'Length) := Map_Hdr;
         Output (Map_Hdr'Length + 1
                 .. Map_Hdr'Length + Key_Enc'Length) := Key_Enc;
         Output (Map_Hdr'Length + Key_Enc'Length + 1
                 .. Map_Hdr'Length + Key_Enc'Length + Val_Len) :=
           Val_Enc (1 .. Val_Len);
         Length := Total;
         Status := COSE_OK;
      end;
   end Encode_Alg;

   procedure Encode_Protected
     (Hdr    : Header_Map;
      Output : out Byte_Array;
      Length : out Offset;
      Status : out COSE_Status)
   is
   begin
      Output := [others => 0];
      Length := 0;

      if Hdr.Crit_Count > Max_Crit_Labels or else
        (Hdr.Crit_Count > 0 and then Hdr.Alg = Alg_None)
      then
         Status := COSE_Err_Invalid_Message;
         return;
      end if;
      for I in 1 .. Hdr.Crit_Count loop
         if Hdr.Crit_Labels (I) /= Label_Alg then
            Status := COSE_Err_Critical_Unknown;
            return;
         end if;
      end loop;

      if Hdr.Alg = Alg_None then
         --  Empty protected header = zero-length byte string
         Length := 0;
         Status := COSE_OK;
         return;
      end if;

      --  Encode the algorithm and any critical labels.
      declare
         Map_Buf : Byte_Array (1 .. 16) := [others => 0];
         Map_Len : Offset;
      begin
         Encode_Alg (Hdr.Alg, Map_Buf, Map_Len, Status);
         if Status /= COSE_OK then
            return;
         end if;

         if Map_Len > Output'Length or else
           (Hdr.Crit_Count > 0 and then Map_Len + 2 + Offset (Hdr.Crit_Count) > Output'Length)
         then
            Status := COSE_Err_Buffer_Too_Small;
            return;
         end if;

         Output (1 .. Map_Len) := Map_Buf (1 .. Map_Len);
         if Hdr.Crit_Count > 0 then
            --  Both fields use one-byte heads (at most 16 critical labels).
            Output (1) := 16#A2#;
            Output (Map_Len + 1) := Label_Crit;
            Output (Map_Len + 2) := Byte (16#80# + Hdr.Crit_Count);
            Output (Map_Len + 3 .. Map_Len + 2 + Offset (Hdr.Crit_Count)) := [others => Label_Alg];
            Map_Len := Map_Len + 2 + Offset (Hdr.Crit_Count);
         end if;
         Length := Map_Len;
         Status := COSE_OK;
      end;
   end Encode_Protected;

   procedure Decode_Protected
     (Data   : Byte_Array;
      Hdr    : out Header_Map;
      Status : out COSE_Status)
   is
      IV : CBOR.String_Ref;
      Next : Offset;
   begin
      if Data'Length = 0 then
         Hdr := (others => <>);
         Status := COSE_OK;
      else
         Codec_Utils.Read_Header_Map (Data, Codec_Utils.Body_Protected, Hdr, IV, Next, Status);
      end if;
   end Decode_Protected;

end COSE.Headers;
