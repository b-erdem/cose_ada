--  Copyright (C) 2025 Baris Erdem <baris@erdem.dev>
--  SPDX-License-Identifier: Apache-2.0

with CBOR.Encoding;

package body COSE.Headers is

   pragma SPARK_Mode;

   --  Map Algorithm_Id to its CBOR integer value.
   --  Positive values: HS256=5, HS512=4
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

      Map_Hdr  : constant Byte_Array := Encode_Map (1);
      Key_Enc  : constant Byte_Array :=
        Encode_Unsigned (CBOR.UInt64 (Label_Alg));
      Val_Enc  : Byte_Array (1 .. 9) := [others => 0];
      Val_Len  : Offset;

      --  CBOR encoding of small integers (0..23) always produces
      --  exactly 1 byte. Values 24..255 produce 2 bytes.
      --  Encode_Map(1) and Encode_Unsigned(1) produce 1 byte each.
      --  The prover cannot see inside the CBOR encoding functions,
      --  so we assert these known bounds.
      pragma Assume (Map_Hdr'Length <= 9);
      pragma Assume (Key_Enc'Length <= 9);
   begin
      Output := [others => 0];

      case Alg is
         when Alg_HS256 =>
            declare
               V : constant Byte_Array := Encode_Unsigned (5);
            begin
               pragma Assume (V'Length <= 9);
               Val_Enc (1 .. V'Length) := V;
               Val_Len := V'Length;
            end;
         when Alg_HS512 =>
            declare
               V : constant Byte_Array := Encode_Unsigned (4);
            begin
               pragma Assume (V'Length <= 9);
               Val_Enc (1 .. V'Length) := V;
               Val_Len := V'Length;
            end;
         when Alg_EdDSA =>
            --  -8 = CBOR negative int with argument 7 (encoding: -1 - 7 = -8)
            declare
               V : constant Byte_Array := Encode_Negative (7);
            begin
               pragma Assume (V'Length <= 9);
               Val_Enc (1 .. V'Length) := V;
               Val_Len := V'Length;
            end;
         when Alg_ES256 =>
            --  -7 = CBOR negative int with argument 6
            declare
               V : constant Byte_Array := Encode_Negative (6);
            begin
               pragma Assume (V'Length <= 9);
               Val_Enc (1 .. V'Length) := V;
               Val_Len := V'Length;
            end;
         when Alg_ChaCha20_Poly =>
            --  24 = ChaCha20/Poly1305 (CBOR: 18 18 = 2 bytes)
            declare
               V : constant Byte_Array := Encode_Unsigned (24);
            begin
               pragma Assume (V'Length <= 9);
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

      if Hdr.Alg = Alg_None then
         --  Empty protected header = zero-length byte string
         Length := 0;
         Status := COSE_OK;
         return;
      end if;

      --  Encode the header map (just the alg parameter for now)
      declare
         Map_Buf : Byte_Array (1 .. 16) := [others => 0];
         Map_Len : Offset;
      begin
         Encode_Alg (Hdr.Alg, Map_Buf, Map_Len, Status);
         if Status /= COSE_OK then
            return;
         end if;

         if Map_Len > Output'Length then
            Status := COSE_Err_Buffer_Too_Small;
            return;
         end if;

         Output (1 .. Map_Len) := Map_Buf (1 .. Map_Len);
         Length := Map_Len;
         Status := COSE_OK;
      end;
   end Encode_Protected;

   procedure Decode_Protected
     (Data   : Byte_Array;
      Hdr    : out Header_Map;
      Status : out COSE_Status)
   is
      use CBOR;
      use CBOR.Decoding;
   begin
      Hdr := (Alg       => Alg_None,
              Kid       => [others => 0],
              Kid_Length => 0);

      if Data'Length = 0 then
         Status := COSE_OK;
         return;
      end if;

      --  Decode the map header
      declare
         R : constant Decode_Result := Decode (Data);
      begin
         if R.Status /= CBOR.OK then
            Status := COSE_Err_CBOR_Decode;
            return;
         end if;

         if R.Item.Kind /= MT_Map then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if R.Item.Map_Count = 0 then
            Status := COSE_OK;
            return;
         end if;

         --  Parse each key-value pair
         declare
            Pos   : SE.Stream_Element_Offset := R.Next;
            Count : UInt64 := R.Item.Map_Count;
         begin
            while Count > 0 loop
               pragma Loop_Invariant (Pos >= Data'First);
               pragma Loop_Invariant (Count >= 1);

               --  Bounds check for Pos
               if Pos > Data'Last then
                  Status := COSE_Err_CBOR_Decode;
                  return;
               end if;

               --  Decode key (must be unsigned integer for COSE labels)
               declare
                  KR : constant Decode_Result := Decode (Data, Pos);
               begin
                  if KR.Status /= CBOR.OK then
                     Status := COSE_Err_CBOR_Decode;
                     return;
                  end if;

                  if KR.Item.Kind /= MT_Unsigned_Integer then
                     --  We only handle integer keys for now; skip others
                     Status := COSE_Err_Invalid_Message;
                     return;
                  end if;

                  --  Bounds check for value position
                  if KR.Next > Data'Last then
                     Status := COSE_Err_CBOR_Decode;
                     return;
                  end if;

                  declare
                     Label : constant UInt64 := KR.Item.UInt_Value;
                     VR    : constant Decode_Result :=
                       Decode (Data, KR.Next);
                  begin
                     if VR.Status /= CBOR.OK then
                        Status := COSE_Err_CBOR_Decode;
                        return;
                     end if;

                     if Label = UInt64 (Label_Alg) then
                        --  Algorithm value: positive or negative int
                        if VR.Item.Kind = MT_Unsigned_Integer then
                           if VR.Item.UInt_Value = 5 then
                              Hdr.Alg := Alg_HS256;
                           elsif VR.Item.UInt_Value = 4 then
                              Hdr.Alg := Alg_HS512;
                           elsif VR.Item.UInt_Value = 24 then
                              Hdr.Alg := Alg_ChaCha20_Poly;
                           else
                              Status := COSE_Err_Invalid_Algorithm;
                              return;
                           end if;
                        elsif VR.Item.Kind = MT_Negative_Integer then
                           --  CBOR negative: value = -1 - arg
                           if VR.Item.NInt_Arg = 7 then
                              --  -1 - 7 = -8 = EdDSA
                              Hdr.Alg := Alg_EdDSA;
                           elsif VR.Item.NInt_Arg = 6 then
                              --  -1 - 6 = -7 = ES256
                              Hdr.Alg := Alg_ES256;
                           else
                              Status := COSE_Err_Invalid_Algorithm;
                              return;
                           end if;
                        else
                           Status := COSE_Err_Invalid_Algorithm;
                           return;
                        end if;
                     end if;
                     --  Other labels: silently skip for now

                     Pos := VR.Next;
                  end;
               end;

               Count := Count - 1;
            end loop;
         end;
      end;

      Status := COSE_OK;
   end Decode_Protected;

end COSE.Headers;
