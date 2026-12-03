--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

package body COSE.Codec_Utils is

   pragma SPARK_Mode;

   use type CBOR.UInt64;
   use type CBOR.Item_Count;
   use type CBOR.Major_Type;

   procedure Parse_Unprotected_Alg
     (R      : CBOR.Decode_All_Result;
      Idx    : in out CBOR.Item_Count;
      Hdr    : out Header_Map;
      Status : out COSE_Status)
   is
      use CBOR;
   begin
      Hdr := (Alg         => Alg_None,
              Crit_Count  => 0,
              Crit_Labels => [others => 0]);

      if Idx > R.Count then
         Status := COSE_Err_Invalid_Message;
         return;
      end if;

      if R.Items (Idx).Kind /= MT_Map then
         Status := COSE_Err_Invalid_Message;
         return;
      end if;

      declare
         Map_Items : constant UInt64 := R.Items (Idx).Map_Count;
         Pairs     : UInt64 := Map_Items;
      begin
         if Idx = Item_Count'Last then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;
         Idx := Idx + 1;

         while Pairs > 0 loop
            pragma Loop_Invariant (Pairs >= 1);
            pragma Loop_Invariant (Idx >= 1);

            if Idx > R.Count then
               Status := COSE_Err_Invalid_Message;
               return;
            end if;

            declare
               Key_Idx : constant Item_Count := Idx;
            begin
               if Idx = Item_Count'Last then
                  Status := COSE_Err_Invalid_Message;
                  return;
               end if;
               Idx := Idx + 1;
               if Idx > R.Count then
                  Status := COSE_Err_Invalid_Message;
                  return;
               end if;

               if R.Items (Key_Idx).Kind = MT_Unsigned_Integer
                 and then R.Items (Key_Idx).UInt_Value = 1
                 and then R.Items (Idx).Kind = MT_Unsigned_Integer
               then
                  case R.Items (Idx).UInt_Value is
                     when 5  => Hdr.Alg := Alg_HS256;
                     when HMAC_512_512_Id => Hdr.Alg := Alg_HS512;
                     when 24 => Hdr.Alg := Alg_ChaCha20_Poly;
                     when others => null;
                  end case;
               elsif R.Items (Key_Idx).Kind = MT_Unsigned_Integer
                 and then R.Items (Key_Idx).UInt_Value = 1
                 and then R.Items (Idx).Kind = MT_Negative_Integer
               then
                  --  NInt_Arg N encodes value -(N+1):
                  --    7 => -8 = EdDSA
                  --    6 => -7 = ES256
                  case R.Items (Idx).NInt_Arg is
                     when 7  => Hdr.Alg := Alg_EdDSA;
                     when 6  => Hdr.Alg := Alg_ES256;
                     when others => null;
                  end case;
               end if;
            end;

            if Idx = Item_Count'Last then
               Status := COSE_Err_Invalid_Message;
               return;
            end if;
            Idx := Idx + 1;
            Pairs := Pairs - 1;
         end loop;
      end;

      Status := COSE_OK;
   end Parse_Unprotected_Alg;

   procedure CBOR_Append
     (Buf    : in out Write_Buffer;
      Chunk  : Byte_Array;
      Status : out COSE_Status)
   is
   begin
      if Chunk'First < 0 or else Chunk'Last >= Offset'Last then
         Status := COSE_Err_CBOR_Encode;
         return;
      end if;
      Append (Buf, Chunk, Status);
   end CBOR_Append;

end COSE.Codec_Utils;
