--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

with COSE.Headers;

package body COSE.Codec_Utils is

   pragma SPARK_Mode;

   use type Byte;
   use type Byte_Array;
   use type CBOR.UInt64;
   use type CBOR.Item_Count;
   use type CBOR.Major_Type;

   function Protected_Length (Data : Byte_Array) return Offset is
     (if Data = [16#A0#] or else Data = [16#BF#, 16#FF#] then 0 else Data'Length);

   function Algorithm (Item : CBOR.CBOR_Item) return Algorithm_Id is
      use CBOR;
   begin
      case Item.Kind is
         when MT_Unsigned_Integer =>
            return (case Item.UInt_Value is
                       when Headers.Label_IV => Alg_HS256, when HMAC_512_512_Id => Alg_HS512,
                       when 24 => Alg_ChaCha20_Poly, when others => Alg_None);
         when MT_Negative_Integer =>
            return (case Item.NInt_Arg is
                       when 7 => Alg_EdDSA, when 6 => Alg_ES256, when others => Alg_None);
         when others => return Alg_None;
      end case;
   end Algorithm;

   procedure Read_Header_Map
     (Data : Byte_Array; Context : Header_Use; Hdr : out Header_Map;
      IV : out CBOR.String_Ref; Next : out Offset; Status : out COSE_Status)
   is
      use CBOR;
      use CBOR.Decoding;
      Head : constant Decode_Result := Decode (Data);
      type Key_Range is record
         First, Last : Offset;
      end record;
      Seen : array (1 .. Max_Decode_Items) of Key_Range := [others => (0, 0)];
      Count : Natural range 0 .. Seen'Length := 0;
      Parsed : Header_Map := (others => <>);
      Parsed_IV : String_Ref := Null_Ref;
      Pos : Offset := Head.Next;
   begin
      Next := Data'First;
      Hdr := (others => <>);
      IV := Null_Ref;
      Status := COSE_Err_Invalid_Message;
      if Head.Status /= CBOR.OK or else Head.Item.Kind /= MT_Map then
         return;
      end if;
      loop
         pragma Loop_Variant (Increases => Count);
         pragma Loop_Invariant (Parsed.Crit_Count <= Max_Crit_Labels);
         pragma Loop_Invariant
           (for all I in 1 .. Count =>
              Seen (I).First in Data'Range and Seen (I).Last in Data'Range);
         if Data (Data'First) = 16#BF# then
            if Pos not in Data'Range then
               return;
            elsif Data (Pos) = 16#FF# then
               Pos := Pos + 1;
               exit;
            end if;
         else
            exit when UInt64 (Count) = Head.Item.Map_Count;
         end if;
         if Pos not in Data'Range or else Count = Seen'Length then
            return;
         end if;
         declare
            Key : constant Decode_Result := Decode (Data, Pos);
         begin
            if Key.Status /= CBOR.OK or else Key.Next <= Pos or else Key.Next > Data'Last then
               return;
            end if;
            case Key.Item.Kind is
               when MT_Unsigned_Integer | MT_Negative_Integer => null;
               when MT_Text_String =>
                  --  The decoder accepts shortest-form heads. Definite text
                  --  and integer labels can therefore be compared by encoding.
                  if Data (Pos) = 16#7F# or else Key.Item.TS_Ref.Length > Key.Next - Pos or else
                    not Is_Valid_UTF8 (Data (Key.Next - Key.Item.TS_Ref.Length .. Key.Next - 1))
                  then
                     return;
                  end if;
               when others => return;
            end case;
            for I in 1 .. Count loop
               if Data (Pos .. Key.Next - 1) = Data (Seen (I).First .. Seen (I).Last) then
                  return;
               end if;
            end loop;
            Count := Count + 1;
            Seen (Count) := (Pos, Key.Next - 1);
            declare
               --  Decode_All consumes one complete value, including nested
               --  extension maps, arrays, tags and indefinite-length values.
               Value : constant Decode_All_Result := Decode_All (Data (Key.Next .. Data'Last));
            begin
               if Value.Status /= CBOR.OK or else Value.Count < 1 then
                  Status := COSE_Err_CBOR_Decode;
                  return;
               end if;
               if Key.Item.Kind = MT_Unsigned_Integer then
                  case Key.Item.UInt_Value is
                     when Headers.Label_Alg =>
                        Parsed.Alg := Algorithm (Value.Items (1));
                        if Parsed.Alg = Alg_None and then Context = Body_Protected then
                           Status := COSE_Err_Invalid_Algorithm;
                           return;
                        end if;
                     when Headers.Label_Crit =>
                        if Context = Unprotected or else Value.Items (1).Kind /= MT_Array then
                           return;
                        end if;
                        for I in 2 .. Value.Count loop
                           pragma Loop_Invariant (Parsed.Crit_Count <= Max_Crit_Labels);
                           --  Decode_All includes the break as the last item.
                           exit when I = Value.Count and then Data (Key.Next) = 16#9F#;
                           --  Only the algorithm is processed as a critical
                           --  parameter, and only on a cryptographic body/signer.
                           if Context /= Body_Protected or else
                             Value.Items (I).Kind /= MT_Unsigned_Integer or else
                             Value.Items (I).UInt_Value /= Headers.Label_Alg
                           then
                              Status := COSE_Err_Critical_Unknown;
                              return;
                           end if;
                           if Parsed.Crit_Count >= Max_Crit_Labels then
                              return;
                           end if;
                           Parsed.Crit_Count := Parsed.Crit_Count + 1;
                           Parsed.Crit_Labels (Parsed.Crit_Count) := Headers.Label_Alg;
                        end loop;
                        if Parsed.Crit_Count = 0 then
                           return;
                        end if;
                     when Headers.Label_IV =>
                        if Context = Unprotected and then Value.Items (1).Kind = MT_Byte_String then
                           if Data (Key.Next) = 16#5F# then
                              return;
                           end if;
                           Parsed_IV := Value.Items (1).BS_Ref;
                        end if;
                     when others => null;
                  end case;
               end if;
               if Value.Next <= Key.Next or else Value.Next > Data'Last + 1 then
                  return;
               end if;
               Pos := Value.Next;
            end;
         end;
      end loop;
      if (Context /= Unprotected and then Pos /= Data'Last + 1) or else
        (Parsed.Crit_Count > 0 and then Parsed.Alg = Alg_None)
      then
         return;
      end if;
      Next := Pos;
      Hdr := Parsed;
      IV := Parsed_IV;
      Status := COSE_OK;
   end Read_Header_Map;

   procedure Read_Unprotected
     (Data : Byte_Array; R : CBOR.Decode_All_Result; Idx : in out CBOR.Item_Count;
      Hdr : out Header_Map; IV : out CBOR.String_Ref; Status : out COSE_Status)
   is
      Next : Offset;
   begin
      Hdr := (others => <>);
      IV := CBOR.Null_Ref;
      Status := COSE_Err_Invalid_Message;
      if Idx > R.Count or else R.Items (Idx).Head_Start not in Data'Range then
         return;
      end if;
      Read_Header_Map (Data (R.Items (Idx).Head_Start .. Data'Last), Unprotected, Hdr, IV, Next, Status);
      if Status /= COSE_OK then
         return;
      end if;
      --  All COSE structures have a field following the unprotected map.
      while Idx < R.Count and then R.Items (Idx).Head_Start < Next loop
         Idx := Idx + 1;
      end loop;
      if R.Items (Idx).Head_Start /= Next then
         Status := COSE_Err_Invalid_Message;
      end if;
   end Read_Unprotected;

   procedure Read_Unprotected
     (Data : Byte_Array; R : CBOR.Decode_All_Result; Idx : in out CBOR.Item_Count;
      Hdr : out Header_Map; Status : out COSE_Status)
   is
      IV : CBOR.String_Ref;
   begin
      Read_Unprotected (Data, R, Idx, Hdr, IV, Status);
   end Read_Unprotected;

   function Check_Headers
     (Encoded : Byte_Array; Length : Offset; Cached, Unprot : Header_Map;
      Context : Header_Use := Body_Protected) return COSE_Status
   is
      Parsed : Header_Map := (others => <>);
      IV : CBOR.String_Ref;
      Next : Offset;
      Status : COSE_Status;
   begin
      if Length < 0 or else Length > Encoded'Last or else Unprot.Crit_Count /= 0 then
         return COSE_Err_Invalid_Message;
      end if;
      if Length > 0 then
         Read_Header_Map (Encoded (1 .. Length), Context, Parsed, IV, Next, Status);
         if Status /= COSE_OK then
            return Status;
         end if;
      end if;
      if Parsed.Alg /= Cached.Alg then
         return COSE_Err_Invalid_Algorithm;
      elsif Parsed.Crit_Count /= Cached.Crit_Count then
         return COSE_Err_Invalid_Message;
      end if;
      for I in 1 .. Parsed.Crit_Count loop
         if Parsed.Crit_Labels (I) /= Cached.Crit_Labels (I) then
            return COSE_Err_Invalid_Message;
         end if;
      end loop;
      return COSE_OK;
   end Check_Headers;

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
