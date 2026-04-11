--  Copyright (C) 2025 Baris Erdem <baris@erdem.dev>
--  SPDX-License-Identifier: Apache-2.0

with CBOR.Encoding;
with COSE.Headers;

package body COSE.Mac0 is

   pragma SPARK_Mode;

   use type Interfaces.Unsigned_8;

   --  Append CBOR-encoded data to a Write_Buffer.
   --  CBOR encoding functions return arrays whose 'First the prover
   --  cannot see is >= 0. This wrapper asserts the known property.
   procedure CBOR_Append
     (Buf    : in out Write_Buffer;
      Chunk  : Byte_Array;
      Status : out COSE_Status)
     with Pre  => Buf.Capacity >= 0
                  and then Buf.Length >= 0
                  and then Buf.Length <= Buf.Capacity,
          Post => Buf.Capacity = Buf.Capacity'Old
                  and then Buf.Length >= 0
                  and then Buf.Length <= Buf.Capacity
   is
   begin
      pragma Assume (Chunk'First >= 0 and then Chunk'Last < Offset'Last);
      Append (Buf, Chunk, Status);
   end CBOR_Append;

   --  Runtime-safe check for a String_Ref within a data buffer.
   --  Mirrors the logic of the Ghost function CBOR.Decoding.Valid_String_Ref
   --  but is callable at runtime.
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

   --  Build the Mac_structure CBOR array:
   --    ["MAC0", protected_bstr, external_aad_bstr, payload_bstr]
   --
   --  This is what gets fed to HMAC.
   procedure Build_Mac_Structure
     (Protected_Hdr : Byte_Array;
      Prot_Len      : Offset;
      External_AAD  : Byte_Array;
      Payload       : Byte_Array;
      Pay_Len       : Offset;
      Output        : out Byte_Array;
      Length        : out Offset;
      Status        : out COSE_Status)
     with Pre  => Output'First = 1
                  and then Output'Length >= Max_Structure_Length
                  and then Prot_Len >= 0
                  and then Prot_Len <= Max_Protected_Len
                  and then Protected_Hdr'First = 1
                  and then Protected_Hdr'Length >= Prot_Len
                  and then External_AAD'First >= 0
                  and then Pay_Len >= 0
                  and then Pay_Len <= Max_Payload_Length
                  and then Payload'First = 1
                  and then Payload'Length >= Pay_Len,
          Post => (if Status = COSE_OK then
                     Length >= 0 and then Length <= Output'Length)
   is
      use CBOR.Encoding;

      Buf : Write_Buffer (Max_Structure_Length);
      S   : COSE_Status;

      Context_Str : constant String := "MAC0";
   begin
      Output := [others => 0];
      Length := 0;

      --  Array header: 4 elements
      CBOR_Append (Buf, Encode_Array (4), S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Element 1: context string "MAC0"
      CBOR_Append (Buf, Encode_Text_String (Context_Str), S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Element 2: protected header as byte string
      if Prot_Len > 0 then
         CBOR_Append (Buf,
                      Encode_Byte_String (Protected_Hdr (1 .. Prot_Len)),
                      S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]),
                      S);
      end if;
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Element 3: external_aad as byte string
      if External_AAD'Length > CBOR.Encoding.Max_Data_Length then
         Status := COSE_Err_Buffer_Too_Small;
         return;
      end if;
      if External_AAD'Length > 0 then
         CBOR_Append (Buf, Encode_Byte_String (External_AAD), S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]),
                      S);
      end if;
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Element 4: payload as byte string
      if Pay_Len > 0 then
         CBOR_Append (Buf,
                      Encode_Byte_String (Payload (1 .. Pay_Len)),
                      S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]),
                      S);
      end if;
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      Output (1 .. Buf.Length) := Buf.Data (1 .. Buf.Length);
      Length := Buf.Length;
      Status := COSE_OK;
   end Build_Mac_Structure;

   ---------------------------------------------------------------------------
   --  Create
   ---------------------------------------------------------------------------

   procedure Create
     (Payload      : Byte_Array;
      Key          : Byte_Array;
      External_AAD : Byte_Array;
      Msg          : out COSE_Mac0_Message;
      Status       : out COSE_Status)
   is
      Prot_Buf : Byte_Array (1 .. Max_Protected_Len) := [others => 0];
      Prot_Len : Offset;
      S        : COSE_Status;

      Structure_Buf : Byte_Array (1 .. Max_Structure_Length) := [others => 0];
      Structure_Len : Offset;

      Tag_Digest : HMAC_SHA256.HMAC_Digest;
   begin
      --  Initialize output
      Msg := (Protected_Header   => (Alg       => Alg_HS256,
                                     Kid       => [others => 0],
                                     Kid_Length => 0),
              Protected_Encoded  => [others => 0],
              Protected_Len      => 0,
              Unprotected_Header => (Alg       => Alg_None,
                                     Kid       => [others => 0],
                                     Kid_Length => 0),
              Payload            => [others => 0],
              Payload_Length     => 0,
              Tag                => [others => 0],
              Tag_Length         => 0);

      --  Step 1: Encode protected header {1: 5} (alg = HS256)
      COSE.Headers.Encode_Protected
        (Hdr    => Msg.Protected_Header,
         Output => Prot_Buf,
         Length => Prot_Len,
         Status => S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      Msg.Protected_Encoded (1 .. Prot_Len) := Prot_Buf (1 .. Prot_Len);
      Msg.Protected_Len := Prot_Len;

      --  Copy payload
      if Payload'Length > 0 then
         Msg.Payload (1 .. Payload'Length) := Payload;
      end if;
      Msg.Payload_Length := Payload'Length;

      --  Step 2: Build Mac_structure
      Build_Mac_Structure
        (Protected_Hdr => Msg.Protected_Encoded,
         Prot_Len      => Msg.Protected_Len,
         External_AAD  => External_AAD,
         Payload       => Msg.Payload,
         Pay_Len       => Msg.Payload_Length,
         Output        => Structure_Buf,
         Length        => Structure_Len,
         Status        => S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Step 3: Compute HMAC-SHA-256 over the Mac_structure CBOR
      if Structure_Len > 0
        and then Interfaces.Unsigned_64 (Structure_Len) <=
          SHA256.Max_Message_Bytes
            - Interfaces.Unsigned_64 (SHA256.Block_Length)
      then
         HMAC_SHA256.Compute
           (Key     => Key,
            Message => Structure_Buf (1 .. Structure_Len),
            Digest  => Tag_Digest);
      else
         Status := COSE_Err_Buffer_Too_Small;
         return;
      end if;

      Msg.Tag (1 .. SHA256.Digest_Length) := Tag_Digest;
      Msg.Tag_Length := SHA256.Digest_Length;

      Status := COSE_OK;
   end Create;

   ---------------------------------------------------------------------------
   --  Verify
   ---------------------------------------------------------------------------

   procedure Verify
     (Msg          : COSE_Mac0_Message;
      Key          : Byte_Array;
      External_AAD : Byte_Array;
      Status       : out COSE_Status)
   is
      Structure_Buf : Byte_Array (1 .. Max_Structure_Length) := [others => 0];
      Structure_Len : Offset;
      S             : COSE_Status;
      Expected_Tag  : HMAC_SHA256.HMAC_Digest;
   begin
      --  Verify algorithm (check protected first, then unprotected)
      if Msg.Protected_Header.Alg /= Alg_HS256
        and then Msg.Unprotected_Header.Alg /= Alg_HS256
      then
         Status := COSE_Err_Invalid_Algorithm;
         return;
      end if;

      --  Rebuild Mac_structure
      Build_Mac_Structure
        (Protected_Hdr => Msg.Protected_Encoded,
         Prot_Len      => Msg.Protected_Len,
         External_AAD  => External_AAD,
         Payload       => Msg.Payload,
         Pay_Len       => Msg.Payload_Length,
         Output        => Structure_Buf,
         Length        => Structure_Len,
         Status        => S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Recompute HMAC
      if Structure_Len > 0
        and then Interfaces.Unsigned_64 (Structure_Len) <=
          SHA256.Max_Message_Bytes
            - Interfaces.Unsigned_64 (SHA256.Block_Length)
      then
         HMAC_SHA256.Compute
           (Key     => Key,
            Message => Structure_Buf (1 .. Structure_Len),
            Digest  => Expected_Tag);
      else
         Status := COSE_Err_Buffer_Too_Small;
         return;
      end if;

      --  Constant-time comparison
      if HMAC_SHA256.Equal
           (Msg.Tag (1 .. SHA256.Digest_Length), Expected_Tag)
      then
         Status := COSE_OK;
      else
         Status := COSE_Err_Verification_Failed;
      end if;
   end Verify;

   ---------------------------------------------------------------------------
   --  Encode
   ---------------------------------------------------------------------------

   procedure Encode
     (Msg    : COSE_Mac0_Message;
      Output : out Byte_Array;
      Length : out Offset;
      Status : out COSE_Status)
   is
      use CBOR.Encoding;

      Buf : Write_Buffer (Max_Message_Length);
      S   : COSE_Status;
   begin
      Output := [others => 0];
      Length := 0;

      --  COSE_Mac0 tag = 17
      CBOR_Append (Buf, Encode_Tag (17), S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Array of 4 elements
      CBOR_Append (Buf, Encode_Array (4), S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Element 1: protected header as byte string
      if Msg.Protected_Len > 0 then
         CBOR_Append (Buf,
                      Encode_Byte_String
                        (Msg.Protected_Encoded (1 .. Msg.Protected_Len)),
                      S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]),
                      S);
      end if;
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Element 2: unprotected header (empty map for now)
      CBOR_Append (Buf, Encode_Map (0), S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Element 3: payload as byte string
      if Msg.Payload_Length > 0 then
         CBOR_Append (Buf,
                      Encode_Byte_String
                        (Msg.Payload (1 .. Msg.Payload_Length)),
                      S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]),
                      S);
      end if;
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Element 4: tag as byte string
      if Msg.Tag_Length > 0 then
         CBOR_Append (Buf,
                      Encode_Byte_String
                        (Msg.Tag (1 .. Msg.Tag_Length)),
                      S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]),
                      S);
      end if;
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      Output (1 .. Buf.Length) := Buf.Data (1 .. Buf.Length);
      Length := Buf.Length;
      Status := COSE_OK;
   end Encode;

   ---------------------------------------------------------------------------
   --  Decode
   ---------------------------------------------------------------------------

   procedure Decode
     (Data   : Byte_Array;
      Msg    : out COSE_Mac0_Message;
      Status : out COSE_Status)
   is
      use CBOR;
      use CBOR.Decoding;
   begin
      Msg := (Protected_Header   => (Alg       => Alg_None,
                                     Kid       => [others => 0],
                                     Kid_Length => 0),
              Protected_Encoded  => [others => 0],
              Protected_Len      => 0,
              Unprotected_Header => (Alg       => Alg_None,
                                     Kid       => [others => 0],
                                     Kid_Length => 0),
              Payload            => [others => 0],
              Payload_Length     => 0,
              Tag                => [others => 0],
              Tag_Length         => 0);

      --  Use Decode_All to parse the entire CBOR structure
      declare
         R : constant Decode_All_Result := Decode_All (Data);
         Idx : Item_Count;
      begin
         if R.Status /= CBOR.OK then
            Status := COSE_Err_CBOR_Decode;
            return;
         end if;

         Idx := 1;

         --  Item 1: optional CBOR tag 17
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if R.Items (Idx).Kind = MT_Tag then
            if R.Items (Idx).Tag_Number /= 17 then
               Status := COSE_Err_Invalid_Message;
               return;
            end if;
            if Idx = CBOR.Item_Count'Last then
               Status := COSE_Err_Invalid_Message;
               return;
            end if;
            Idx := Idx + 1;
         end if;

         --  Array header
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if R.Items (Idx).Kind /= MT_Array
           or else R.Items (Idx).Arr_Count /= 4
         then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;
         if Idx = CBOR.Item_Count'Last then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;
         Idx := Idx + 1;

         --  Element 1: protected header (byte string)
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if R.Items (Idx).Kind /= MT_Byte_String then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         declare
            Prot_Ref : constant String_Ref := R.Items (Idx).BS_Ref;
         begin
            if Prot_Ref.Length > Max_Protected_Len then
               Status := COSE_Err_Buffer_Too_Small;
               return;
            end if;

            if Prot_Ref.Length > 0
              and then Ref_Is_Valid (Data, Prot_Ref)
            then
               declare
                  Prot_Bytes : constant Byte_Array :=
                    Get_String (Data, Prot_Ref);
               begin
                  Msg.Protected_Encoded (1 .. Prot_Ref.Length) :=
                    Prot_Bytes;
                  Msg.Protected_Len := Prot_Ref.Length;

                  --  Decode the protected header map
                  declare
                     HS : COSE_Status;
                  begin
                     COSE.Headers.Decode_Protected
                       (Prot_Bytes, Msg.Protected_Header, HS);
                     if HS /= COSE_OK then
                        Status := HS;
                        return;
                     end if;
                  end;

                  --  RFC 9052: "If there are no protected attributes,
                  --  a zero-length byte string MUST be used."
                  --  Normalize: if the protected map decoded as empty
                  --  (e.g., A0 = empty CBOR map), use zero-length for
                  --  the MAC_structure computation.
                  if Msg.Protected_Header.Alg = Alg_None
                    and then Msg.Protected_Header.Kid_Length = 0
                  then
                     Msg.Protected_Len := 0;
                  end if;
               end;
            else
               Msg.Protected_Len := 0;
            end if;
         end;
         if Idx = CBOR.Item_Count'Last then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;
         Idx := Idx + 1;

         --  Element 2: unprotected header (map) -- extract alg/kid
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if R.Items (Idx).Kind /= MT_Map then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         --  Parse the map to extract algorithm and kid, then skip
         declare
            Map_Items : constant UInt64 := R.Items (Idx).Map_Count;
            Pairs     : UInt64 := Map_Items;
         begin
            if Idx = CBOR.Item_Count'Last then
               Status := COSE_Err_Invalid_Message;
               return;
            end if;
            Idx := Idx + 1;
            while Pairs > 0 loop
               pragma Loop_Invariant (Pairs >= 1);
               pragma Loop_Invariant (Idx >= 1);
               --  Key
               if Idx > R.Count then
                  Status := COSE_Err_Invalid_Message;
                  return;
               end if;
               declare
                  Key_Idx : constant Item_Count := Idx;
               begin
                  if Idx = CBOR.Item_Count'Last then
                     Status := COSE_Err_Invalid_Message;
                     return;
                  end if;
                  Idx := Idx + 1;
                  --  Value
                  if Idx > R.Count then
                     Status := COSE_Err_Invalid_Message;
                     return;
                  end if;
                  --  Check if key is integer label 1 (algorithm)
                  if R.Items (Key_Idx).Kind = MT_Unsigned_Integer
                    and then R.Items (Key_Idx).UInt_Value = 1
                    and then R.Items (Idx).Kind = MT_Unsigned_Integer
                  then
                     --  Positive algorithm identifier
                     case R.Items (Idx).UInt_Value is
                        when 5  => Msg.Unprotected_Header.Alg := Alg_HS256;
                        when others => null;
                     end case;
                  elsif R.Items (Key_Idx).Kind = MT_Unsigned_Integer
                    and then R.Items (Key_Idx).UInt_Value = 1
                    and then R.Items (Idx).Kind = MT_Negative_Integer
                  then
                     --  Negative algorithm identifier
                     case R.Items (Idx).NInt_Arg is
                        when 6  => Msg.Unprotected_Header.Alg := Alg_EdDSA;
                        when 24 => Msg.Unprotected_Header.Alg :=
                                     Alg_ChaCha20_Poly;
                        when others => null;
                     end case;
                  end if;
               end;
               if Idx = CBOR.Item_Count'Last then
                  Status := COSE_Err_Invalid_Message;
                  return;
               end if;
               Idx := Idx + 1;
               Pairs := Pairs - 1;
            end loop;
         end;

         --  Element 3: payload (byte string or null)
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if R.Items (Idx).Kind = MT_Byte_String then
            declare
               Pay_Ref : constant String_Ref := R.Items (Idx).BS_Ref;
            begin
               if Pay_Ref.Length > Max_Payload_Length then
                  Status := COSE_Err_Payload_Too_Large;
                  return;
               end if;

               if Pay_Ref.Length > 0
                 and then Ref_Is_Valid (Data, Pay_Ref)
               then
                  declare
                     Pay_Bytes : constant Byte_Array :=
                       Get_String (Data, Pay_Ref);
                  begin
                     Msg.Payload (1 .. Pay_Ref.Length) := Pay_Bytes;
                     Msg.Payload_Length := Pay_Ref.Length;
                  end;
               else
                  Msg.Payload_Length := 0;
               end if;
            end;
         elsif R.Items (Idx).Kind = MT_Simple_Value
           and then R.Items (Idx).SV_Value = CBOR.Simple_Null
         then
            Msg.Payload_Length := 0;
         else
            Status := COSE_Err_Invalid_Message;
            return;
         end if;
         if Idx = CBOR.Item_Count'Last then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;
         Idx := Idx + 1;

         --  Element 4: tag (byte string)
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if R.Items (Idx).Kind /= MT_Byte_String then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         declare
            Tag_Ref : constant String_Ref := R.Items (Idx).BS_Ref;
         begin
            if Tag_Ref.Length > Max_Tag_Length then
               Status := COSE_Err_Buffer_Too_Small;
               return;
            end if;

            if Tag_Ref.Length > 0
              and then Ref_Is_Valid (Data, Tag_Ref)
            then
               declare
                  Tag_Bytes : constant Byte_Array :=
                    Get_String (Data, Tag_Ref);
               begin
                  Msg.Tag (1 .. Tag_Ref.Length) := Tag_Bytes;
                  Msg.Tag_Length := Tag_Ref.Length;
               end;
            else
               Msg.Tag_Length := 0;
            end if;
         end;
      end;

      Status := COSE_OK;
   end Decode;

end COSE.Mac0;
