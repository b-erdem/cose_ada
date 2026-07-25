--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

with CBOR.Encoding;
with COSE.Codec_Utils;
with COSE.Headers;
with COSE.HMAC_SHA512;

package body COSE.Mac0 is

   pragma SPARK_Mode;
   use COSE.Codec_Utils;

   use type Interfaces.Unsigned_8;
   use type Byte;

   SHA512_Digest_Len : Offset renames COSE.HMAC_SHA512.Digest_Len;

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
      Status       : out COSE_Status;
      Alg          : Algorithm_Id := Alg_HS256)
   is
      Use_Alg : constant Algorithm_Id :=
        (if Alg = Alg_HS256 or Alg = Alg_HS512 then Alg else Alg_HS256);

      Prot_Buf : Byte_Array (1 .. Max_Protected_Len) := [others => 0];
      Prot_Len : Offset;
      S        : COSE_Status;

      Structure_Buf : Byte_Array (1 .. Max_Structure_Length) := [others => 0];
      Structure_Len : Offset;

      Tag_Digest_256 : HMAC_SHA256.HMAC_Digest;
   begin
      --  Reject unsupported algorithms
      if Alg /= Alg_HS256 and then Alg /= Alg_HS512 then
         Msg := (Protected_Header   => (Alg => Alg_None, Crit_Count => 0, Crit_Labels => [others => 0]),
                 Protected_Encoded  => [others => 0],
                 Protected_Len      => 0,
                 Unprotected_Header => (Alg => Alg_None, Crit_Count => 0, Crit_Labels => [others => 0]),
                 Payload            => [others => 0],
                 Payload_Length     => 0,
                 Tag                => [others => 0],
                 Tag_Length         => 0);
         Status := COSE_Err_Invalid_Algorithm;
         return;
      end if;

      --  Initialize output
      Msg := (Protected_Header   => (Alg => Use_Alg, Crit_Count => 0, Crit_Labels => [others => 0]),
              Protected_Encoded  => [others => 0],
              Protected_Len      => 0,
              Unprotected_Header => (Alg => Alg_None, Crit_Count => 0, Crit_Labels => [others => 0]),
              Payload            => [others => 0],
              Payload_Length     => 0,
              Tag                => [others => 0],
              Tag_Length         => 0);

      --  Step 1: Encode protected header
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

      --  Step 3: Compute HMAC over the Mac_structure CBOR
      if Use_Alg = Alg_HS512 then
         --  HMAC-SHA-512 → 64-byte tag
         COSE.HMAC_SHA512.Compute
           (Key     => Key,
            Message => Structure_Buf,
            Msg_Len => Structure_Len,
            Digest  => Msg.Tag (1 .. SHA512_Digest_Len));
         Msg.Tag_Length := SHA512_Digest_Len;
      else
         --  HMAC-SHA-256 → 32-byte tag
         if Structure_Len > 0
           and then Interfaces.Unsigned_64 (Structure_Len) <=
             SHA256.Max_Message_Bytes
               - Interfaces.Unsigned_64 (SHA256.Block_Length)
         then
            HMAC_SHA256.Compute
              (Key     => Key,
               Message => Structure_Buf (1 .. Structure_Len),
               Digest  => Tag_Digest_256);
         else
            Status := COSE_Err_Buffer_Too_Small;
            return;
         end if;

         Msg.Tag (1 .. SHA256.Digest_Length) :=
           Byte_Array (Tag_Digest_256);
         Msg.Tag_Length := SHA256.Digest_Length;
      end if;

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
      --  RFC 9052: algorithm is normally carried in the protected header.
      --  We consult the unprotected header ONLY when the protected header
      --  is absent (zero-length), which matches some RFC test vectors.
      --  Allowing an unprotected alg to override a present protected alg
      --  would permit downgrade: an attacker could flip the unprotected
      --  alg without invalidating the MAC (which covers only the protected
      --  bytes + payload).
      Msg_Alg : constant Algorithm_Id :=
        (if Msg.Protected_Header.Alg = Alg_HS256
           or Msg.Protected_Header.Alg = Alg_HS512
         then Msg.Protected_Header.Alg
         elsif Msg.Protected_Len = 0
           and then (Msg.Unprotected_Header.Alg = Alg_HS256
                     or Msg.Unprotected_Header.Alg = Alg_HS512)
         then Msg.Unprotected_Header.Alg
         else Alg_None);

      Structure_Buf : Byte_Array (1 .. Max_Structure_Length) := [others => 0];
      Structure_Len : Offset;
      S             : COSE_Status;
   begin
      --  Verify algorithm
      if Msg_Alg /= Alg_HS256 and then Msg_Alg /= Alg_HS512 then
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

      --  Recompute HMAC and compare
      if Msg_Alg = Alg_HS512 then
         --  HMAC-SHA-512 verification
         if Msg.Tag_Length /= SHA512_Digest_Len then
            Status := COSE_Err_Verification_Failed;
            return;
         end if;
         declare
            Expected : Byte_Array (1 .. SHA512_Digest_Len) := [others => 0];

            function CT_Equal
              (A, B : Byte_Array) return Boolean
              with Pre => A'First = 1
                          and then B'First = 1
                          and then A'Length = SHA512_Digest_Len
                          and then B'Length = SHA512_Digest_Len;
            pragma No_Inline (CT_Equal);

            function CT_Equal
              (A, B : Byte_Array) return Boolean
            is
               Diff : Byte := 0;
            begin
               for I in Offset range 1 .. SHA512_Digest_Len loop
                  Diff := Diff or (A (I) xor B (I));
               end loop;
               return Diff = 0;
            end CT_Equal;
         begin
            COSE.HMAC_SHA512.Compute
              (Key     => Key,
               Message => Structure_Buf,
               Msg_Len => Structure_Len,
               Digest  => Expected);
            if CT_Equal (Msg.Tag (1 .. SHA512_Digest_Len), Expected) then
               Status := COSE_OK;
            else
               Status := COSE_Err_Verification_Failed;
            end if;
         end;
      else
         --  HMAC-SHA-256 verification
         if Msg.Tag_Length /= SHA256.Digest_Length then
            Status := COSE_Err_Verification_Failed;
            return;
         end if;
         declare
            Expected_Tag : HMAC_SHA256.HMAC_Digest;
         begin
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

            if HMAC_SHA256.Equal
                 (HMAC_SHA256.HMAC_Digest
                    (Msg.Tag (1 .. SHA256.Digest_Length)),
                  Expected_Tag)
            then
               Status := COSE_OK;
            else
               Status := COSE_Err_Verification_Failed;
            end if;
         end;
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
      Msg := (Protected_Header   => (Alg => Alg_None, Crit_Count => 0, Crit_Labels => [others => 0]),
              Protected_Encoded  => [others => 0],
              Protected_Len      => 0,
              Unprotected_Header => (Alg => Alg_None, Crit_Count => 0, Crit_Labels => [others => 0]),
              Payload            => [others => 0],
              Payload_Length     => 0,
              Tag                => [others => 0],
              Tag_Length         => 0);

      --  Use Decode_All_Strict to reject trailing CBOR data
      declare
         R : constant Decode_All_Result := Decode_All_Strict (Data);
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
                  if Msg.Protected_Header.Alg = Alg_None then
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

         --  Element 2: unprotected header (map)
         Parse_Unprotected_Alg (R, Idx, Msg.Unprotected_Header, Status);
         if Status /= COSE_OK then
            return;
         end if;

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
