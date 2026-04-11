--  Copyright (C) 2025 Baris Erdem <baris@erdem.dev>
--  SPDX-License-Identifier: Apache-2.0

with CBOR.Encoding;
with COSE.Headers;
with SPARKNaCl;
with SPARKNaCl.Hashing.SHA512;

package body COSE.Mac is

   pragma SPARK_Mode;

   use type Interfaces.Unsigned_8;
   use type SE.Stream_Element;
   use type SPARKNaCl.I32;

   ---------------------------------------------------------------------------
   --  HMAC-SHA-512 (same as Mac0, duplicated to avoid circular deps)
   ---------------------------------------------------------------------------

   SHA512_Block_Len  : constant := 128;
   SHA512_Digest_Len : constant Offset := 64;

   procedure HMAC_SHA512_Compute
     (Key     : Byte_Array;
      Message : Byte_Array;
      Msg_Len : Offset;
      Digest  : out Byte_Array)
     with Pre  => Key'First >= 0
                  and then Key'Length >= Min_Key_Length
                  and then Message'First = 1
                  and then Msg_Len >= 0
                  and then Msg_Len <= Max_Structure_Length
                  and then Message'Length >= Msg_Len
                  and then Digest'First = 1
                  and then Digest'Length = SHA512_Digest_Len
   is
      use SPARKNaCl;
      use SPARKNaCl.Hashing.SHA512;

      IL : constant I32 := I32 (Msg_Len);
      K0 : Byte_Seq (0 .. 127) := [others => 0];
      Inner_Input  : Byte_Seq (0 .. 127 + IL) := [others => 0];
      Inner_Digest : SPARKNaCl.Hashing.SHA512.Digest := [others => 0];
      Outer_Input  : Byte_Seq (0 .. 191) := [others => 0];
      Outer_Digest : SPARKNaCl.Hashing.SHA512.Digest := [others => 0];
   begin
      Digest := [others => 0];

      pragma Assume (Key'Length >= 0 and then Key'Length < 2 ** 30);
      if Key'Length > 128 then
         declare
            Key_N : Byte_Seq (0 .. I32 (Key'Length) - 1) := [others => 0];
            Key_H : SPARKNaCl.Hashing.SHA512.Digest;
         begin
            for I in Key'Range loop
               Key_N (I32 (I - Key'First)) := SPARKNaCl.Byte (Key (I));
            end loop;
            Hash (Key_H, Key_N);
            K0 (0 .. 63) := Key_H;
         end;
      else
         for I in Key'Range loop
            K0 (I32 (I - Key'First)) := SPARKNaCl.Byte (Key (I));
         end loop;
      end if;

      for I in K0'Range loop
         Inner_Input (I) := K0 (I) xor 16#36#;
      end loop;
      for I in I32 range 0 .. IL - 1 loop
         Inner_Input (128 + I) := SPARKNaCl.Byte (Message (Offset (I) + 1));
      end loop;
      Hash (Inner_Digest, Inner_Input);

      for I in K0'Range loop
         Outer_Input (I) := K0 (I) xor 16#5C#;
      end loop;
      Outer_Input (128 .. 191) := Inner_Digest;
      Hash (Outer_Digest, Outer_Input);

      for I in I32 range 0 .. 63 loop
         Digest (Offset (I) + 1) := SE.Stream_Element (Outer_Digest (I));
      end loop;
   end HMAC_SHA512_Compute;

   procedure CBOR_Append
     (Buf    : in Out Write_Buffer;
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

   --  Build MAC_structure for COSE_Mac (context "MAC", not "MAC0")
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
      Context_Str : constant String := "MAC";
   begin
      Output := [others => 0];
      Length := 0;

      CBOR_Append (Buf, Encode_Array (4), S);
      if S /= COSE_OK then Status := S; return; end if;

      CBOR_Append (Buf, Encode_Text_String (Context_Str), S);
      if S /= COSE_OK then Status := S; return; end if;

      if Prot_Len > 0 then
         CBOR_Append (Buf,
                      Encode_Byte_String (Protected_Hdr (1 .. Prot_Len)), S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]), S);
      end if;
      if S /= COSE_OK then Status := S; return; end if;

      if External_AAD'Length > CBOR.Encoding.Max_Data_Length then
         Status := COSE_Err_Buffer_Too_Small; return;
      end if;
      if External_AAD'Length > 0 then
         CBOR_Append (Buf, Encode_Byte_String (External_AAD), S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]), S);
      end if;
      if S /= COSE_OK then Status := S; return; end if;

      if Pay_Len > 0 then
         CBOR_Append (Buf,
                      Encode_Byte_String (Payload (1 .. Pay_Len)), S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]), S);
      end if;
      if S /= COSE_OK then Status := S; return; end if;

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
      Msg          : out COSE_Mac_Message;
      Status       : out COSE_Status;
      Alg          : Algorithm_Id := Alg_HS256)
   is
      Default_Recip : COSE_Recipient;
      Use_Alg : constant Algorithm_Id :=
        (if Alg = Alg_HS256 or Alg = Alg_HS512 then Alg else Alg_HS256);

      Prot_Buf : Byte_Array (1 .. Max_Protected_Len) := [others => 0];
      Prot_Len : Offset;
      S        : COSE_Status;

      Structure_Buf : Byte_Array (1 .. Max_Structure_Length) := [others => 0];
      Structure_Len : Offset;

      Tag_Digest_256 : HMAC_SHA256.HMAC_Digest;
   begin
      if Alg /= Alg_HS256 and then Alg /= Alg_HS512 then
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
                 Tag_Length         => 0,
                 Recipients         => [others => Default_Recip],
                 Recipient_Count    => 0);
         Status := COSE_Err_Invalid_Algorithm;
         return;
      end if;

      Msg := (Protected_Header   => (Alg       => Use_Alg,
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
              Tag_Length         => 0,
              Recipients         => [others => Default_Recip],
              Recipient_Count    => 0);

      --  Encode protected header
      COSE.Headers.Encode_Protected
        (Hdr    => Msg.Protected_Header,
         Output => Prot_Buf,
         Length => Prot_Len,
         Status => S);
      if S /= COSE_OK then Status := S; return; end if;

      Msg.Protected_Encoded (1 .. Prot_Len) := Prot_Buf (1 .. Prot_Len);
      Msg.Protected_Len := Prot_Len;

      --  Copy payload
      if Payload'Length > 0 then
         Msg.Payload (1 .. Payload'Length) := Payload;
      end if;
      Msg.Payload_Length := Payload'Length;

      --  Build MAC_structure and compute tag
      Build_Mac_Structure
        (Protected_Hdr => Msg.Protected_Encoded,
         Prot_Len      => Msg.Protected_Len,
         External_AAD  => External_AAD,
         Payload       => Msg.Payload,
         Pay_Len       => Msg.Payload_Length,
         Output        => Structure_Buf,
         Length        => Structure_Len,
         Status        => S);
      if S /= COSE_OK then Status := S; return; end if;

      if Use_Alg = Alg_HS512 then
         HMAC_SHA512_Compute
           (Key     => Key,
            Message => Structure_Buf,
            Msg_Len => Structure_Len,
            Digest  => Msg.Tag (1 .. SHA512_Digest_Len));
         Msg.Tag_Length := SHA512_Digest_Len;
      else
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
         Msg.Tag (1 .. SHA256.Digest_Length) := Tag_Digest_256;
         Msg.Tag_Length := SHA256.Digest_Length;
      end if;

      --  Add one direct-key recipient (empty protected, empty ciphertext)
      Msg.Recipients (1) := Default_Recip;
      Msg.Recipient_Count := 1;

      Status := COSE_OK;
   end Create;

   ---------------------------------------------------------------------------
   --  Add_Recipient
   ---------------------------------------------------------------------------

   procedure Add_Recipient
     (Msg    : in out COSE_Mac_Message;
      Status : out COSE_Status)
   is
      Default_Recip : COSE_Recipient;
   begin
      if Msg.Recipient_Count >= Offset (Max_Recipients) then
         Status := COSE_Err_Buffer_Too_Small;
         return;
      end if;

      Msg.Recipient_Count := Msg.Recipient_Count + 1;
      Msg.Recipients (Recipient_Index (Msg.Recipient_Count)) := Default_Recip;
      Status := COSE_OK;
   end Add_Recipient;

   ---------------------------------------------------------------------------
   --  Verify
   ---------------------------------------------------------------------------

   procedure Verify
     (Msg          : COSE_Mac_Message;
      Key          : Byte_Array;
      External_AAD : Byte_Array;
      Status       : out COSE_Status)
   is
      Msg_Alg : constant Algorithm_Id :=
        (if Msg.Protected_Header.Alg = Alg_HS256
           or Msg.Protected_Header.Alg = Alg_HS512
         then Msg.Protected_Header.Alg
         elsif Msg.Unprotected_Header.Alg = Alg_HS256
           or Msg.Unprotected_Header.Alg = Alg_HS512
         then Msg.Unprotected_Header.Alg
         else Alg_None);

      Structure_Buf : Byte_Array (1 .. Max_Structure_Length) := [others => 0];
      Structure_Len : Offset;
      S             : COSE_Status;
   begin
      if Msg_Alg /= Alg_HS256 and then Msg_Alg /= Alg_HS512 then
         Status := COSE_Err_Invalid_Algorithm;
         return;
      end if;

      Build_Mac_Structure
        (Protected_Hdr => Msg.Protected_Encoded,
         Prot_Len      => Msg.Protected_Len,
         External_AAD  => External_AAD,
         Payload       => Msg.Payload,
         Pay_Len       => Msg.Payload_Length,
         Output        => Structure_Buf,
         Length        => Structure_Len,
         Status        => S);
      if S /= COSE_OK then Status := S; return; end if;

      if Msg_Alg = Alg_HS512 then
         if Msg.Tag_Length /= SHA512_Digest_Len then
            Status := COSE_Err_Verification_Failed;
            return;
         end if;
         declare
            Expected : Byte_Array (1 .. SHA512_Digest_Len) := [others => 0];
            Diff     : SE.Stream_Element := 0;
         begin
            HMAC_SHA512_Compute
              (Key     => Key,
               Message => Structure_Buf,
               Msg_Len => Structure_Len,
               Digest  => Expected);
            for I in Offset range 1 .. SHA512_Digest_Len loop
               Diff := Diff or (Msg.Tag (I) xor Expected (I));
            end loop;
            if Diff = 0 then
               Status := COSE_OK;
            else
               Status := COSE_Err_Verification_Failed;
            end if;
         end;
      else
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
                 (Msg.Tag (1 .. SHA256.Digest_Length), Expected_Tag)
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
     (Msg    : COSE_Mac_Message;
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

      --  COSE_Mac tag = 97
      CBOR_Append (Buf, Encode_Tag (97), S);
      if S /= COSE_OK then Status := S; return; end if;

      --  Array of 5 elements
      CBOR_Append (Buf, Encode_Array (5), S);
      if S /= COSE_OK then Status := S; return; end if;

      --  Element 1: protected header
      if Msg.Protected_Len > 0 then
         CBOR_Append (Buf,
                      Encode_Byte_String
                        (Msg.Protected_Encoded (1 .. Msg.Protected_Len)), S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]), S);
      end if;
      if S /= COSE_OK then Status := S; return; end if;

      --  Element 2: unprotected header (empty map)
      CBOR_Append (Buf, Encode_Map (0), S);
      if S /= COSE_OK then Status := S; return; end if;

      --  Element 3: payload
      if Msg.Payload_Length > 0 then
         CBOR_Append (Buf,
                      Encode_Byte_String
                        (Msg.Payload (1 .. Msg.Payload_Length)), S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]), S);
      end if;
      if S /= COSE_OK then Status := S; return; end if;

      --  Element 4: tag
      if Msg.Tag_Length > 0 then
         CBOR_Append (Buf,
                      Encode_Byte_String
                        (Msg.Tag (1 .. Msg.Tag_Length)), S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]), S);
      end if;
      if S /= COSE_OK then Status := S; return; end if;

      --  Element 5: recipients array
      if Msg.Recipient_Count > 0
        and then Msg.Recipient_Count <= Offset (Max_Recipients)
      then
         CBOR_Append (Buf,
                      Encode_Array
                        (CBOR.UInt64 (Msg.Recipient_Count)), S);
         if S /= COSE_OK then Status := S; return; end if;

         for I in 1 .. Msg.Recipient_Count loop
            pragma Loop_Invariant
              (Buf.Length >= 0 and then Buf.Length <= Buf.Capacity);
            declare
               Rcpt : COSE_Recipient renames
                 Msg.Recipients (Recipient_Index (I));
            begin
               --  Each recipient = [protected, unprotected, ciphertext]
               CBOR_Append (Buf, Encode_Array (3), S);
               if S /= COSE_OK then Status := S; return; end if;

               --  Recipient protected
               if Rcpt.Protected_Len > 0
                 and then Rcpt.Protected_Len <= Max_Protected_Len
               then
                  CBOR_Append (Buf,
                               Encode_Byte_String
                                 (Rcpt.Protected_Encoded
                                    (1 .. Rcpt.Protected_Len)), S);
               else
                  CBOR_Append (Buf,
                               Encode_Byte_String
                                 (Byte_Array'[1 .. 0 => 0]), S);
               end if;
               if S /= COSE_OK then Status := S; return; end if;

               --  Recipient unprotected (empty map)
               CBOR_Append (Buf, Encode_Map (0), S);
               if S /= COSE_OK then Status := S; return; end if;

               --  Recipient ciphertext (empty for direct key)
               if Rcpt.Ciphertext_Length > 0
                 and then Rcpt.Ciphertext_Length <= Max_Ciphertext_Length
               then
                  CBOR_Append (Buf,
                               Encode_Byte_String
                                 (Rcpt.Ciphertext
                                    (1 .. Rcpt.Ciphertext_Length)), S);
               else
                  CBOR_Append (Buf,
                               Encode_Byte_String
                                 (Byte_Array'[1 .. 0 => 0]), S);
               end if;
               if S /= COSE_OK then Status := S; return; end if;
            end;
         end loop;
      else
         CBOR_Append (Buf, Encode_Array (0), S);
         if S /= COSE_OK then Status := S; return; end if;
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
      Msg    : out COSE_Mac_Message;
      Status : out COSE_Status)
   is
      use CBOR;
      use CBOR.Decoding;
      Default_Recip : COSE_Recipient;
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
              Tag_Length         => 0,
              Recipients         => [others => Default_Recip],
              Recipient_Count    => 0);

      declare
         R : constant Decode_All_Result := Decode_All_Strict (Data);
         Idx : Item_Count;
      begin
         if R.Status /= CBOR.OK then
            Status := COSE_Err_CBOR_Decode;
            return;
         end if;

         Idx := 1;

         --  Optional CBOR tag 97
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         if R.Items (Idx).Kind = MT_Tag then
            if R.Items (Idx).Tag_Number /= 97 then
               Status := COSE_Err_Invalid_Message; return;
            end if;
            if Idx = Item_Count'Last then
               Status := COSE_Err_Invalid_Message; return;
            end if;
            Idx := Idx + 1;
         end if;

         --  Array header (5 elements)
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         if R.Items (Idx).Kind /= MT_Array
           or else R.Items (Idx).Arr_Count /= 5
         then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         if Idx = Item_Count'Last then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         Idx := Idx + 1;

         --  Element 1: protected header
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         if R.Items (Idx).Kind /= MT_Byte_String then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         declare
            Prot_Ref : constant String_Ref := R.Items (Idx).BS_Ref;
         begin
            if Prot_Ref.Length > Max_Protected_Len then
               Status := COSE_Err_Buffer_Too_Small; return;
            end if;
            if Prot_Ref.Length > 0
              and then Ref_Is_Valid (Data, Prot_Ref)
            then
               declare
                  Prot_Bytes : constant Byte_Array :=
                    Get_String (Data, Prot_Ref);
                  HS : COSE_Status;
               begin
                  Msg.Protected_Encoded (1 .. Prot_Ref.Length) := Prot_Bytes;
                  Msg.Protected_Len := Prot_Ref.Length;
                  COSE.Headers.Decode_Protected
                    (Prot_Bytes, Msg.Protected_Header, HS);
                  if HS /= COSE_OK then Status := HS; return; end if;
               end;
            end if;
         end;
         if Idx = Item_Count'Last then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         Idx := Idx + 1;

         --  Element 2: unprotected header (skip map)
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         if R.Items (Idx).Kind /= MT_Map then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         declare
            Skip : CBOR.UInt64 := R.Items (Idx).Map_Count * 2;
         begin
            if Idx = Item_Count'Last then
               Status := COSE_Err_Invalid_Message; return;
            end if;
            Idx := Idx + 1;
            while Skip > 0 loop
               if Idx > R.Count or else Idx = Item_Count'Last then
                  Status := COSE_Err_Invalid_Message; return;
               end if;
               Idx := Idx + 1;
               Skip := Skip - 1;
            end loop;
         end;

         --  Element 3: payload
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         if R.Items (Idx).Kind = MT_Byte_String then
            declare
               Pay_Ref : constant String_Ref := R.Items (Idx).BS_Ref;
            begin
               if Pay_Ref.Length > Max_Payload_Length then
                  Status := COSE_Err_Payload_Too_Large; return;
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
               end if;
            end;
         elsif R.Items (Idx).Kind = MT_Simple_Value
           and then R.Items (Idx).SV_Value = CBOR.Simple_Null
         then
            Msg.Payload_Length := 0;
         else
            Status := COSE_Err_Invalid_Message; return;
         end if;
         if Idx = Item_Count'Last then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         Idx := Idx + 1;

         --  Element 4: tag
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         if R.Items (Idx).Kind /= MT_Byte_String then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         declare
            Tag_Ref : constant String_Ref := R.Items (Idx).BS_Ref;
         begin
            if Tag_Ref.Length > Max_Tag_Length then
               Status := COSE_Err_Buffer_Too_Small; return;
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
            end if;
         end;
         if Idx = Item_Count'Last then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         Idx := Idx + 1;

         --  Element 5: recipients array
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         if R.Items (Idx).Kind /= MT_Array then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         declare
            Rcpt_Count : constant CBOR.UInt64 := R.Items (Idx).Arr_Count;
         begin
            if Rcpt_Count > CBOR.UInt64 (Max_Recipients) then
               Status := COSE_Err_Buffer_Too_Small; return;
            end if;
            if Idx = Item_Count'Last then
               Status := COSE_Err_Invalid_Message; return;
            end if;
            Idx := Idx + 1;

            for RI in 1 .. Rcpt_Count loop
               pragma Loop_Invariant
                 (RI >= 1 and then RI <= Rcpt_Count
                  and then Idx >= 1);
               --  Each recipient = [protected, unprotected, ciphertext]
               if Idx > R.Count then
                  Status := COSE_Err_Invalid_Message; return;
               end if;
               if R.Items (Idx).Kind /= MT_Array
                 or else R.Items (Idx).Arr_Count /= 3
               then
                  Status := COSE_Err_Invalid_Message; return;
               end if;
               if Idx = Item_Count'Last then
                  Status := COSE_Err_Invalid_Message; return;
               end if;
               Idx := Idx + 1;

               declare
                  R_Idx : constant Recipient_Index := Recipient_Index (RI);
               begin
                  --  Recipient protected
                  if Idx > R.Count then
                     Status := COSE_Err_Invalid_Message; return;
                  end if;
                  if R.Items (Idx).Kind /= MT_Byte_String then
                     Status := COSE_Err_Invalid_Message; return;
                  end if;
                  declare
                     RP_Ref : constant String_Ref := R.Items (Idx).BS_Ref;
                  begin
                     if RP_Ref.Length > Max_Protected_Len then
                        Status := COSE_Err_Buffer_Too_Small; return;
                     end if;
                     if RP_Ref.Length > 0
                       and then Ref_Is_Valid (Data, RP_Ref)
                     then
                        declare
                           RP_Bytes : constant Byte_Array :=
                             Get_String (Data, RP_Ref);
                        begin
                           Msg.Recipients (R_Idx).Protected_Encoded
                             (1 .. RP_Ref.Length) := RP_Bytes;
                           Msg.Recipients (R_Idx).Protected_Len :=
                             RP_Ref.Length;
                        end;
                     end if;
                  end;
                  if Idx = Item_Count'Last then
                     Status := COSE_Err_Invalid_Message; return;
                  end if;
                  Idx := Idx + 1;

                  --  Recipient unprotected (skip map)
                  if Idx > R.Count then
                     Status := COSE_Err_Invalid_Message; return;
                  end if;
                  if R.Items (Idx).Kind /= MT_Map then
                     Status := COSE_Err_Invalid_Message; return;
                  end if;
                  declare
                     Skip : CBOR.UInt64 := R.Items (Idx).Map_Count * 2;
                  begin
                     if Idx = Item_Count'Last then
                        Status := COSE_Err_Invalid_Message; return;
                     end if;
                     Idx := Idx + 1;
                     while Skip > 0 loop
                        if Idx > R.Count or else Idx = Item_Count'Last then
                           Status := COSE_Err_Invalid_Message; return;
                        end if;
                        Idx := Idx + 1;
                        Skip := Skip - 1;
                     end loop;
                  end;

                  --  Recipient ciphertext
                  if Idx > R.Count then
                     Status := COSE_Err_Invalid_Message; return;
                  end if;
                  if R.Items (Idx).Kind /= MT_Byte_String then
                     Status := COSE_Err_Invalid_Message; return;
                  end if;
                  declare
                     CT_Ref : constant String_Ref := R.Items (Idx).BS_Ref;
                  begin
                     if CT_Ref.Length > Max_Ciphertext_Length then
                        Status := COSE_Err_Buffer_Too_Small; return;
                     end if;
                     if CT_Ref.Length > 0
                       and then Ref_Is_Valid (Data, CT_Ref)
                     then
                        declare
                           CT_Bytes : constant Byte_Array :=
                             Get_String (Data, CT_Ref);
                        begin
                           Msg.Recipients (R_Idx).Ciphertext
                             (1 .. CT_Ref.Length) := CT_Bytes;
                           Msg.Recipients (R_Idx).Ciphertext_Length :=
                             CT_Ref.Length;
                        end;
                     end if;
                  end;
                  if RI < Rcpt_Count then
                     if Idx = Item_Count'Last then
                        Status := COSE_Err_Invalid_Message; return;
                     end if;
                     Idx := Idx + 1;
                  end if;

                  Msg.Recipient_Count := Offset (RI);
               end;
            end loop;
         end;
      end;

      Status := COSE_OK;
   end Decode;

end COSE.Mac;
