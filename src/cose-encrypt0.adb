--  Copyright (C) 2025 Baris Erdem <baris@erdem.dev>
--  SPDX-License-Identifier: Apache-2.0

with CBOR.Encoding;
with COSE.Headers;
with SPARKNaCl;
with SPARKNaCl.Core;
with SPARKNaCl.Secretbox;

package body COSE.Encrypt0 is

   pragma SPARK_Mode;

   use type Interfaces.Unsigned_8;
   use type CBOR.Decode_Status;
   use type CBOR.Major_Type;
   use type SPARKNaCl.I32;
   use type SPARKNaCl.I64;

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

   ---------------------------------------------------------------------------
   --  Byte conversion helpers
   ---------------------------------------------------------------------------

   procedure SE_To_Byte_Seq
     (Src : Byte_Array;
      Dst : out SPARKNaCl.Byte_Seq)
     with Pre => Src'Length = Dst'Length
   is
   begin
      Dst := [others => 0];
      if Src'Length = 0 then
         return;
      end if;
      declare
         J : SPARKNaCl.N32 := Dst'First;
      begin
         for I in Src'Range loop
            pragma Loop_Invariant (J >= Dst'First and then J <= Dst'Last);
            Dst (J) := SPARKNaCl.Byte (Src (I));
            if J < Dst'Last then
               J := J + 1;
            end if;
         end loop;
      end;
   end SE_To_Byte_Seq;

   procedure Byte_Seq_To_SE
     (Src : SPARKNaCl.Byte_Seq;
      Dst : out Byte_Array)
     with Pre => Src'Length = Dst'Length
   is
   begin
      Dst := [others => 0];
      if Src'Length = 0 then
         return;
      end if;
      declare
         J : Offset := Dst'First;
      begin
         for I in Src'Range loop
            pragma Loop_Invariant (J >= Dst'First and then J <= Dst'Last);
            Dst (J) := Ada.Streams.Stream_Element (Src (I));
            if J < Dst'Last then
               J := J + 1;
            end if;
         end loop;
      end;
   end Byte_Seq_To_SE;

   ---------------------------------------------------------------------------
   --  Build Enc_structure CBOR array:
   --    ["Encrypt0", protected_bstr, external_aad_bstr]
   --
   --  This is the AAD input to the AEAD algorithm.
   ---------------------------------------------------------------------------

   procedure Build_Enc_Structure
     (Protected_Hdr : Byte_Array;
      Prot_Len      : Offset;
      External_AAD  : Byte_Array;
      Output        : out Byte_Array;
      Length        : out Offset;
      Status        : out COSE_Status)
     with Pre  => Output'First = 1
                  and then Output'Length >= Max_Structure_Length
                  and then Prot_Len >= 0
                  and then Prot_Len <= Max_Protected_Len
                  and then Protected_Hdr'First = 1
                  and then Protected_Hdr'Length >= Prot_Len
                  and then External_AAD'First >= 0,
          Post => (if Status = COSE_OK then
                     Length >= 0 and then Length <= Output'Length)
   is
      use CBOR.Encoding;

      Buf : Write_Buffer (Max_Structure_Length);
      S   : COSE_Status;

      Context_Str : constant String := "Encrypt0";
   begin
      Output := [others => 0];
      Length := 0;

      --  Array header: 3 elements
      CBOR_Append (Buf, Encode_Array (3), S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Element 1: context string "Encrypt0"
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

      Output (1 .. Buf.Length) := Buf.Data (1 .. Buf.Length);
      Length := Buf.Length;
      Status := COSE_OK;
   end Build_Enc_Structure;

   ---------------------------------------------------------------------------
   --  Create
   ---------------------------------------------------------------------------

   procedure Create
     (Payload      : Byte_Array;
      Key          : Byte_Array;
      Nonce        : Byte_Array;
      External_AAD : Byte_Array;
      Msg          : out COSE_Encrypt0_Message;
      Status       : out COSE_Status)
   is
      Prot_Buf : Byte_Array (1 .. Max_Protected_Len) := [others => 0];
      Prot_Len : Offset;
      S        : COSE_Status;

      AAD_Buf : Byte_Array (1 .. Max_Structure_Length) := [others => 0];
      AAD_Len : Offset;
   begin
      --  Initialize output
      Msg := (Protected_Header   => (Alg       => Alg_ChaCha20_Poly,
                                     Kid       => [others => 0],
                                     Kid_Length => 0),
              Protected_Encoded  => [others => 0],
              Protected_Len      => 0,
              Unprotected_Header => (Alg       => Alg_None,
                                     Kid       => [others => 0],
                                     Kid_Length => 0),
              IV                 => [others => 0],
              IV_Length          => 0,
              Ciphertext         => [others => 0],
              Ciphertext_Length  => 0);

      --  Step 1: Encode protected header {1: 24}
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

      --  Store IV (nonce)
      Msg.IV (1 .. ChaCha20_Nonce_Len) := Nonce;
      Msg.IV_Length := ChaCha20_Nonce_Len;

      --  Step 2: Build Enc_structure (AAD for AEAD)
      Build_Enc_Structure
        (Protected_Hdr => Msg.Protected_Encoded,
         Prot_Len      => Msg.Protected_Len,
         External_AAD  => External_AAD,
         Output        => AAD_Buf,
         Length        => AAD_Len,
         Status        => S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Step 3: Encrypt with ChaCha20-Poly1305
      if Payload'Length > Offset (SPARKNaCl.N32'Last)
        or else AAD_Len > Offset (SPARKNaCl.N32'Last)
      then
         Status := COSE_Err_Buffer_Too_Small;
         return;
      end if;

      declare
         P_Len : constant SPARKNaCl.N32 :=
           SPARKNaCl.N32 (Payload'Length);

         --  Check combined size fits in SPARKNaCl constraints
         A_Len : constant SPARKNaCl.N32 :=
           SPARKNaCl.N32 (AAD_Len);

         P_Buf : SPARKNaCl.Byte_Seq (0 .. P_Len - 1) :=
           [others => 0];
         C_Buf : SPARKNaCl.Byte_Seq (0 .. P_Len - 1) :=
           [others => 0];
         A_Buf : SPARKNaCl.Byte_Seq (0 .. A_Len - 1) :=
           [others => 0];
         Tag_N : SPARKNaCl.Bytes_16 := [others => 0];

         Key_N   : SPARKNaCl.Bytes_32;
         Nonce_N : SPARKNaCl.Core.ChaCha20_IETF_Nonce;
         CK      : SPARKNaCl.Core.ChaCha20_Key;
      begin
         --  Check the AEAD precondition:
         --  I64(C'Length) + I64(AAD'Length) + 192 <= I64(N32'Last)
         if SPARKNaCl.I64 (P_Len) + SPARKNaCl.I64 (A_Len) + 192 >
           SPARKNaCl.I64 (SPARKNaCl.N32'Last)
         then
            Status := COSE_Err_Buffer_Too_Small;
            return;
         end if;

         --  Convert inputs
         if Payload'Length > 0 then
            SE_To_Byte_Seq (Payload, P_Buf);
         end if;
         if AAD_Len > 0 then
            SE_To_Byte_Seq (AAD_Buf (1 .. AAD_Len), A_Buf);
         end if;
         SE_To_Byte_Seq (Key, Key_N);
         SE_To_Byte_Seq (Nonce, Nonce_N);

         SPARKNaCl.Core.Construct (CK, Key_N);

         --  Encrypt
         SPARKNaCl.Secretbox.Create
           (C   => C_Buf,
            Tag => Tag_N,
            M   => P_Buf,
            N   => Nonce_N,
            K   => CK,
            AAD => A_Buf);

         --  Store ciphertext = encrypted_data || tag
         if Payload'Length > 0 then
            Byte_Seq_To_SE
              (C_Buf,
               Msg.Ciphertext (1 .. Payload'Length));
         end if;

         --  Append 16-byte tag
         declare
            Tag_SE : Byte_Array (1 .. Poly1305_Tag_Len) := [others => 0];
         begin
            Byte_Seq_To_SE (Tag_N, Tag_SE);
            Msg.Ciphertext (Payload'Length + 1
                            .. Payload'Length + Poly1305_Tag_Len) :=
              Tag_SE;
         end;

         Msg.Ciphertext_Length := Payload'Length + Poly1305_Tag_Len;

         SPARKNaCl.Core.Sanitize (CK);
      end;

      Status := COSE_OK;
   end Create;

   ---------------------------------------------------------------------------
   --  Open
   ---------------------------------------------------------------------------

   procedure Open
     (Msg              : COSE_Encrypt0_Message;
      Key              : Byte_Array;
      External_AAD     : Byte_Array;
      Plaintext        : out Byte_Array;
      Plaintext_Length : out Offset;
      Status           : out COSE_Status)
   is
      AAD_Buf : Byte_Array (1 .. Max_Structure_Length) := [others => 0];
      AAD_Len : Offset;
      S       : COSE_Status;
   begin
      Plaintext := [others => 0];
      Plaintext_Length := 0;

      --  Verify algorithm
      if Msg.Protected_Header.Alg /= Alg_ChaCha20_Poly then
         Status := COSE_Err_Invalid_Algorithm;
         return;
      end if;

      --  Rebuild Enc_structure (AAD)
      Build_Enc_Structure
        (Protected_Hdr => Msg.Protected_Encoded,
         Prot_Len      => Msg.Protected_Len,
         External_AAD  => External_AAD,
         Output        => AAD_Buf,
         Length        => AAD_Len,
         Status        => S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Extract ciphertext and tag
      declare
         CT_Len : constant Offset :=
           Msg.Ciphertext_Length - Poly1305_Tag_Len;
      begin
         if CT_Len < 0 then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if CT_Len > Offset (SPARKNaCl.N32'Last)
           or else AAD_Len > Offset (SPARKNaCl.N32'Last)
         then
            Status := COSE_Err_Buffer_Too_Small;
            return;
         end if;

         declare
            P_Len : constant SPARKNaCl.N32 := SPARKNaCl.N32 (CT_Len);
            A_Len : constant SPARKNaCl.N32 := SPARKNaCl.N32 (AAD_Len);

            C_Buf : SPARKNaCl.Byte_Seq (0 .. P_Len - 1) := [others => 0];
            M_Buf : SPARKNaCl.Byte_Seq (0 .. P_Len - 1) := [others => 0];
            A_Buf : SPARKNaCl.Byte_Seq (0 .. A_Len - 1) := [others => 0];
            Tag_N : SPARKNaCl.Bytes_16 := [others => 0];

            Key_N   : SPARKNaCl.Bytes_32;
            Nonce_N : SPARKNaCl.Core.ChaCha20_IETF_Nonce;
            CK      : SPARKNaCl.Core.ChaCha20_Key;
            Valid   : Boolean;
         begin
            --  Check AEAD precondition
            if SPARKNaCl.I64 (P_Len) + SPARKNaCl.I64 (A_Len) + 192 >
              SPARKNaCl.I64 (SPARKNaCl.N32'Last)
            then
               Status := COSE_Err_Buffer_Too_Small;
               return;
            end if;

            --  Convert ciphertext (without tag)
            if CT_Len > 0 then
               SE_To_Byte_Seq
                 (Msg.Ciphertext (1 .. CT_Len), C_Buf);
            end if;

            --  Extract tag (last 16 bytes of ciphertext)
            SE_To_Byte_Seq
              (Msg.Ciphertext (CT_Len + 1
                               .. Msg.Ciphertext_Length),
               Tag_N);

            if AAD_Len > 0 then
               SE_To_Byte_Seq (AAD_Buf (1 .. AAD_Len), A_Buf);
            end if;

            SE_To_Byte_Seq (Key, Key_N);
            SE_To_Byte_Seq
              (Msg.IV (1 .. ChaCha20_Nonce_Len), Nonce_N);

            SPARKNaCl.Core.Construct (CK, Key_N);

            --  Decrypt
            SPARKNaCl.Secretbox.Open
              (M      => M_Buf,
               Status => Valid,
               Tag    => Tag_N,
               C      => C_Buf,
               N      => Nonce_N,
               K      => CK,
               AAD    => A_Buf);

            SPARKNaCl.Core.Sanitize (CK);

            if not Valid then
               Status := COSE_Err_Decryption_Failed;
               return;
            end if;

            --  Copy plaintext
            if CT_Len > 0 then
               Byte_Seq_To_SE
                 (M_Buf,
                  Plaintext (1 .. CT_Len));
            end if;
            Plaintext_Length := CT_Len;
            Status := COSE_OK;
         end;
      end;
   end Open;

   ---------------------------------------------------------------------------
   --  Encode
   ---------------------------------------------------------------------------

   procedure Encode
     (Msg    : COSE_Encrypt0_Message;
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

      --  COSE_Encrypt0 tag = 16
      CBOR_Append (Buf, Encode_Tag (16), S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Array of 3 elements
      CBOR_Append (Buf, Encode_Array (3), S);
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

      --  Element 2: unprotected header map with IV
      --  {5: iv_bstr}
      if Msg.IV_Length > 0 then
         CBOR_Append (Buf, Encode_Map (1), S);
         if S /= COSE_OK then
            Status := S;
            return;
         end if;
         CBOR_Append (Buf, Encode_Unsigned (CBOR.UInt64 (Headers.Label_IV)), S);
         if S /= COSE_OK then
            Status := S;
            return;
         end if;
         CBOR_Append (Buf,
                 Encode_Byte_String (Msg.IV (1 .. Msg.IV_Length)),
                 S);
         if S /= COSE_OK then
            Status := S;
            return;
         end if;
      else
         CBOR_Append (Buf, Encode_Map (0), S);
         if S /= COSE_OK then
            Status := S;
            return;
         end if;
      end if;

      --  Element 3: ciphertext as byte string
      if Msg.Ciphertext_Length > 0 then
         CBOR_Append (Buf,
                 Encode_Byte_String
                   (Msg.Ciphertext (1 .. Msg.Ciphertext_Length)),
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
      Msg    : out COSE_Encrypt0_Message;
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
              IV                 => [others => 0],
              IV_Length          => 0,
              Ciphertext         => [others => 0],
              Ciphertext_Length  => 0);

      declare
         R   : constant Decode_All_Result := Decode_All_Strict (Data);
         Idx : Item_Count;
      begin
         if R.Status /= CBOR.OK then
            Status := COSE_Err_CBOR_Decode;
            return;
         end if;

         Idx := 1;

         --  Optional CBOR tag 16
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if R.Items (Idx).Kind = MT_Tag then
            if R.Items (Idx).Tag_Number /= 16 then
               Status := COSE_Err_Invalid_Message;
               return;
            end if;
            if Idx = CBOR.Item_Count'Last then
               Status := COSE_Err_Invalid_Message;
               return;
            end if;
            Idx := Idx + 1;
         end if;

         --  Array header (3 elements)
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if R.Items (Idx).Kind /= MT_Array
           or else R.Items (Idx).Arr_Count /= 3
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
         --  Look for IV (label 5)
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if R.Items (Idx).Kind /= MT_Map then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         declare
            Map_Count : constant UInt64 := R.Items (Idx).Map_Count;
            Pairs     : UInt64 := Map_Count;
         begin
            if Idx = CBOR.Item_Count'Last then
               Status := COSE_Err_Invalid_Message;
               return;
            end if;
            Idx := Idx + 1;

            while Pairs > 0 loop
               pragma Loop_Invariant (Idx >= 1);
               if Idx > R.Count then
                  Status := COSE_Err_Invalid_Message;
                  return;
               end if;

               --  Decode key
               if R.Items (Idx).Kind = MT_Unsigned_Integer
                 and then R.Items (Idx).UInt_Value =
                   UInt64 (Headers.Label_IV)
               then
                  --  Next item is the IV value
                  if Idx = CBOR.Item_Count'Last then
                     Status := COSE_Err_Invalid_Message;
                     return;
                  end if;
                  Idx := Idx + 1;
                  if Idx > R.Count then
                     Status := COSE_Err_Invalid_Message;
                     return;
                  end if;

                  if R.Items (Idx).Kind = MT_Byte_String then
                     declare
                        IV_Ref : constant String_Ref :=
                          R.Items (Idx).BS_Ref;
                     begin
                        if IV_Ref.Length > Max_IV_Length then
                           Status := COSE_Err_Buffer_Too_Small;
                           return;
                        end if;

                        if IV_Ref.Length > 0
                          and then Ref_Is_Valid (Data, IV_Ref)
                        then
                           declare
                              IV_Bytes : constant Byte_Array :=
                                Get_String (Data, IV_Ref);
                           begin
                              Msg.IV (1 .. IV_Ref.Length) := IV_Bytes;
                              Msg.IV_Length := IV_Ref.Length;
                           end;
                        end if;
                     end;
                  end if;
               else
                  --  Skip unknown key + value
                  if Idx = CBOR.Item_Count'Last then
                     Status := COSE_Err_Invalid_Message;
                     return;
                  end if;
                  Idx := Idx + 1;
                  if Idx > R.Count then
                     Status := COSE_Err_Invalid_Message;
                     return;
                  end if;
               end if;

               if Idx = CBOR.Item_Count'Last then
                  Status := COSE_Err_Invalid_Message;
                  return;
               end if;
               Idx := Idx + 1;
               Pairs := Pairs - 1;
            end loop;
         end;

         --  Element 3: ciphertext (byte string or null)
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if R.Items (Idx).Kind = MT_Byte_String then
            declare
               CT_Ref : constant String_Ref := R.Items (Idx).BS_Ref;
            begin
               if CT_Ref.Length > Max_Ciphertext_Length then
                  Status := COSE_Err_Buffer_Too_Small;
                  return;
               end if;

               if CT_Ref.Length > 0
                 and then Ref_Is_Valid (Data, CT_Ref)
               then
                  declare
                     CT_Bytes : constant Byte_Array :=
                       Get_String (Data, CT_Ref);
                  begin
                     Msg.Ciphertext (1 .. CT_Ref.Length) := CT_Bytes;
                     Msg.Ciphertext_Length := CT_Ref.Length;
                  end;
               else
                  Msg.Ciphertext_Length := 0;
               end if;
            end;
         elsif R.Items (Idx).Kind = MT_Simple_Value
           and then R.Items (Idx).SV_Value = CBOR.Simple_Null
         then
            Msg.Ciphertext_Length := 0;
         else
            Status := COSE_Err_Invalid_Message;
            return;
         end if;
      end;

      Status := COSE_OK;
   end Decode;

end COSE.Encrypt0;
