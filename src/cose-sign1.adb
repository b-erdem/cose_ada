--  Copyright (C) 2025 Baris Erdem <baris@erdem.dev>
--  SPDX-License-Identifier: Apache-2.0

with CBOR.Encoding;
with COSE.Headers;
with SPARKNaCl;
with SPARKNaCl.Sign;

package body COSE.Sign1 is

   pragma SPARK_Mode;

   use type Interfaces.Unsigned_8;
   use type CBOR.Decode_Status;
   use type CBOR.Major_Type;
   use type SPARKNaCl.I32;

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
   --  Byte conversion helpers: Stream_Element_Array <-> Byte_Seq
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
   --  Build the Sig_structure CBOR array:
   --    ["Signature1", protected_bstr, external_aad_bstr, payload_bstr]
   ---------------------------------------------------------------------------

   procedure Build_Sig_Structure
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

      Context_Str : constant String := "Signature1";
   begin
      Output := [others => 0];
      Length := 0;

      --  Array header: 4 elements
      CBOR_Append (Buf, Encode_Array (4), S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;

      --  Element 1: context string "Signature1"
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
   end Build_Sig_Structure;

   ---------------------------------------------------------------------------
   --  Derive_Public_Key
   ---------------------------------------------------------------------------

   procedure Derive_Public_Key
     (SK_Seed  : Byte_Array;
      PK_Bytes : out Byte_Array)
   is
      Seed_N : SPARKNaCl.Bytes_32;
      PK     : SPARKNaCl.Sign.Signing_PK;
      SK     : SPARKNaCl.Sign.Signing_SK;
      PK_N   : SPARKNaCl.Bytes_32;
   begin
      SE_To_Byte_Seq (SK_Seed, Seed_N);
      SPARKNaCl.Sign.Keypair (Seed_N, PK, SK);
      PK_N := SPARKNaCl.Sign.Serialize (PK);
      Byte_Seq_To_SE (PK_N, PK_Bytes);
      SPARKNaCl.Sign.Sanitize (SK);
   end Derive_Public_Key;

   ---------------------------------------------------------------------------
   --  Create
   ---------------------------------------------------------------------------

   procedure Create
     (Payload      : Byte_Array;
      SK_Seed      : Byte_Array;
      External_AAD : Byte_Array;
      Msg          : out COSE_Sign1_Message;
      Status       : out COSE_Status)
   is
      Prot_Buf : Byte_Array (1 .. Max_Protected_Len) := [others => 0];
      Prot_Len : Offset;
      S        : COSE_Status;

      Structure_Buf : Byte_Array (1 .. Max_Structure_Length) := [others => 0];
      Structure_Len : Offset;

      --  SPARKNaCl key types
      Seed_N : SPARKNaCl.Bytes_32;
      PK     : SPARKNaCl.Sign.Signing_PK;
      SK     : SPARKNaCl.Sign.Signing_SK;
   begin
      --  Initialize output
      Msg := (Protected_Header   => (Alg       => Alg_EdDSA,
                                     Kid       => [others => 0],
                                     Kid_Length => 0),
              Protected_Encoded  => [others => 0],
              Protected_Len      => 0,
              Unprotected_Header => (Alg       => Alg_None,
                                     Kid       => [others => 0],
                                     Kid_Length => 0),
              Payload            => [others => 0],
              Payload_Length     => 0,
              Signature          => [others => 0],
              Signature_Length   => 0);

      --  Step 1: Encode protected header {1: -8} (alg = EdDSA)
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

      --  Step 2: Build Sig_structure
      Build_Sig_Structure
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

      --  Step 3: Sign with Ed25519
      if Structure_Len <= 0 then
         Status := COSE_Err_Buffer_Too_Small;
         return;
      end if;

      --  Check that Structure_Len fits in SPARKNaCl.N32 range
      --  N32'Last is I32'Last = 2^31-1. Max_Structure_Length = 8192.
      --  Also need: Structure_Len + 64 <= N32'Last
      if Structure_Len > Offset (SPARKNaCl.N32'Last - 64) then
         Status := COSE_Err_Buffer_Too_Small;
         return;
      end if;

      declare
         M_Len  : constant SPARKNaCl.N32 :=
           SPARKNaCl.N32 (Structure_Len);
         SM_Len : constant SPARKNaCl.N32 :=
           M_Len + SPARKNaCl.Sign.Sign_Bytes;

         M_Buf  : SPARKNaCl.Byte_Seq (0 .. M_Len - 1) :=
           [others => 0];
         SM_Buf : SPARKNaCl.Byte_Seq (0 .. SM_Len - 1) :=
           [others => 0];
      begin
         --  Convert to_be_signed to SPARKNaCl Byte_Seq
         SE_To_Byte_Seq (Structure_Buf (1 .. Structure_Len), M_Buf);

         --  Derive keypair from seed
         SE_To_Byte_Seq (SK_Seed, Seed_N);
         SPARKNaCl.Sign.Keypair (Seed_N, PK, SK);

         --  Sign
         SPARKNaCl.Sign.Sign (SM_Buf, M_Buf, SK);

         --  Extract the 64-byte signature (first 64 bytes of SM)
         declare
            Sig_N : constant SPARKNaCl.Bytes_64 :=
              SPARKNaCl.Bytes_64 (SM_Buf (0 .. 63));
         begin
            Byte_Seq_To_SE
              (Sig_N,
               Msg.Signature (1 .. Ed25519_Sig_Len));
         end;
         Msg.Signature_Length := Ed25519_Sig_Len;

         --  Sanitize secret key
         SPARKNaCl.Sign.Sanitize (SK);
      end;

      Status := COSE_OK;
   end Create;

   ---------------------------------------------------------------------------
   --  Verify
   ---------------------------------------------------------------------------

   procedure Verify
     (Msg          : COSE_Sign1_Message;
      PK_Bytes     : Byte_Array;
      External_AAD : Byte_Array;
      Status       : out COSE_Status)
   is
      Structure_Buf : Byte_Array (1 .. Max_Structure_Length) := [others => 0];
      Structure_Len : Offset;
      S             : COSE_Status;
   begin
      --  Verify algorithm
      if Msg.Protected_Header.Alg /= Alg_EdDSA then
         Status := COSE_Err_Invalid_Algorithm;
         return;
      end if;

      --  Rebuild Sig_structure
      Build_Sig_Structure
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

      if Structure_Len <= 0 then
         Status := COSE_Err_Buffer_Too_Small;
         return;
      end if;

      if Structure_Len > Offset (SPARKNaCl.N32'Last - 64) then
         Status := COSE_Err_Buffer_Too_Small;
         return;
      end if;

      --  Build signed-message (signature || message) for Open
      declare
         M_Len  : constant SPARKNaCl.N32 :=
           SPARKNaCl.N32 (Structure_Len);
         SM_Len : constant SPARKNaCl.N32 :=
           M_Len + SPARKNaCl.Sign.Sign_Bytes;

         SM_Buf : SPARKNaCl.Byte_Seq (0 .. SM_Len - 1) :=
           [others => 0];
         M_Out  : SPARKNaCl.Byte_Seq (0 .. SM_Len - 1) :=
           [others => 0];

         PK_N   : SPARKNaCl.Bytes_32;
         PK     : SPARKNaCl.Sign.Signing_PK;
         Sig_N  : SPARKNaCl.Bytes_64;

         Valid  : Boolean;
         MLen   : SPARKNaCl.I32;
      begin
         --  Build SM = signature || to_be_signed
         SE_To_Byte_Seq
           (Msg.Signature (1 .. Ed25519_Sig_Len), Sig_N);
         SM_Buf (0 .. 63) := Sig_N;

         declare
            Struct_N : SPARKNaCl.Byte_Seq (0 .. M_Len - 1) :=
              [others => 0];
         begin
            SE_To_Byte_Seq
              (Structure_Buf (1 .. Structure_Len), Struct_N);
            SM_Buf (64 .. SM_Len - 1) := Struct_N;
         end;

         --  Load public key
         SE_To_Byte_Seq (PK_Bytes, PK_N);
         SPARKNaCl.Sign.PK_From_Bytes (PK_N, PK);

         --  Verify
         SPARKNaCl.Sign.Open (M_Out, Valid, MLen, SM_Buf, PK);

         if Valid then
            Status := COSE_OK;
         else
            Status := COSE_Err_Verification_Failed;
         end if;
      end;
   end Verify;

   ---------------------------------------------------------------------------
   --  Encode
   ---------------------------------------------------------------------------

   procedure Encode
     (Msg    : COSE_Sign1_Message;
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

      --  COSE_Sign1 tag = 18
      CBOR_Append (Buf, Encode_Tag (18), S);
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

      --  Element 2: unprotected header (empty map)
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

      --  Element 4: signature as byte string
      if Msg.Signature_Length > 0 then
         CBOR_Append (Buf,
                 Encode_Byte_String
                   (Msg.Signature (1 .. Msg.Signature_Length)),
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
      Msg    : out COSE_Sign1_Message;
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
              Signature          => [others => 0],
              Signature_Length   => 0);

      declare
         R : constant Decode_All_Result := Decode_All_Strict (Data);
         Idx : Item_Count;
      begin
         if R.Status /= CBOR.OK then
            Status := COSE_Err_CBOR_Decode;
            return;
         end if;

         Idx := 1;

         --  Optional CBOR tag 18
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if R.Items (Idx).Kind = MT_Tag then
            if R.Items (Idx).Tag_Number /= 18 then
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

         --  Element 2: unprotected header (map) -- skip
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
            Skip      : UInt64 := Map_Items * 2;
         begin
            if Idx = CBOR.Item_Count'Last then
               Status := COSE_Err_Invalid_Message;
               return;
            end if;
            Idx := Idx + 1;
            while Skip > 0 loop
               if Idx > R.Count then
                  Status := COSE_Err_Invalid_Message;
                  return;
               end if;
               if Idx = CBOR.Item_Count'Last then
                  Status := COSE_Err_Invalid_Message;
                  return;
               end if;
               Idx := Idx + 1;
               Skip := Skip - 1;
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

         --  Element 4: signature (byte string)
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         if R.Items (Idx).Kind /= MT_Byte_String then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         declare
            Sig_Ref : constant String_Ref := R.Items (Idx).BS_Ref;
         begin
            if Sig_Ref.Length > Max_Signature_Length then
               Status := COSE_Err_Buffer_Too_Small;
               return;
            end if;

            if Sig_Ref.Length > 0
              and then Ref_Is_Valid (Data, Sig_Ref)
            then
               declare
                  Sig_Bytes : constant Byte_Array :=
                    Get_String (Data, Sig_Ref);
               begin
                  Msg.Signature (1 .. Sig_Ref.Length) := Sig_Bytes;
                  Msg.Signature_Length := Sig_Ref.Length;
               end;
            else
               Msg.Signature_Length := 0;
            end if;
         end;
      end;

      Status := COSE_OK;
   end Decode;

end COSE.Sign1;
