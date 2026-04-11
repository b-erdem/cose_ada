--  Copyright (C) 2025 Baris Erdem <baris@erdem.dev>
--  SPDX-License-Identifier: Apache-2.0

with CBOR.Encoding;
with COSE.Headers;
with SPARKNaCl;
with SPARKNaCl.Sign;

package body COSE.Sign is

   pragma SPARK_Mode;

   use type Interfaces.Unsigned_8;
   use type Interfaces.Unsigned_64;
   use type SPARKNaCl.I32;
   use type SPARKNaCl.N32;
   use type SPARKNaCl.Byte;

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

   Ed25519_SK_Seed_Len : constant := 32;
   Ed25519_PK_Len      : constant := 32;
   Ed25519_Sig_Len     : constant := 64;

   --  Convert Byte_Array to SPARKNaCl.Byte_Seq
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

   --  Convert SPARKNaCl.Byte_Seq to Byte_Array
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
            Dst (J) := SE.Stream_Element (Src (I));
            if J < Dst'Last then
               J := J + 1;
            end if;
         end loop;
      end;
   end Byte_Seq_To_SE;

   --  Build the Sig_structure for COSE_Sign (RFC 9052 Section 4.4):
   --    ["Signature", body_protected, sign_protected, external_aad, payload]
   procedure Build_Sig_Structure
     (Body_Protected  : Byte_Array;
      Body_Prot_Len   : Offset;
      Sign_Protected  : Byte_Array;
      Sign_Prot_Len   : Offset;
      External_AAD    : Byte_Array;
      Payload         : Byte_Array;
      Pay_Len         : Offset;
      Output          : out Byte_Array;
      Length          : out Offset;
      Status          : out COSE_Status)
     with Pre  => Output'First = 1
                  and then Output'Length >= Max_Structure_Length
                  and then Body_Prot_Len >= 0
                  and then Body_Prot_Len <= Max_Protected_Len
                  and then Body_Protected'First = 1
                  and then Body_Protected'Length >= Body_Prot_Len
                  and then Sign_Prot_Len >= 0
                  and then Sign_Prot_Len <= Max_Protected_Len
                  and then Sign_Protected'First = 1
                  and then Sign_Protected'Length >= Sign_Prot_Len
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
      Context_Str : constant String := "Signature";
   begin
      Output := [others => 0];
      Length := 0;

      --  Array header: 5 elements
      CBOR_Append (Buf, Encode_Array (5), S);
      if S /= COSE_OK then Status := S; return; end if;

      --  Element 1: context string "Signature"
      CBOR_Append (Buf, Encode_Text_String (Context_Str), S);
      if S /= COSE_OK then Status := S; return; end if;

      --  Element 2: body_protected
      if Body_Prot_Len > 0 then
         CBOR_Append (Buf,
                      Encode_Byte_String (Body_Protected (1 .. Body_Prot_Len)),
                      S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]), S);
      end if;
      if S /= COSE_OK then Status := S; return; end if;

      --  Element 3: sign_protected
      if Sign_Prot_Len > 0 then
         CBOR_Append (Buf,
                      Encode_Byte_String (Sign_Protected (1 .. Sign_Prot_Len)),
                      S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]), S);
      end if;
      if S /= COSE_OK then Status := S; return; end if;

      --  Element 4: external_aad
      if External_AAD'Length > CBOR.Encoding.Max_Data_Length then
         Status := COSE_Err_Buffer_Too_Small;
         return;
      end if;
      if External_AAD'Length > 0 then
         CBOR_Append (Buf, Encode_Byte_String (External_AAD), S);
      else
         CBOR_Append (Buf,
                      Encode_Byte_String (Byte_Array'[1 .. 0 => 0]), S);
      end if;
      if S /= COSE_OK then Status := S; return; end if;

      --  Element 5: payload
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
   end Build_Sig_Structure;

   --  Sign a Sig_structure with Ed25519
   procedure Sign_Ed25519
     (SK_Seed      : Byte_Array;
      Structure    : Byte_Array;
      Struct_Len   : Offset;
      Sig_Out      : out Byte_Array;
      Status       : out COSE_Status)
     with Pre  => SK_Seed'Length = Ed25519_SK_Seed_Len
                  and then SK_Seed'First >= 0
                  and then Structure'First = 1
                  and then Struct_Len >= 0
                  and then Struct_Len <= Max_Structure_Length
                  and then Structure'Length >= Struct_Len
                  and then Sig_Out'First = 1
                  and then Sig_Out'Length = Ed25519_Sig_Len
   is
      Seed_N : SPARKNaCl.Bytes_32;
      PK     : SPARKNaCl.Sign.Signing_PK;
      SK     : SPARKNaCl.Sign.Signing_SK;

      M_Len  : constant SPARKNaCl.N32 := SPARKNaCl.N32 (Struct_Len);
      SM_Len : constant SPARKNaCl.N32 := M_Len + 64;

      M_Buf  : SPARKNaCl.Byte_Seq (0 .. M_Len - 1) := [others => 0];
      SM_Buf : SPARKNaCl.Byte_Seq (0 .. SM_Len - 1) := [others => 0];
   begin
      Sig_Out := [others => 0];

      --  Convert to_be_signed to SPARKNaCl Byte_Seq
      SE_To_Byte_Seq (Structure (1 .. Struct_Len), M_Buf);

      --  Derive keypair from seed
      SE_To_Byte_Seq (SK_Seed, Seed_N);
      SPARKNaCl.Sign.Keypair (Seed_N, PK, SK);

      --  Sign
      SPARKNaCl.Sign.Sign (SM_Buf, M_Buf, SK);

      --  Extract signature (first 64 bytes of SM)
      declare
         Sig_N : SPARKNaCl.Bytes_64;
      begin
         Sig_N := SM_Buf (0 .. 63);
         Byte_Seq_To_SE (Sig_N, Sig_Out);
      end;

      SPARKNaCl.Sign.Sanitize (SK);
      Status := COSE_OK;
   end Sign_Ed25519;

   ---------------------------------------------------------------------------
   --  Create
   ---------------------------------------------------------------------------

   procedure Create
     (Payload      : Byte_Array;
      SK_Seed      : Byte_Array;
      External_AAD : Byte_Array;
      Msg          : out COSE_Sign_Message;
      Status       : out COSE_Status)
   is
      Default_Signer : COSE_Signer;
      Prot_Buf  : Byte_Array (1 .. Max_Protected_Len) := [others => 0];
      Prot_Len  : Offset;
      S         : COSE_Status;
   begin
      --  Initialize message with empty body protected header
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
              Signers            => [others => Default_Signer],
              Signer_Count       => 0);

      --  Copy payload
      if Payload'Length > 0 then
         Msg.Payload (1 .. Payload'Length) := Payload;
      end if;
      Msg.Payload_Length := Payload'Length;

      --  Set up first signer with EdDSA
      Default_Signer.Protected_Header.Alg := Alg_EdDSA;
      COSE.Headers.Encode_Protected
        (Hdr    => Default_Signer.Protected_Header,
         Output => Prot_Buf,
         Length => Prot_Len,
         Status => S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;
      Default_Signer.Protected_Encoded (1 .. Prot_Len) :=
        Prot_Buf (1 .. Prot_Len);
      Default_Signer.Protected_Len := Prot_Len;

      --  Build Sig_structure and sign
      declare
         Structure_Buf : Byte_Array (1 .. Max_Structure_Length) :=
           [others => 0];
         Structure_Len : Offset;
      begin
         Build_Sig_Structure
           (Body_Protected => Msg.Protected_Encoded,
            Body_Prot_Len  => Msg.Protected_Len,
            Sign_Protected => Default_Signer.Protected_Encoded,
            Sign_Prot_Len  => Default_Signer.Protected_Len,
            External_AAD   => External_AAD,
            Payload        => Msg.Payload,
            Pay_Len        => Msg.Payload_Length,
            Output         => Structure_Buf,
            Length         => Structure_Len,
            Status         => S);
         if S /= COSE_OK then
            Status := S;
            return;
         end if;

         Sign_Ed25519
           (SK_Seed    => SK_Seed,
            Structure  => Structure_Buf,
            Struct_Len => Structure_Len,
            Sig_Out    => Default_Signer.Signature (1 .. Ed25519_Sig_Len),
            Status     => S);
         if S /= COSE_OK then
            Status := S;
            return;
         end if;
         Default_Signer.Signature_Length := Ed25519_Sig_Len;
      end;

      Msg.Signers (1) := Default_Signer;
      Msg.Signer_Count := 1;
      Status := COSE_OK;
   end Create;

   ---------------------------------------------------------------------------
   --  Add_Signer
   ---------------------------------------------------------------------------

   procedure Add_Signer
     (Msg          : in out COSE_Sign_Message;
      SK_Seed      : Byte_Array;
      External_AAD : Byte_Array;
      Status       : out COSE_Status)
   is
      New_Signer : COSE_Signer;
      Prot_Buf   : Byte_Array (1 .. Max_Protected_Len) := [others => 0];
      Prot_Len   : Offset;
      S          : COSE_Status;
   begin
      if Msg.Signer_Count >= Offset (Max_Signers) then
         Status := COSE_Err_Buffer_Too_Small;
         return;
      end if;

      --  Set up signer with EdDSA
      New_Signer.Protected_Header.Alg := Alg_EdDSA;
      COSE.Headers.Encode_Protected
        (Hdr    => New_Signer.Protected_Header,
         Output => Prot_Buf,
         Length => Prot_Len,
         Status => S);
      if S /= COSE_OK then
         Status := S;
         return;
      end if;
      New_Signer.Protected_Encoded (1 .. Prot_Len) :=
        Prot_Buf (1 .. Prot_Len);
      New_Signer.Protected_Len := Prot_Len;

      --  Build Sig_structure and sign
      declare
         Structure_Buf : Byte_Array (1 .. Max_Structure_Length) :=
           [others => 0];
         Structure_Len : Offset;
      begin
         Build_Sig_Structure
           (Body_Protected => Msg.Protected_Encoded,
            Body_Prot_Len  => Msg.Protected_Len,
            Sign_Protected => New_Signer.Protected_Encoded,
            Sign_Prot_Len  => New_Signer.Protected_Len,
            External_AAD   => External_AAD,
            Payload        => Msg.Payload,
            Pay_Len        => Msg.Payload_Length,
            Output         => Structure_Buf,
            Length         => Structure_Len,
            Status         => S);
         if S /= COSE_OK then
            Status := S;
            return;
         end if;

         Sign_Ed25519
           (SK_Seed    => SK_Seed,
            Structure  => Structure_Buf,
            Struct_Len => Structure_Len,
            Sig_Out    => New_Signer.Signature (1 .. Ed25519_Sig_Len),
            Status     => S);
         if S /= COSE_OK then
            Status := S;
            return;
         end if;
         New_Signer.Signature_Length := Ed25519_Sig_Len;
      end;

      Msg.Signer_Count := Msg.Signer_Count + 1;
      Msg.Signers (Signer_Index (Msg.Signer_Count)) := New_Signer;
      Status := COSE_OK;
   end Add_Signer;

   ---------------------------------------------------------------------------
   --  Verify
   ---------------------------------------------------------------------------

   procedure Verify
     (Msg          : COSE_Sign_Message;
      Signer_Idx   : Signer_Index;
      PK_Bytes     : Byte_Array;
      External_AAD : Byte_Array;
      Status       : out COSE_Status)
   is
      S : COSE_Status;
      Structure_Buf : Byte_Array (1 .. Max_Structure_Length) := [others => 0];
      Structure_Len : Offset;
   begin
      if Offset (Signer_Idx) > Msg.Signer_Count then
         Status := COSE_Err_Invalid_Message;
         return;
      end if;

      declare
         Sgn : COSE_Signer renames Msg.Signers (Signer_Idx);
      begin
         if Sgn.Protected_Header.Alg /= Alg_EdDSA then
            Status := COSE_Err_Invalid_Algorithm;
            return;
         end if;

         if Sgn.Signature_Length /= Ed25519_Sig_Len then
            Status := COSE_Err_Verification_Failed;
            return;
         end if;

         if Sgn.Protected_Len < 0
           or else Sgn.Protected_Len > Max_Protected_Len
         then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;

         Build_Sig_Structure
           (Body_Protected => Msg.Protected_Encoded,
            Body_Prot_Len  => Msg.Protected_Len,
            Sign_Protected => Sgn.Protected_Encoded,
            Sign_Prot_Len  => Sgn.Protected_Len,
            External_AAD   => External_AAD,
            Payload        => Msg.Payload,
            Pay_Len        => Msg.Payload_Length,
            Output         => Structure_Buf,
            Length         => Structure_Len,
            Status         => S);
         if S /= COSE_OK then
            Status := S;
            return;
         end if;

         --  Reconstruct signed message: sig(64) || message
         declare
            M_Len  : constant SPARKNaCl.N32 :=
              SPARKNaCl.N32 (Structure_Len);
            SM_Len : constant SPARKNaCl.N32 := M_Len + 64;

            SM_Buf : SPARKNaCl.Byte_Seq (0 .. SM_Len - 1) := [others => 0];
            M_Out  : SPARKNaCl.Byte_Seq (0 .. SM_Len - 1) := [others => 0];

            PK_N   : SPARKNaCl.Bytes_32;
            PK     : SPARKNaCl.Sign.Signing_PK;
            Sig_N  : SPARKNaCl.Bytes_64;

            Valid  : Boolean;
            MLen   : SPARKNaCl.I32;
         begin
            --  Build SM = signature || to_be_signed
            SE_To_Byte_Seq
              (Sgn.Signature (1 .. Ed25519_Sig_Len), Sig_N);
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
      end;
   end Verify;

   ---------------------------------------------------------------------------
   --  Encode
   ---------------------------------------------------------------------------

   procedure Encode
     (Msg    : COSE_Sign_Message;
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

      --  COSE_Sign tag = 98
      CBOR_Append (Buf, Encode_Tag (98), S);
      if S /= COSE_OK then Status := S; return; end if;

      --  Array of 4 elements
      CBOR_Append (Buf, Encode_Array (4), S);
      if S /= COSE_OK then Status := S; return; end if;

      --  Element 1: body protected header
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

      --  Element 4: array of COSE_Signature
      if Msg.Signer_Count > 0
        and then Msg.Signer_Count <= Offset (Max_Signers)
      then
         CBOR_Append (Buf,
                      Encode_Array
                        (CBOR.UInt64 (Msg.Signer_Count)), S);
         if S /= COSE_OK then Status := S; return; end if;

         for I in 1 .. Msg.Signer_Count loop
            pragma Loop_Invariant
              (Buf.Length >= 0 and then Buf.Length <= Buf.Capacity);
            declare
               Sgn : COSE_Signer renames
                 Msg.Signers (Signer_Index (I));
            begin
               --  Each COSE_Signature = [protected, unprotected, signature]
               CBOR_Append (Buf, Encode_Array (3), S);
               if S /= COSE_OK then Status := S; return; end if;

               --  Signer protected
               if Sgn.Protected_Len > 0
                 and then Sgn.Protected_Len <= Max_Protected_Len
               then
                  CBOR_Append (Buf,
                               Encode_Byte_String
                                 (Sgn.Protected_Encoded
                                    (1 .. Sgn.Protected_Len)), S);
               else
                  CBOR_Append (Buf,
                               Encode_Byte_String
                                 (Byte_Array'[1 .. 0 => 0]), S);
               end if;
               if S /= COSE_OK then Status := S; return; end if;

               --  Signer unprotected (empty map)
               CBOR_Append (Buf, Encode_Map (0), S);
               if S /= COSE_OK then Status := S; return; end if;

               --  Signature
               if Sgn.Signature_Length > 0
                 and then Sgn.Signature_Length <= Max_Signature_Length
               then
                  CBOR_Append (Buf,
                               Encode_Byte_String
                                 (Sgn.Signature
                                    (1 .. Sgn.Signature_Length)), S);
               else
                  CBOR_Append (Buf,
                               Encode_Byte_String
                                 (Byte_Array'[1 .. 0 => 0]), S);
               end if;
               if S /= COSE_OK then Status := S; return; end if;
            end;
         end loop;
      else
         --  Empty array of signatures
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
      Msg    : out COSE_Sign_Message;
      Status : out COSE_Status)
   is
      use CBOR;
      use CBOR.Decoding;
      Default_Signer : COSE_Signer;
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
              Signers            => [others => Default_Signer],
              Signer_Count       => 0);

      declare
         R : constant Decode_All_Result := Decode_All_Strict (Data);
         Idx : Item_Count;
      begin
         if R.Status /= CBOR.OK then
            Status := COSE_Err_CBOR_Decode;
            return;
         end if;

         Idx := 1;

         --  Optional CBOR tag 98
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message;
            return;
         end if;
         if R.Items (Idx).Kind = MT_Tag then
            if R.Items (Idx).Tag_Number /= 98 then
               Status := COSE_Err_Invalid_Message;
               return;
            end if;
            if Idx = Item_Count'Last then
               Status := COSE_Err_Invalid_Message; return;
            end if;
            Idx := Idx + 1;
         end if;

         --  Array header (4 elements)
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         if R.Items (Idx).Kind /= MT_Array
           or else R.Items (Idx).Arr_Count /= 4
         then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         if Idx = Item_Count'Last then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         Idx := Idx + 1;

         --  Element 1: body protected header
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
               begin
                  Msg.Protected_Encoded (1 .. Prot_Ref.Length) := Prot_Bytes;
                  Msg.Protected_Len := Prot_Ref.Length;
                  declare
                     HS : COSE_Status;
                  begin
                     COSE.Headers.Decode_Protected
                       (Prot_Bytes, Msg.Protected_Header, HS);
                     if HS /= COSE_OK then
                        Status := HS; return;
                     end if;
                  end;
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

         --  Element 4: array of COSE_Signature
         if Idx > R.Count then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         if R.Items (Idx).Kind /= MT_Array then
            Status := COSE_Err_Invalid_Message; return;
         end if;
         declare
            Sig_Count : constant CBOR.UInt64 := R.Items (Idx).Arr_Count;
         begin
            if Sig_Count > CBOR.UInt64 (Max_Signers) then
               Status := COSE_Err_Buffer_Too_Small; return;
            end if;
            if Idx = Item_Count'Last then
               Status := COSE_Err_Invalid_Message; return;
            end if;
            Idx := Idx + 1;

            for SI in 1 .. Sig_Count loop
               pragma Loop_Invariant
                 (SI >= 1 and then SI <= Sig_Count
                  and then Idx >= 1);
               --  Each COSE_Signature = [protected, unprotected, signature]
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
                  S_Idx : constant Signer_Index := Signer_Index (SI);
               begin
                  --  Signer protected
                  if Idx > R.Count then
                     Status := COSE_Err_Invalid_Message; return;
                  end if;
                  if R.Items (Idx).Kind /= MT_Byte_String then
                     Status := COSE_Err_Invalid_Message; return;
                  end if;
                  declare
                     SP_Ref : constant String_Ref := R.Items (Idx).BS_Ref;
                  begin
                     if SP_Ref.Length > Max_Protected_Len then
                        Status := COSE_Err_Buffer_Too_Small; return;
                     end if;
                     if SP_Ref.Length > 0
                       and then Ref_Is_Valid (Data, SP_Ref)
                     then
                        declare
                           SP_Bytes : constant Byte_Array :=
                             Get_String (Data, SP_Ref);
                        begin
                           Msg.Signers (S_Idx).Protected_Encoded
                             (1 .. SP_Ref.Length) := SP_Bytes;
                           Msg.Signers (S_Idx).Protected_Len :=
                             SP_Ref.Length;
                           declare
                              HS : COSE_Status;
                           begin
                              COSE.Headers.Decode_Protected
                                (SP_Bytes,
                                 Msg.Signers (S_Idx).Protected_Header, HS);
                              if HS /= COSE_OK then
                                 Status := HS; return;
                              end if;
                           end;
                        end;
                     end if;
                  end;
                  if Idx = Item_Count'Last then
                     Status := COSE_Err_Invalid_Message; return;
                  end if;
                  Idx := Idx + 1;

                  --  Signer unprotected (skip map)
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

                  --  Signature bytes
                  if Idx > R.Count then
                     Status := COSE_Err_Invalid_Message; return;
                  end if;
                  if R.Items (Idx).Kind /= MT_Byte_String then
                     Status := COSE_Err_Invalid_Message; return;
                  end if;
                  declare
                     Sig_Ref : constant String_Ref := R.Items (Idx).BS_Ref;
                  begin
                     if Sig_Ref.Length > Max_Signature_Length then
                        Status := COSE_Err_Buffer_Too_Small; return;
                     end if;
                     if Sig_Ref.Length > 0
                       and then Ref_Is_Valid (Data, Sig_Ref)
                     then
                        declare
                           Sig_Bytes : constant Byte_Array :=
                             Get_String (Data, Sig_Ref);
                        begin
                           Msg.Signers (S_Idx).Signature
                             (1 .. Sig_Ref.Length) := Sig_Bytes;
                           Msg.Signers (S_Idx).Signature_Length :=
                             Sig_Ref.Length;
                        end;
                     end if;
                  end;
                  if SI < Sig_Count then
                     if Idx = Item_Count'Last then
                        Status := COSE_Err_Invalid_Message; return;
                     end if;
                     Idx := Idx + 1;
                  end if;

                  Msg.Signer_Count := Offset (SI);
               end;
            end loop;
         end;
      end;

      Status := COSE_OK;
   end Decode;

end COSE.Sign;
