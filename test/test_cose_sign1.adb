--  Copyright (C) 2025 Baris Erdem <baris@erdem.dev>
--  SPDX-License-Identifier: Apache-2.0

--  Test program for COSE_Sign1 with EdDSA (Ed25519).
--
--  Tests:
--    1. Create + Verify roundtrip with correct key
--    2. Verification fails with wrong public key
--    3. Verification fails with tampered payload
--    4. Verification fails with tampered signature
--    5. Encode + Decode roundtrip
--    6. Full roundtrip: Create -> Encode -> Decode -> Verify
--    7. Empty payload
--    8. External AAD
--    9. Derive_Public_Key consistency

with Ada.Command_Line;
with Ada.Text_IO;
with Ada.Streams;
with COSE;
with COSE.Sign1;

procedure Test_COSE_Sign1 is

   use Ada.Text_IO;
   use Ada.Streams;
   use COSE;

   Pass_Count : Natural := 0;
   Fail_Count : Natural := 0;

   procedure Check (Name : String; Cond : Boolean) is
   begin
      if Cond then
         Put_Line ("  PASS: " & Name);
         Pass_Count := Pass_Count + 1;
      else
         Put_Line ("  FAIL: " & Name);
         Fail_Count := Fail_Count + 1;
      end if;
   end Check;

   --  "This is the content." as bytes
   Payload_Text : constant String := "This is the content.";
   Payload : Byte_Array (0 .. Payload_Text'Length - 1);

   --  32-byte secret key seed (test key, NOT for production)
   SK_Seed : constant Byte_Array (0 .. 31) :=
     [16#9d#, 16#61#, 16#b1#, 16#9d#, 16#ef#, 16#fd#, 16#5a#, 16#60#,
      16#ba#, 16#84#, 16#4a#, 16#f4#, 16#92#, 16#ec#, 16#2c#, 16#c4#,
      16#44#, 16#49#, 16#c5#, 16#69#, 16#7b#, 16#32#, 16#69#, 16#19#,
      16#70#, 16#3b#, 16#ac#, 16#03#, 16#1c#, 16#ae#, 16#7f#, 16#60#];

   --  Different seed for negative test
   Wrong_Seed : constant Byte_Array (0 .. 31) :=
     [16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#, 16#07#,
      16#08#, 16#09#, 16#0a#, 16#0b#, 16#0c#, 16#0d#, 16#0e#, 16#0f#,
      16#10#, 16#11#, 16#12#, 16#13#, 16#14#, 16#15#, 16#16#, 16#17#,
      16#18#, 16#19#, 16#1a#, 16#1b#, 16#1c#, 16#1d#, 16#1e#, 16#1f#];

   Empty_AAD : constant Byte_Array (1 .. 0) := [others => 0];

   --  Derive public keys
   PK_Correct : Byte_Array (0 .. 31) := [others => 0];
   PK_Wrong   : Byte_Array (0 .. 31) := [others => 0];

   Msg    : COSE_Sign1_Message;
   Status : COSE_Status;

begin
   Put_Line ("=== COSE_Sign1 Tests ===");

   --  Convert payload string to bytes
   for I in Payload_Text'Range loop
      Payload (Stream_Element_Offset (I - Payload_Text'First)) :=
        Stream_Element (Character'Pos (Payload_Text (I)));
   end loop;

   --  Derive public keys from seeds
   Sign1.Derive_Public_Key (SK_Seed, PK_Correct);
   Sign1.Derive_Public_Key (Wrong_Seed, PK_Wrong);

   --  Test 1: Create + Verify roundtrip
   Put_Line ("");
   Put_Line ("Test 1: Create + Verify roundtrip");
   Sign1.Create
     (Payload      => Payload,
      SK_Seed      => SK_Seed,
      External_AAD => Empty_AAD,
      Msg          => Msg,
      Status       => Status);
   Check ("Create succeeds", Status = COSE_OK);
   Check ("Signature length = 64", Msg.Signature_Length = 64);
   Check ("Payload preserved",
          Msg.Payload_Length = Payload'Length);
   Check ("Algorithm = EdDSA",
          Msg.Protected_Header.Alg = Alg_EdDSA);

   Sign1.Verify
     (Msg          => Msg,
      PK_Bytes     => PK_Correct,
      External_AAD => Empty_AAD,
      Status       => Status);
   Check ("Verify succeeds with correct key", Status = COSE_OK);

   --  Test 2: Wrong public key
   Put_Line ("");
   Put_Line ("Test 2: Wrong public key");
   Sign1.Verify
     (Msg          => Msg,
      PK_Bytes     => PK_Wrong,
      External_AAD => Empty_AAD,
      Status       => Status);
   Check ("Verify fails with wrong key",
          Status = COSE_Err_Verification_Failed);

   --  Test 3: Tampered payload
   Put_Line ("");
   Put_Line ("Test 3: Tampered payload");
   declare
      Tampered : COSE_Sign1_Message := Msg;
   begin
      if Tampered.Payload_Length > 0 then
         Tampered.Payload (1) := Tampered.Payload (1) xor 16#FF#;
      end if;
      Sign1.Verify
        (Msg          => Tampered,
         PK_Bytes     => PK_Correct,
         External_AAD => Empty_AAD,
         Status       => Status);
      Check ("Verify fails with tampered payload",
             Status = COSE_Err_Verification_Failed);
   end;

   --  Test 4: Tampered signature
   Put_Line ("");
   Put_Line ("Test 4: Tampered signature");
   declare
      Tampered : COSE_Sign1_Message := Msg;
   begin
      Tampered.Signature (1) := Tampered.Signature (1) xor 16#FF#;
      Sign1.Verify
        (Msg          => Tampered,
         PK_Bytes     => PK_Correct,
         External_AAD => Empty_AAD,
         Status       => Status);
      Check ("Verify fails with tampered signature",
             Status = COSE_Err_Verification_Failed);
   end;

   --  Test 5: Encode + Decode roundtrip
   Put_Line ("");
   Put_Line ("Test 5: Encode + Decode roundtrip");
   declare
      Encoded     : Byte_Array (1 .. Max_Message_Length) := [others => 0];
      Encoded_Len : Offset;
      Decoded     : COSE_Sign1_Message;
      Enc_Status  : COSE_Status;
      Dec_Status  : COSE_Status;
   begin
      Sign1.Encode (Msg, Encoded, Encoded_Len, Enc_Status);
      Check ("Encode succeeds", Enc_Status = COSE_OK);
      Check ("Encoded length > 0", Encoded_Len > 0);

      if Enc_Status = COSE_OK then
         Sign1.Decode
           (Encoded (1 .. Encoded_Len), Decoded, Dec_Status);
         Check ("Decode succeeds", Dec_Status = COSE_OK);

         if Dec_Status = COSE_OK then
            Check ("Decoded payload length matches",
                   Decoded.Payload_Length = Msg.Payload_Length);
            Check ("Decoded signature length matches",
                   Decoded.Signature_Length = Msg.Signature_Length);
            Check ("Decoded algorithm matches",
                   Decoded.Protected_Header.Alg = Alg_EdDSA);

            --  Verify payload content
            if Decoded.Payload_Length = Msg.Payload_Length
              and then Decoded.Payload_Length > 0
            then
               declare
                  Match : Boolean := True;
               begin
                  for I in 1 .. Decoded.Payload_Length loop
                     if Decoded.Payload (I) /= Msg.Payload (I) then
                        Match := False;
                        exit;
                     end if;
                  end loop;
                  Check ("Decoded payload content matches", Match);
               end;
            end if;

            --  Verify signature content
            if Decoded.Signature_Length = Msg.Signature_Length
              and then Decoded.Signature_Length > 0
            then
               declare
                  Match : Boolean := True;
               begin
                  for I in 1 .. Decoded.Signature_Length loop
                     if Decoded.Signature (I) /= Msg.Signature (I) then
                        Match := False;
                        exit;
                     end if;
                  end loop;
                  Check ("Decoded signature content matches", Match);
               end;
            end if;
         end if;
      end if;
   end;

   --  Test 6: Full roundtrip (Create -> Encode -> Decode -> Verify)
   Put_Line ("");
   Put_Line ("Test 6: Full roundtrip");
   declare
      Encoded     : Byte_Array (1 .. Max_Message_Length) := [others => 0];
      Encoded_Len : Offset;
      Decoded     : COSE_Sign1_Message;
   begin
      Sign1.Encode (Msg, Encoded, Encoded_Len, Status);
      if Status = COSE_OK then
         Sign1.Decode (Encoded (1 .. Encoded_Len), Decoded, Status);
         if Status = COSE_OK then
            Sign1.Verify
              (Msg          => Decoded,
               PK_Bytes     => PK_Correct,
               External_AAD => Empty_AAD,
               Status       => Status);
            Check ("Full roundtrip verify succeeds",
                   Status = COSE_OK);
         else
            Check ("Full roundtrip decode", False);
         end if;
      else
         Check ("Full roundtrip encode", False);
      end if;
   end;

   --  Test 7: Empty payload
   Put_Line ("");
   Put_Line ("Test 7: Empty payload");
   declare
      Empty_Payload : constant Byte_Array (1 .. 0) := [others => 0];
      Empty_Msg     : COSE_Sign1_Message;
   begin
      Sign1.Create
        (Payload      => Empty_Payload,
         SK_Seed      => SK_Seed,
         External_AAD => Empty_AAD,
         Msg          => Empty_Msg,
         Status       => Status);
      Check ("Create with empty payload succeeds",
             Status = COSE_OK);
      if Status = COSE_OK then
         Sign1.Verify
           (Msg          => Empty_Msg,
            PK_Bytes     => PK_Correct,
            External_AAD => Empty_AAD,
            Status       => Status);
         Check ("Verify empty payload succeeds",
                Status = COSE_OK);
      end if;
   end;

   --  Test 8: External AAD
   Put_Line ("");
   Put_Line ("Test 8: External AAD");
   declare
      AAD     : constant Byte_Array (0 .. 7) :=
        [16#AA#, 16#BB#, 16#CC#, 16#DD#,
         16#EE#, 16#FF#, 16#00#, 16#11#];
      AAD_Msg : COSE_Sign1_Message;
   begin
      Sign1.Create
        (Payload      => Payload,
         SK_Seed      => SK_Seed,
         External_AAD => AAD,
         Msg          => AAD_Msg,
         Status       => Status);
      Check ("Create with AAD succeeds", Status = COSE_OK);

      if Status = COSE_OK then
         Sign1.Verify
           (Msg          => AAD_Msg,
            PK_Bytes     => PK_Correct,
            External_AAD => AAD,
            Status       => Status);
         Check ("Verify with matching AAD succeeds",
                Status = COSE_OK);

         Sign1.Verify
           (Msg          => AAD_Msg,
            PK_Bytes     => PK_Correct,
            External_AAD => Empty_AAD,
            Status       => Status);
         Check ("Verify with wrong AAD fails",
                Status = COSE_Err_Verification_Failed);
      end if;
   end;

   --  Test 9: Derive_Public_Key consistency
   Put_Line ("");
   Put_Line ("Test 9: Public key derivation consistency");
   declare
      PK1 : Byte_Array (0 .. 31) := [others => 0];
      PK2 : Byte_Array (0 .. 31) := [others => 0];
      Match : Boolean := True;
   begin
      Sign1.Derive_Public_Key (SK_Seed, PK1);
      Sign1.Derive_Public_Key (SK_Seed, PK2);
      for I in PK1'Range loop
         if PK1 (I) /= PK2 (I) then
            Match := False;
            exit;
         end if;
      end loop;
      Check ("Same seed produces same public key", Match);

      --  Verify different seed gives different key
      Sign1.Derive_Public_Key (Wrong_Seed, PK2);
      declare
         Diff : Boolean := False;
      begin
         for I in PK1'Range loop
            if PK1 (I) /= PK2 (I) then
               Diff := True;
               exit;
            end if;
         end loop;
         Check ("Different seed produces different key", Diff);
      end;
   end;

   --  Test 10: RFC / cose-wg test vector "eddsa-sig-01"
   --  EdDSA - Ed25519 - sign0
   --  Source: https://github.com/cose-wg/Examples/blob/master/eddsa-examples/eddsa-sig-01.json
   Put_Line ("");
   Put_Line ("Test 10: RFC test vector eddsa-sig-01");
   declare
      --  Private key d: 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
      RFC_SK_Seed : constant Byte_Array (0 .. 31) :=
        [16#9d#, 16#61#, 16#b1#, 16#9d#, 16#ef#, 16#fd#, 16#5a#, 16#60#,
         16#ba#, 16#84#, 16#4a#, 16#f4#, 16#92#, 16#ec#, 16#2c#, 16#c4#,
         16#44#, 16#49#, 16#c5#, 16#69#, 16#7b#, 16#32#, 16#69#, 16#19#,
         16#70#, 16#3b#, 16#ac#, 16#03#, 16#1c#, 16#ae#, 16#7f#, 16#60#];

      --  Public key x: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
      RFC_PK : constant Byte_Array (0 .. 31) :=
        [16#d7#, 16#5a#, 16#98#, 16#01#, 16#82#, 16#b1#, 16#0a#, 16#b7#,
         16#d5#, 16#4b#, 16#fe#, 16#d3#, 16#c9#, 16#64#, 16#07#, 16#3a#,
         16#0e#, 16#e1#, 16#72#, 16#f3#, 16#da#, 16#a6#, 16#23#, 16#25#,
         16#af#, 16#02#, 16#1a#, 16#68#, 16#f7#, 16#07#, 16#51#, 16#1a#];

      --  Expected signature:
      --  7142FD2FF96D56DB85BEE905A76BA1D0B7321A95C8C4D3607C5781932B7AFB87
      --  11497DFA751BF40B58B3BCC32300B1487F3DB34085EEF013BF08F4A44D6FEF0D
      Expected_Sig : constant Byte_Array (1 .. 64) :=
        [16#71#, 16#42#, 16#FD#, 16#2F#, 16#F9#, 16#6D#, 16#56#, 16#DB#,
         16#85#, 16#BE#, 16#E9#, 16#05#, 16#A7#, 16#6B#, 16#A1#, 16#D0#,
         16#B7#, 16#32#, 16#1A#, 16#95#, 16#C8#, 16#C4#, 16#D3#, 16#60#,
         16#7C#, 16#57#, 16#81#, 16#93#, 16#2B#, 16#7A#, 16#FB#, 16#87#,
         16#11#, 16#49#, 16#7D#, 16#FA#, 16#75#, 16#1B#, 16#F4#, 16#0B#,
         16#58#, 16#B3#, 16#BC#, 16#C3#, 16#23#, 16#00#, 16#B1#, 16#48#,
         16#7F#, 16#3D#, 16#B3#, 16#40#, 16#85#, 16#EE#, 16#F0#, 16#13#,
         16#BF#, 16#08#, 16#F4#, 16#A4#, 16#4D#, 16#6F#, 16#EF#, 16#0D#];

      RFC_Msg   : COSE_Sign1_Message;
      Empty_AAD : constant Byte_Array (1 .. 0) := [others => 0];
   begin
      --  First verify our key derivation matches the RFC public key
      declare
         Derived_PK : Byte_Array (0 .. 31) := [others => 0];
      begin
         Sign1.Derive_Public_Key (RFC_SK_Seed, Derived_PK);
         declare
            PK_Match : Boolean := True;
         begin
            for I in Offset range 0 .. 31 loop
               if Derived_PK (I) /= RFC_PK (I) then
                  PK_Match := False;
                  exit;
               end if;
            end loop;
            Check ("RFC eddsa-sig-01: Derived PK matches", PK_Match);
         end;
      end;

      --  Create Sign1 message
      Sign1.Create
        (Payload      => Payload,
         SK_Seed      => RFC_SK_Seed,
         External_AAD => Empty_AAD,
         Msg          => RFC_Msg,
         Status       => Status);
      Check ("RFC eddsa-sig-01: Create succeeds", Status = COSE_OK);

      if Status = COSE_OK then
         --  Verify with the RFC public key
         Sign1.Verify
           (Msg          => RFC_Msg,
            PK_Bytes     => RFC_PK,
            External_AAD => Empty_AAD,
            Status       => Status);
         Check ("RFC eddsa-sig-01: Verify succeeds", Status = COSE_OK);
      end if;

      --  Decode the expected CBOR output and verify
      declare
         --  Full CBOR from RFC test vector
         Expected_CBOR : constant Byte_Array (0 .. 99) :=
           [16#D2#, 16#84#, 16#45#, 16#A2#, 16#01#, 16#27#, 16#03#, 16#00#,
            16#A1#, 16#04#, 16#42#, 16#31#, 16#31#,
            16#54#, 16#54#, 16#68#, 16#69#, 16#73#, 16#20#, 16#69#,
            16#73#, 16#20#, 16#74#, 16#68#, 16#65#, 16#20#, 16#63#,
            16#6F#, 16#6E#, 16#74#, 16#65#, 16#6E#, 16#74#, 16#2E#,
            16#58#, 16#40#,
            16#71#, 16#42#, 16#FD#, 16#2F#, 16#F9#, 16#6D#, 16#56#, 16#DB#,
            16#85#, 16#BE#, 16#E9#, 16#05#, 16#A7#, 16#6B#, 16#A1#, 16#D0#,
            16#B7#, 16#32#, 16#1A#, 16#95#, 16#C8#, 16#C4#, 16#D3#, 16#60#,
            16#7C#, 16#57#, 16#81#, 16#93#, 16#2B#, 16#7A#, 16#FB#, 16#87#,
            16#11#, 16#49#, 16#7D#, 16#FA#, 16#75#, 16#1B#, 16#F4#, 16#0B#,
            16#58#, 16#B3#, 16#BC#, 16#C3#, 16#23#, 16#00#, 16#B1#, 16#48#,
            16#7F#, 16#3D#, 16#B3#, 16#40#, 16#85#, 16#EE#, 16#F0#, 16#13#,
            16#BF#, 16#08#, 16#F4#, 16#A4#, 16#4D#, 16#6F#, 16#EF#, 16#0D#];

         Dec_Msg : COSE_Sign1_Message;
      begin
         Sign1.Decode (Expected_CBOR, Dec_Msg, Status);
         Check ("RFC eddsa-sig-01: Decode CBOR succeeds",
                Status = COSE_OK);

         if Status = COSE_OK then
            Check ("RFC eddsa-sig-01: Decoded sig length = 64",
                   Dec_Msg.Signature_Length = 64);

            --  Verify the decoded message with the RFC public key
            if Dec_Msg.Signature_Length = 64 then
               Sign1.Verify
                 (Msg          => Dec_Msg,
                  PK_Bytes     => RFC_PK,
                  External_AAD => Empty_AAD,
                  Status       => Status);
               Check ("RFC eddsa-sig-01: Verify decoded msg succeeds",
                      Status = COSE_OK);
            end if;
         end if;
      end;
   end;

   --  Test 11: Malformed CBOR input
   Put_Line ("");
   Put_Line ("Test 11: Malformed CBOR input");
   declare
      Bad_CBOR : constant Byte_Array (0 .. 7) :=
        [16#FF#, 16#FE#, 16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#];
      Dec_Msg : COSE_Sign1_Message;
   begin
      Sign1.Decode (Bad_CBOR, Dec_Msg, Status);
      Check ("Malformed CBOR: Decode fails",
             Status /= COSE_OK);
   end;

   declare
      Truncated : constant Byte_Array (0 .. 2) :=
        [16#D2#, 16#84#, 16#40#];  --  tag(18), array(4), bstr(0) - incomplete
      Dec_Msg : COSE_Sign1_Message;
   begin
      Sign1.Decode (Truncated, Dec_Msg, Status);
      Check ("Truncated CBOR: Decode fails",
             Status /= COSE_OK);
   end;

   --  Test 12: Invalid algorithm in message
   Put_Line ("");
   Put_Line ("Test 12: Invalid algorithm in decoded message");
   declare
      Tampered_Msg : COSE_Sign1_Message;
      Empty_AAD : constant Byte_Array (1 .. 0) := [others => 0];
   begin
      Sign1.Create
        (Payload      => Payload,
         SK_Seed      => SK_Seed,
         External_AAD => Empty_AAD,
         Msg          => Tampered_Msg,
         Status       => Status);
      if Status = COSE_OK then
         --  Set algorithm to HS256 (wrong for Sign1)
         Tampered_Msg.Protected_Header.Alg := Alg_HS256;
         Sign1.Verify
           (Msg          => Tampered_Msg,
            PK_Bytes     => PK_Correct,
            External_AAD => Empty_AAD,
            Status       => Status);
         Check ("Wrong algorithm: Verify fails",
                Status = COSE_Err_Invalid_Algorithm);
      end if;
   end;

   --  Summary
   Put_Line ("");
   Put_Line ("=== Results ===");
   Put_Line ("Passed:" & Natural'Image (Pass_Count));
   Put_Line ("Failed:" & Natural'Image (Fail_Count));

   if Fail_Count > 0 then
      Put_Line ("*** SOME TESTS FAILED ***");
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   else
      Put_Line ("All tests passed.");
   end if;

end Test_COSE_Sign1;
