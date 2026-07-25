--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

--  Test program for COSE_Mac0 with HMAC-SHA-256.
--
--  Tests:
--    1. Create + Verify roundtrip with correct key
--    2. Verification fails with wrong key
--    3. Verification fails with tampered payload
--    4. Verification fails with tampered tag
--    5. Encode + Decode roundtrip
--    6. Create + Encode + Decode + Verify full roundtrip
--    7. Empty payload
--    8. External AAD

with Ada.Command_Line;
with Ada.Text_IO;
with COSE;
with COSE.Mac0;

procedure Test_COSE_Mac0 is

   use Ada.Text_IO;
   use COSE;
   use type COSE.Offset;
   use type COSE.Byte;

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

   --  128-bit key: 0x000102...0f
   Key_16 : constant Byte_Array (0 .. 15) :=
     [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

   --  Wrong key for negative test
   Wrong_Key : constant Byte_Array (0 .. 15) :=
     [16, 17, 18, 19, 20, 21, 22, 23,
      24, 25, 26, 27, 28, 29, 30, 31];

   Empty_AAD : constant Byte_Array (1 .. 0) :=
     [others => 0];

   Msg    : COSE_Mac0_Message;
   Status : COSE_Status;

begin
   Put_Line ("=== COSE_Mac0 Tests ===");

   --  Convert payload string to bytes
   for I in Payload_Text'Range loop
      Payload (COSE.Offset (I - Payload_Text'First)) :=
        COSE.Byte (Character'Pos (Payload_Text (I)));
   end loop;

   --  Test 1: Create + Verify roundtrip
   Put_Line ("");
   Put_Line ("Test 1: Create + Verify roundtrip");
   Mac0.Create
     (Payload      => Payload,
      Key          => Key_16,
      External_AAD => Empty_AAD,
      Msg          => Msg,
      Status       => Status);
   Check ("Create succeeds", Status = COSE_OK);
   Check ("Tag length = 32", Msg.Tag_Length = 32);
   Check ("Payload preserved",
          Msg.Payload_Length = Payload'Length);
   Check ("Algorithm = HS256",
          Msg.Protected_Header.Alg = Alg_HS256);

   Mac0.Verify
     (Msg          => Msg,
      Key          => Key_16,
      External_AAD => Empty_AAD,
      Status       => Status);
   Check ("Verify succeeds with correct key", Status = COSE_OK);

   --  Test 2: Wrong key
   Put_Line ("");
   Put_Line ("Test 2: Wrong key");
   Mac0.Verify
     (Msg          => Msg,
      Key          => Wrong_Key,
      External_AAD => Empty_AAD,
      Status       => Status);
   Check ("Verify fails with wrong key",
          Status = COSE_Err_Verification_Failed);

   --  Test 3: Tampered payload
   Put_Line ("");
   Put_Line ("Test 3: Tampered payload");
   declare
      Tampered : COSE_Mac0_Message := Msg;
   begin
      if Tampered.Payload_Length > 0 then
         Tampered.Payload (1) := Tampered.Payload (1) xor 16#FF#;
      end if;
      Mac0.Verify
        (Msg          => Tampered,
         Key          => Key_16,
         External_AAD => Empty_AAD,
         Status       => Status);
      Check ("Verify fails with tampered payload",
             Status = COSE_Err_Verification_Failed);
   end;

   --  Test 4: Tampered tag
   Put_Line ("");
   Put_Line ("Test 4: Tampered tag");
   declare
      Tampered : COSE_Mac0_Message := Msg;
   begin
      Tampered.Tag (1) := Tampered.Tag (1) xor 16#FF#;
      Mac0.Verify
        (Msg          => Tampered,
         Key          => Key_16,
         External_AAD => Empty_AAD,
         Status       => Status);
      Check ("Verify fails with tampered tag",
             Status = COSE_Err_Verification_Failed);
   end;

   --  Test 5: Encode + Decode roundtrip
   Put_Line ("");
   Put_Line ("Test 5: Encode + Decode roundtrip");
   declare
      Encoded     : Byte_Array (1 .. Max_Message_Length) := [others => 0];
      Encoded_Len : Offset;
      Decoded     : COSE_Mac0_Message;
      Enc_Status  : COSE_Status;
      Dec_Status  : COSE_Status;
   begin
      Mac0.Encode (Msg, Encoded, Encoded_Len, Enc_Status);
      Check ("Encode succeeds", Enc_Status = COSE_OK);
      Check ("Encoded length > 0", Encoded_Len > 0);

      if Enc_Status = COSE_OK then
         Mac0.Decode
           (Encoded (1 .. Encoded_Len), Decoded, Dec_Status);
         Check ("Decode succeeds", Dec_Status = COSE_OK);

         if Dec_Status = COSE_OK then
            Check ("Decoded payload length matches",
                   Decoded.Payload_Length = Msg.Payload_Length);
            Check ("Decoded tag length matches",
                   Decoded.Tag_Length = Msg.Tag_Length);
            Check ("Decoded algorithm matches",
                   Decoded.Protected_Header.Alg = Alg_HS256);

            --  Verify the decoded payload content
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

            --  Verify the decoded tag content
            if Decoded.Tag_Length = Msg.Tag_Length
              and then Decoded.Tag_Length > 0
            then
               declare
                  Match : Boolean := True;
               begin
                  for I in 1 .. Decoded.Tag_Length loop
                     if Decoded.Tag (I) /= Msg.Tag (I) then
                        Match := False;
                        exit;
                     end if;
                  end loop;
                  Check ("Decoded tag content matches", Match);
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
      Decoded     : COSE_Mac0_Message;
   begin
      Mac0.Encode (Msg, Encoded, Encoded_Len, Status);
      if Status = COSE_OK then
         Mac0.Decode (Encoded (1 .. Encoded_Len), Decoded, Status);
         if Status = COSE_OK then
            Mac0.Verify
              (Msg          => Decoded,
               Key          => Key_16,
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
      Empty_Msg     : COSE_Mac0_Message;
   begin
      Mac0.Create
        (Payload      => Empty_Payload,
         Key          => Key_16,
         External_AAD => Empty_AAD,
         Msg          => Empty_Msg,
         Status       => Status);
      Check ("Create with empty payload succeeds",
             Status = COSE_OK);
      if Status = COSE_OK then
         Mac0.Verify
           (Msg          => Empty_Msg,
            Key          => Key_16,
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
      AAD_Msg : COSE_Mac0_Message;
   begin
      Mac0.Create
        (Payload      => Payload,
         Key          => Key_16,
         External_AAD => AAD,
         Msg          => AAD_Msg,
         Status       => Status);
      Check ("Create with AAD succeeds", Status = COSE_OK);

      if Status = COSE_OK then
         --  Verify with same AAD should succeed
         Mac0.Verify
           (Msg          => AAD_Msg,
            Key          => Key_16,
            External_AAD => AAD,
            Status       => Status);
         Check ("Verify with matching AAD succeeds",
                Status = COSE_OK);

         --  Verify with different AAD should fail
         Mac0.Verify
           (Msg          => AAD_Msg,
            Key          => Key_16,
            External_AAD => Empty_AAD,
            Status       => Status);
         Check ("Verify with wrong AAD fails",
                Status = COSE_Err_Verification_Failed);
      end if;
   end;

   --  Test 9: RFC 9052 / cose-wg test vector "mac-pass-01"
   --  Direct key + HMAC-SHA-256
   --  Source: https://github.com/cose-wg/Examples/blob/master/mac0-tests/mac-pass-01.json
   Put_Line ("");
   Put_Line ("Test 9: RFC test vector mac-pass-01");
   declare
      --  Key: 849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188
      RFC_Key : constant Byte_Array (0 .. 31) :=
        [16#84#, 16#9b#, 16#57#, 16#21#, 16#9d#, 16#ae#, 16#48#, 16#de#,
         16#64#, 16#6d#, 16#07#, 16#db#, 16#b5#, 16#33#, 16#56#, 16#6e#,
         16#97#, 16#66#, 16#86#, 16#45#, 16#7c#, 16#14#, 16#91#, 16#be#,
         16#3a#, 16#76#, 16#dc#, 16#ea#, 16#6c#, 16#42#, 16#71#, 16#88#];

      --  Expected tag: 176dce14c1e57430c13658233f41dc89aa4fa0ff9b8783f23b0ef51ca6b026bc
      Expected_Tag : constant Byte_Array (1 .. 32) :=
        [16#17#, 16#6d#, 16#ce#, 16#14#, 16#c1#, 16#e5#, 16#74#, 16#30#,
         16#c1#, 16#36#, 16#58#, 16#23#, 16#3f#, 16#41#, 16#dc#, 16#89#,
         16#aa#, 16#4f#, 16#a0#, 16#ff#, 16#9b#, 16#87#, 16#83#, 16#f2#,
         16#3b#, 16#0e#, 16#f5#, 16#1c#, 16#a6#, 16#b0#, 16#26#, 16#bc#];

      --  Expected CBOR output:
      --  D18441A0A1010554546869732069732074686520636F6E74656E742E
      --  5820176DCE14C1E57430C13658233F41DC89AA4FA0FF9B8783F23B0EF51CA6B026BC
      Expected_CBOR : constant Byte_Array (1 .. 62) :=
        [16#D1#, 16#84#, 16#41#, 16#A0#, 16#A1#, 16#01#, 16#05#,
         16#54#, 16#54#, 16#68#, 16#69#, 16#73#, 16#20#, 16#69#,
         16#73#, 16#20#, 16#74#, 16#68#, 16#65#, 16#20#, 16#63#,
         16#6F#, 16#6E#, 16#74#, 16#65#, 16#6E#, 16#74#, 16#2E#,
         16#58#, 16#20#,
         16#17#, 16#6d#, 16#ce#, 16#14#, 16#c1#, 16#e5#, 16#74#, 16#30#,
         16#c1#, 16#36#, 16#58#, 16#23#, 16#3f#, 16#41#, 16#dc#, 16#89#,
         16#aa#, 16#4f#, 16#a0#, 16#ff#, 16#9b#, 16#87#, 16#83#, 16#f2#,
         16#3b#, 16#0e#, 16#f5#, 16#1c#, 16#a6#, 16#b0#, 16#26#, 16#bc#];

      Empty_AAD : constant Byte_Array (1 .. 0) := [others => 0];
   begin
      --  Note: RFC mac-pass-01 places the algorithm in the UNPROTECTED header
      --  with an empty protected header. Our Create puts alg in protected
      --  (more secure), so we produce a different MAC_structure and thus a
      --  different tag. We test interoperability by decoding + verifying the
      --  RFC CBOR output.

      --  Decode the RFC CBOR and verify
      declare
         Dec_Msg : COSE_Mac0_Message;
      begin
         Mac0.Decode (Expected_CBOR, Dec_Msg, Status);
         Check ("RFC mac-pass-01: Decode CBOR succeeds",
                Status = COSE_OK);

         if Status = COSE_OK then
            --  Verify tag matches expected
            Check ("RFC mac-pass-01: Tag length = 32",
                   Dec_Msg.Tag_Length = 32);

            if Dec_Msg.Tag_Length = 32 then
               declare
                  Tag_Match : Boolean := True;
               begin
                  for I in Offset range 1 .. 32 loop
                     if Dec_Msg.Tag (I) /= Expected_Tag (I) then
                        Tag_Match := False;
                        exit;
                     end if;
                  end loop;
                  Check ("RFC mac-pass-01: Decoded tag matches", Tag_Match);
               end;
            end if;

            --  Verify the decoded message with the RFC key
            Mac0.Verify
              (Msg          => Dec_Msg,
               Key          => RFC_Key,
               External_AAD => Empty_AAD,
               Status       => Status);
            Check ("RFC mac-pass-01: Verify decoded message succeeds",
                   Status = COSE_OK);
         end if;
      end;
   end;

   --  Test 10: Malformed CBOR input
   Put_Line ("");
   Put_Line ("Test 10: Malformed CBOR input");
   declare
      --  Random garbage bytes
      Bad_CBOR : constant Byte_Array (0 .. 7) :=
        [16#FF#, 16#FE#, 16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#];
      Dec_Msg : COSE_Mac0_Message;
   begin
      Mac0.Decode (Bad_CBOR, Dec_Msg, Status);
      Check ("Malformed CBOR: Decode fails",
             Status /= COSE_OK);
   end;

   --  Truncated COSE message (valid tag + array header, then nothing)
   declare
      Truncated : constant Byte_Array (0 .. 2) :=
        [16#D1#, 16#84#, 16#40#];  --  tag(17), array(4), bstr(0) - incomplete
      Dec_Msg : COSE_Mac0_Message;
   begin
      Mac0.Decode (Truncated, Dec_Msg, Status);
      Check ("Truncated CBOR: Decode fails",
             Status /= COSE_OK);
   end;

   --  Test 11: HS512 Create + Verify roundtrip
   Put_Line ("");
   Put_Line ("Test 11: HS512 Create + Verify roundtrip");
   declare
      HS512_Msg : COSE_Mac0_Message;
      Empty_AAD : constant Byte_Array (1 .. 0) := [others => 0];
   begin
      Mac0.Create
        (Payload      => Payload,
         Key          => Key_16,
         External_AAD => Empty_AAD,
         Msg          => HS512_Msg,
         Status       => Status,
         Alg          => Alg_HS512);
      Check ("HS512: Create succeeds", Status = COSE_OK);

      if Status = COSE_OK then
         Check ("HS512: Tag length = 64", HS512_Msg.Tag_Length = 64);
         Check ("HS512: Algorithm = HS512",
                HS512_Msg.Protected_Header.Alg = Alg_HS512);

         Mac0.Verify
           (Msg          => HS512_Msg,
            Key          => Key_16,
            External_AAD => Empty_AAD,
            Status       => Status);
         Check ("HS512: Verify succeeds", Status = COSE_OK);

         --  Verify with wrong key fails
         Mac0.Verify
           (Msg          => HS512_Msg,
            Key          => Wrong_Key,
            External_AAD => Empty_AAD,
            Status       => Status);
         Check ("HS512: Wrong key fails",
                Status = COSE_Err_Verification_Failed);
      end if;
   end;

   --  Test 12: HS512 Encode + Decode roundtrip
   Put_Line ("");
   Put_Line ("Test 12: HS512 Encode + Decode roundtrip");
   declare
      HS512_Msg : COSE_Mac0_Message;
      Dec_Msg   : COSE_Mac0_Message;
      Empty_AAD : constant Byte_Array (1 .. 0) := [others => 0];
      Encoded   : Byte_Array (1 .. Max_Message_Length) := [others => 0];
      Enc_Len   : Offset;
   begin
      Mac0.Create
        (Payload      => Payload,
         Key          => Key_16,
         External_AAD => Empty_AAD,
         Msg          => HS512_Msg,
         Status       => Status,
         Alg          => Alg_HS512);
      if Status = COSE_OK then
         Mac0.Encode (HS512_Msg, Encoded, Enc_Len, Status);
         Check ("HS512: Encode succeeds", Status = COSE_OK);

         if Status = COSE_OK and then Enc_Len > 0 then
            Mac0.Decode (Encoded (1 .. Enc_Len), Dec_Msg, Status);
            Check ("HS512: Decode succeeds", Status = COSE_OK);

            if Status = COSE_OK then
               Check ("HS512: Decoded alg = HS512",
                      Dec_Msg.Protected_Header.Alg = Alg_HS512);
               Check ("HS512: Decoded tag length = 64",
                      Dec_Msg.Tag_Length = 64);

               Mac0.Verify
                 (Msg          => Dec_Msg,
                  Key          => Key_16,
                  External_AAD => Empty_AAD,
                  Status       => Status);
               Check ("HS512: Verify decoded succeeds", Status = COSE_OK);
            end if;
         end if;
      end if;
   end;

   --  Test 13: Invalid algorithm in message
   Put_Line ("");
   Put_Line ("Test 13: Invalid algorithm in decoded message");
   declare
      --  Create a valid message, then tamper with the algorithm
      Tampered_Msg : COSE_Mac0_Message;
      Empty_AAD : constant Byte_Array (1 .. 0) := [others => 0];
   begin
      Mac0.Create
        (Payload      => Payload,
         Key          => Key_16,
         External_AAD => Empty_AAD,
         Msg          => Tampered_Msg,
         Status       => Status);
      if Status = COSE_OK then
         --  Set algorithm to EdDSA (wrong for Mac0)
         Tampered_Msg.Protected_Header.Alg := Alg_EdDSA;
         Mac0.Verify
           (Msg          => Tampered_Msg,
            Key          => Key_16,
            External_AAD => Empty_AAD,
            Status       => Status);
         Check ("Wrong algorithm: Verify fails",
                Status = COSE_Err_Invalid_Algorithm);
      end if;
   end;

   --  Test 14: crit header with unknown label => COSE_Err_Critical_Unknown
   --  CBOR: 17([h'A2010502811864', {}, h'74657374', h'00' * 32])
   --  Protected = {1: 5, 2: [100]}  (100 is not a recognized label)
   Put_Line ("");
   Put_Line ("Test 14: crit header with unknown label");
   declare
      Crit_Unknown : Byte_Array (1 .. 50) := [others => 0];
   begin
      Crit_Unknown (1) := 16#D1#;          --  tag 17
      Crit_Unknown (2) := 16#84#;          --  array(4)
      Crit_Unknown (3) := 16#47#;          --  bstr(7)
      Crit_Unknown (4) := 16#A2#;          --  map(2)
      Crit_Unknown (5) := 16#01#;          --  key 1 (alg)
      Crit_Unknown (6) := 16#05#;          --  val 5 (HS256)
      Crit_Unknown (7) := 16#02#;          --  key 2 (crit)
      Crit_Unknown (8) := 16#81#;          --  array(1)
      Crit_Unknown (9) := 16#18#;          --  uint(100) header
      Crit_Unknown (10) := 16#64#;         --  uint(100) arg
      Crit_Unknown (11) := 16#A0#;         --  {} empty unprotected
      Crit_Unknown (12) := 16#44#;         --  bstr(4)
      Crit_Unknown (13) := 16#74#;         --  't'
      Crit_Unknown (14) := 16#65#;         --  'e'
      Crit_Unknown (15) := 16#73#;         --  's'
      Crit_Unknown (16) := 16#74#;         --  't'
      Crit_Unknown (17) := 16#58#;         --  bstr(32) header
      Crit_Unknown (18) := 16#20#;         --  bstr(32) arg
      --  bytes 19..50 are zero (dummy tag)
      declare
         Dec_Msg : COSE_Mac0_Message;
      begin
         Mac0.Decode (Crit_Unknown, Dec_Msg, Status);
         Check ("crit with unknown label => Critical_Unknown",
                Status = COSE_Err_Critical_Unknown);
      end;
   end;

   --  Test 15: crit header with recognized label => OK
   --  Protected = {1: 5, 2: [1]}  (1 = alg, recognized)
   Put_Line ("");
   Put_Line ("Test 15: crit header with recognized label");
   declare
      Crit_Known : Byte_Array (1 .. 49) := [others => 0];
   begin
      Crit_Known (1) := 16#D1#;            --  tag 17
      Crit_Known (2) := 16#84#;            --  array(4)
      Crit_Known (3) := 16#46#;            --  bstr(6)
      Crit_Known (4) := 16#A2#;            --  map(2)
      Crit_Known (5) := 16#01#;            --  key 1 (alg)
      Crit_Known (6) := 16#05#;            --  val 5 (HS256)
      Crit_Known (7) := 16#02#;            --  key 2 (crit)
      Crit_Known (8) := 16#81#;            --  array(1)
      Crit_Known (9) := 16#01#;            --  [1] (alg is recognized)
      Crit_Known (10) := 16#A0#;           --  {} empty unprotected
      Crit_Known (11) := 16#44#;           --  bstr(4)
      Crit_Known (12) := 16#74#;           --  't'
      Crit_Known (13) := 16#65#;           --  'e'
      Crit_Known (14) := 16#73#;           --  's'
      Crit_Known (15) := 16#74#;           --  't'
      Crit_Known (16) := 16#58#;           --  bstr(32) header
      Crit_Known (17) := 16#20#;           --  bstr(32) arg
      --  bytes 18..49 are zero (dummy tag)
      declare
         Dec_Msg : COSE_Mac0_Message;
      begin
         Mac0.Decode (Crit_Known, Dec_Msg, Status);
         Check ("crit with known label => OK", Status = COSE_OK);
         if Status = COSE_OK then
            Check ("crit recognized: alg = HS256",
                   Dec_Msg.Protected_Header.Alg = Alg_HS256);
            Check ("crit recognized: Crit_Count = 1",
                   Dec_Msg.Protected_Header.Crit_Count = 1);
         end if;
      end;
   end;

   --  Test 16: crit header with mixed known+unknown => Critical_Unknown
   --  Protected = {1: 5, 2: [1, 100]}  (100 is unknown)
   Put_Line ("");
   Put_Line ("Test 16: crit header with mixed known+unknown");
   declare
      Crit_Mixed : Byte_Array (1 .. 51) := [others => 0];
   begin
      Crit_Mixed (1) := 16#D1#;            --  tag 17
      Crit_Mixed (2) := 16#84#;            --  array(4)
      Crit_Mixed (3) := 16#48#;            --  bstr(8)
      Crit_Mixed (4) := 16#A2#;            --  map(2)
      Crit_Mixed (5) := 16#01#;            --  key 1 (alg)
      Crit_Mixed (6) := 16#05#;            --  val 5 (HS256)
      Crit_Mixed (7) := 16#02#;            --  key 2 (crit)
      Crit_Mixed (8) := 16#82#;            --  array(2)
      Crit_Mixed (9) := 16#01#;            --  1 (known)
      Crit_Mixed (10) := 16#18#;           --  uint(100) header
      Crit_Mixed (11) := 16#64#;           --  uint(100) arg
      Crit_Mixed (12) := 16#A0#;           --  {} empty unprotected
      Crit_Mixed (13) := 16#44#;           --  bstr(4)
      Crit_Mixed (14) := 16#74#;           --  't'
      Crit_Mixed (15) := 16#65#;           --  'e'
      Crit_Mixed (16) := 16#73#;           --  's'
      Crit_Mixed (17) := 16#74#;           --  't'
      Crit_Mixed (18) := 16#58#;           --  bstr(32) header
      Crit_Mixed (19) := 16#20#;           --  bstr(32) arg
      --  bytes 20..51 are zero (dummy tag)
      declare
         Dec_Msg : COSE_Mac0_Message;
      begin
         Mac0.Decode (Crit_Mixed, Dec_Msg, Status);
         Check ("crit mixed known+unknown => Critical_Unknown",
                Status = COSE_Err_Critical_Unknown);
      end;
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

end Test_COSE_Mac0;
