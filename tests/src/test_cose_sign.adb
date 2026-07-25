--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

--  Test program for COSE_Sign (multi-signer) with EdDSA (Ed25519).
--
--  Tests:
--    1. Create + Verify roundtrip with correct key
--    2. Verification fails with wrong public key
--    3. Add second signer and verify both
--    4. Encode + Decode roundtrip
--    5. Full roundtrip: Create -> Encode -> Decode -> Verify
--    6. Empty payload
--    7. External AAD
--    8. Malformed CBOR -> Decode fails
--    9. Signer index out of range -> Verify fails

with Ada.Command_Line;
with Ada.Text_IO;
with COSE;
with COSE.Sign;
with COSE.Sign1;  --  for Derive_Public_Key

procedure Test_COSE_Sign is

   use Ada.Text_IO;
   use COSE;
   use type COSE.Offset;
   use type COSE.Byte_Array;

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

   --  32-byte secret key seed #1 (test key, NOT for production)
   SK_Seed_1 : constant Byte_Array (0 .. 31) :=
     [16#9d#, 16#61#, 16#b1#, 16#9d#, 16#ef#, 16#fd#, 16#5a#, 16#60#,
      16#ba#, 16#84#, 16#4a#, 16#f4#, 16#92#, 16#ec#, 16#2c#, 16#c4#,
      16#44#, 16#49#, 16#c5#, 16#69#, 16#7b#, 16#32#, 16#69#, 16#19#,
      16#70#, 16#3b#, 16#ac#, 16#03#, 16#1c#, 16#ae#, 16#7f#, 16#60#];

   --  32-byte secret key seed #2
   SK_Seed_2 : constant Byte_Array (0 .. 31) :=
     [16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#, 16#07#,
      16#08#, 16#09#, 16#0a#, 16#0b#, 16#0c#, 16#0d#, 16#0e#, 16#0f#,
      16#10#, 16#11#, 16#12#, 16#13#, 16#14#, 16#15#, 16#16#, 16#17#,
      16#18#, 16#19#, 16#1a#, 16#1b#, 16#1c#, 16#1d#, 16#1e#, 16#1f#];

   --  32-byte secret key seed #3 (wrong key for negative test)
   SK_Seed_3 : constant Byte_Array (0 .. 31) :=
     [16#ff#, 16#fe#, 16#fd#, 16#fc#, 16#fb#, 16#fa#, 16#f9#, 16#f8#,
      16#f7#, 16#f6#, 16#f5#, 16#f4#, 16#f3#, 16#f2#, 16#f1#, 16#f0#,
      16#ef#, 16#ee#, 16#ed#, 16#ec#, 16#eb#, 16#ea#, 16#e9#, 16#e8#,
      16#e7#, 16#e6#, 16#e5#, 16#e4#, 16#e3#, 16#e2#, 16#e1#, 16#e0#];

   Empty_AAD : constant Byte_Array (1 .. 0) := [others => 0];

   --  Derive public keys
   PK_1 : Byte_Array (0 .. 31) := [others => 0];
   PK_2 : Byte_Array (0 .. 31) := [others => 0];
   PK_3 : Byte_Array (0 .. 31) := [others => 0];

   Msg    : COSE_Sign_Message;
   Status : COSE_Status;

begin
   Put_Line ("=== COSE_Sign (Multi-Signer) Tests ===");

   --  Convert payload string to bytes
   for I in Payload_Text'Range loop
      Payload (COSE.Offset (I - Payload_Text'First)) :=
        COSE.Byte (Character'Pos (Payload_Text (I)));
   end loop;

   --  Derive public keys from seeds
   Sign1.Derive_Public_Key (SK_Seed_1, PK_1);
   Sign1.Derive_Public_Key (SK_Seed_2, PK_2);
   Sign1.Derive_Public_Key (SK_Seed_3, PK_3);

   ---------------------------------------------------------------------------
   --  Test 1: Create + Verify roundtrip
   ---------------------------------------------------------------------------
   Put_Line ("Test 1: Create + Verify roundtrip");
   Sign.Create
     (Payload      => Payload,
      SK_Seed      => SK_Seed_1,
      External_AAD => Empty_AAD,
      Msg          => Msg,
      Status       => Status);
   Check ("Create succeeds", Status = COSE_OK);
   Check ("Signer_Count = 1", Msg.Signer_Count = 1);

   Sign.Verify
     (Msg          => Msg,
      Signer_Idx   => 1,
      PK_Bytes     => PK_1,
      External_AAD => Empty_AAD,
      Status       => Status);
   Check ("Verify signer 1 succeeds", Status = COSE_OK);

   ---------------------------------------------------------------------------
   --  Test 2: Verify fails with wrong key
   ---------------------------------------------------------------------------
   Put_Line ("Test 2: Verify fails with wrong key");
   Sign.Verify
     (Msg          => Msg,
      Signer_Idx   => 1,
      PK_Bytes     => PK_3,
      External_AAD => Empty_AAD,
      Status       => Status);
   Check ("Verify with wrong key fails",
          Status = COSE_Err_Verification_Failed);

   ---------------------------------------------------------------------------
   --  Test 3: Add second signer and verify both
   ---------------------------------------------------------------------------
   Put_Line ("Test 3: Add second signer and verify both");
   Sign.Add_Signer
     (Msg          => Msg,
      SK_Seed      => SK_Seed_2,
      External_AAD => Empty_AAD,
      Status       => Status);
   Check ("Add_Signer succeeds", Status = COSE_OK);
   Check ("Signer_Count = 2", Msg.Signer_Count = 2);

   Sign.Verify
     (Msg          => Msg,
      Signer_Idx   => 1,
      PK_Bytes     => PK_1,
      External_AAD => Empty_AAD,
      Status       => Status);
   Check ("Verify signer 1 still succeeds", Status = COSE_OK);

   Sign.Verify
     (Msg          => Msg,
      Signer_Idx   => 2,
      PK_Bytes     => PK_2,
      External_AAD => Empty_AAD,
      Status       => Status);
   Check ("Verify signer 2 succeeds", Status = COSE_OK);

   --  Cross-verify: signer 2 with key 1 should fail
   Sign.Verify
     (Msg          => Msg,
      Signer_Idx   => 2,
      PK_Bytes     => PK_1,
      External_AAD => Empty_AAD,
      Status       => Status);
   Check ("Verify signer 2 with wrong key fails",
          Status = COSE_Err_Verification_Failed);

   ---------------------------------------------------------------------------
   --  Test 4: Encode + Decode roundtrip
   ---------------------------------------------------------------------------
   Put_Line ("Test 4: Encode + Decode roundtrip");
   declare
      Encoded : Byte_Array (1 .. Max_Message_Length) := [others => 0];
      Enc_Len : Offset;
      Dec_Msg : COSE_Sign_Message;
   begin
      Sign.Encode (Msg, Encoded, Enc_Len, Status);
      Check ("Encode succeeds", Status = COSE_OK);
      Check ("Encoded length > 0", Enc_Len > 0);

      Sign.Decode (Encoded (1 .. Enc_Len), Dec_Msg, Status);
      Check ("Decode succeeds", Status = COSE_OK);
      Check ("Decoded signer count matches",
             Dec_Msg.Signer_Count = Msg.Signer_Count);
      Check ("Decoded payload matches",
             Dec_Msg.Payload (1 .. Dec_Msg.Payload_Length) =
             Msg.Payload (1 .. Msg.Payload_Length));
   end;

   ---------------------------------------------------------------------------
   --  Test 5: Full roundtrip: Create -> Encode -> Decode -> Verify
   ---------------------------------------------------------------------------
   Put_Line ("Test 5: Full roundtrip Create->Encode->Decode->Verify");
   declare
      Msg5    : COSE_Sign_Message;
      Encoded : Byte_Array (1 .. Max_Message_Length) := [others => 0];
      Enc_Len : Offset;
      Dec_Msg : COSE_Sign_Message;
   begin
      Sign.Create
        (Payload      => Payload,
         SK_Seed      => SK_Seed_1,
         External_AAD => Empty_AAD,
         Msg          => Msg5,
         Status       => Status);
      Check ("Create succeeds", Status = COSE_OK);

      Sign.Add_Signer
        (Msg          => Msg5,
         SK_Seed      => SK_Seed_2,
         External_AAD => Empty_AAD,
         Status       => Status);
      Check ("Add_Signer succeeds", Status = COSE_OK);

      Sign.Encode (Msg5, Encoded, Enc_Len, Status);
      Check ("Encode succeeds", Status = COSE_OK);

      Sign.Decode (Encoded (1 .. Enc_Len), Dec_Msg, Status);
      Check ("Decode succeeds", Status = COSE_OK);

      Sign.Verify
        (Msg          => Dec_Msg,
         Signer_Idx   => 1,
         PK_Bytes     => PK_1,
         External_AAD => Empty_AAD,
         Status       => Status);
      Check ("Verify signer 1 after roundtrip", Status = COSE_OK);

      Sign.Verify
        (Msg          => Dec_Msg,
         Signer_Idx   => 2,
         PK_Bytes     => PK_2,
         External_AAD => Empty_AAD,
         Status       => Status);
      Check ("Verify signer 2 after roundtrip", Status = COSE_OK);
   end;

   ---------------------------------------------------------------------------
   --  Test 6: Empty payload
   ---------------------------------------------------------------------------
   Put_Line ("Test 6: Empty payload");
   declare
      Msg6      : COSE_Sign_Message;
      Empty_Pay : constant Byte_Array (1 .. 0) := [others => 0];
   begin
      Sign.Create
        (Payload      => Empty_Pay,
         SK_Seed      => SK_Seed_1,
         External_AAD => Empty_AAD,
         Msg          => Msg6,
         Status       => Status);
      Check ("Create with empty payload succeeds", Status = COSE_OK);

      Sign.Verify
        (Msg          => Msg6,
         Signer_Idx   => 1,
         PK_Bytes     => PK_1,
         External_AAD => Empty_AAD,
         Status       => Status);
      Check ("Verify with empty payload succeeds", Status = COSE_OK);
   end;

   ---------------------------------------------------------------------------
   --  Test 7: External AAD
   ---------------------------------------------------------------------------
   Put_Line ("Test 7: External AAD");
   declare
      Msg7 : COSE_Sign_Message;
      AAD  : constant Byte_Array (0 .. 3) :=
        [16#AA#, 16#BB#, 16#CC#, 16#DD#];
   begin
      Sign.Create
        (Payload      => Payload,
         SK_Seed      => SK_Seed_1,
         External_AAD => AAD,
         Msg          => Msg7,
         Status       => Status);
      Check ("Create with AAD succeeds", Status = COSE_OK);

      --  Verify with same AAD should pass
      Sign.Verify
        (Msg          => Msg7,
         Signer_Idx   => 1,
         PK_Bytes     => PK_1,
         External_AAD => AAD,
         Status       => Status);
      Check ("Verify with same AAD succeeds", Status = COSE_OK);

      --  Verify with different AAD should fail
      Sign.Verify
        (Msg          => Msg7,
         Signer_Idx   => 1,
         PK_Bytes     => PK_1,
         External_AAD => Empty_AAD,
         Status       => Status);
      Check ("Verify with different AAD fails",
             Status = COSE_Err_Verification_Failed);
   end;

   ---------------------------------------------------------------------------
   --  Test 8: Malformed CBOR -> Decode fails
   ---------------------------------------------------------------------------
   Put_Line ("Test 8: Malformed CBOR -> Decode fails");
   declare
      Malformed : constant Byte_Array (0 .. 3) :=
        [16#FF#, 16#FF#, 16#FF#, 16#FF#];
      Bad_Msg   : COSE_Sign_Message;
   begin
      Sign.Decode (Malformed, Bad_Msg, Status);
      Check ("Decode malformed CBOR fails", Status /= COSE_OK);
   end;

   ---------------------------------------------------------------------------
   --  Test 9: Signer index out of range
   ---------------------------------------------------------------------------
   Put_Line ("Test 9: Signer index out of range");
   declare
      Msg9 : COSE_Sign_Message;
   begin
      Sign.Create
        (Payload      => Payload,
         SK_Seed      => SK_Seed_1,
         External_AAD => Empty_AAD,
         Msg          => Msg9,
         Status       => Status);
      Check ("Create succeeds", Status = COSE_OK);

      --  Only 1 signer, try to verify signer 2
      Sign.Verify
        (Msg          => Msg9,
         Signer_Idx   => 2,
         PK_Bytes     => PK_1,
         External_AAD => Empty_AAD,
         Status       => Status);
      Check ("Verify out-of-range signer fails",
             Status = COSE_Err_Invalid_Message);
   end;

   ---------------------------------------------------------------------------
   --  Summary
   ---------------------------------------------------------------------------
   New_Line;
   Put_Line ("Results: " & Natural'Image (Pass_Count) & " passed,"
             & Natural'Image (Fail_Count) & " failed.");

   if Fail_Count > 0 then
      Put_Line ("SOME TESTS FAILED!");
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   else
      Put_Line ("ALL TESTS PASSED.");
   end if;

end Test_COSE_Sign;
