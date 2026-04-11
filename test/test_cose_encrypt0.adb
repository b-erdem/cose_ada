--  Copyright (C) 2025 Baris Erdem <baris@erdem.dev>
--  SPDX-License-Identifier: Apache-2.0

--  Test program for COSE_Encrypt0 with ChaCha20-Poly1305.
--
--  Tests:
--    1. Create + Open roundtrip
--    2. Decryption fails with wrong key
--    3. Decryption fails with tampered ciphertext
--    4. Decryption fails with tampered tag
--    5. Encode + Decode roundtrip
--    6. Full roundtrip: Create -> Encode -> Decode -> Open
--    7. External AAD
--    8. Different nonce produces different ciphertext

with Ada.Command_Line;
with Ada.Text_IO;
with Ada.Streams;
with COSE;
with COSE.Encrypt0;

procedure Test_COSE_Encrypt0 is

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

   --  32-byte symmetric key
   Key : constant Byte_Array (0 .. 31) :=
     [16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#, 16#07#,
      16#08#, 16#09#, 16#0a#, 16#0b#, 16#0c#, 16#0d#, 16#0e#, 16#0f#,
      16#10#, 16#11#, 16#12#, 16#13#, 16#14#, 16#15#, 16#16#, 16#17#,
      16#18#, 16#19#, 16#1a#, 16#1b#, 16#1c#, 16#1d#, 16#1e#, 16#1f#];

   Wrong_Key : constant Byte_Array (0 .. 31) :=
     [16#ff#, 16#fe#, 16#fd#, 16#fc#, 16#fb#, 16#fa#, 16#f9#, 16#f8#,
      16#f7#, 16#f6#, 16#f5#, 16#f4#, 16#f3#, 16#f2#, 16#f1#, 16#f0#,
      16#ef#, 16#ee#, 16#ed#, 16#ec#, 16#eb#, 16#ea#, 16#e9#, 16#e8#,
      16#e7#, 16#e6#, 16#e5#, 16#e4#, 16#e3#, 16#e2#, 16#e1#, 16#e0#];

   --  12-byte nonce
   Nonce : constant Byte_Array (0 .. 11) :=
     [16#00#, 16#00#, 16#00#, 16#00#,
      16#00#, 16#00#, 16#00#, 16#00#,
      16#00#, 16#00#, 16#00#, 16#01#];

   Nonce2 : constant Byte_Array (0 .. 11) :=
     [16#00#, 16#00#, 16#00#, 16#00#,
      16#00#, 16#00#, 16#00#, 16#00#,
      16#00#, 16#00#, 16#00#, 16#02#];

   Empty_AAD : constant Byte_Array (1 .. 0) := [others => 0];

   Msg    : COSE_Encrypt0_Message;
   Status : COSE_Status;

begin
   Put_Line ("=== COSE_Encrypt0 Tests ===");

   --  Convert payload string to bytes
   for I in Payload_Text'Range loop
      Payload (Stream_Element_Offset (I - Payload_Text'First)) :=
        Stream_Element (Character'Pos (Payload_Text (I)));
   end loop;

   --  Test 1: Create + Open roundtrip
   Put_Line ("");
   Put_Line ("Test 1: Create + Open roundtrip");
   Encrypt0.Create
     (Payload      => Payload,
      Key          => Key,
      Nonce        => Nonce,
      External_AAD => Empty_AAD,
      Msg          => Msg,
      Status       => Status);
   Check ("Create succeeds", Status = COSE_OK);
   Check ("Ciphertext length = payload + 16",
          Msg.Ciphertext_Length = Payload'Length + 16);
   Check ("IV length = 12", Msg.IV_Length = 12);
   Check ("Algorithm = ChaCha20/Poly1305",
          Msg.Protected_Header.Alg = Alg_ChaCha20_Poly);

   if Status = COSE_OK then
      declare
         PT     : Byte_Array (1 .. Max_Payload_Length) := [others => 0];
         PT_Len : Offset;
      begin
         Encrypt0.Open
           (Msg              => Msg,
            Key              => Key,
            External_AAD     => Empty_AAD,
            Plaintext        => PT,
            Plaintext_Length => PT_Len,
            Status           => Status);
         Check ("Open succeeds", Status = COSE_OK);
         Check ("Plaintext length matches",
                PT_Len = Payload'Length);

         if Status = COSE_OK and then PT_Len = Payload'Length then
            declare
               Match : Boolean := True;
            begin
               for I in 0 .. PT_Len - 1 loop
                  if PT (I + 1) /= Payload (Payload'First + I) then
                     Match := False;
                     exit;
                  end if;
               end loop;
               Check ("Plaintext content matches", Match);
            end;
         end if;
      end;
   end if;

   --  Test 2: Wrong key
   Put_Line ("");
   Put_Line ("Test 2: Wrong key");
   declare
      PT     : Byte_Array (1 .. Max_Payload_Length) := [others => 0];
      PT_Len : Offset;
   begin
      Encrypt0.Open
        (Msg              => Msg,
         Key              => Wrong_Key,
         External_AAD     => Empty_AAD,
         Plaintext        => PT,
         Plaintext_Length => PT_Len,
         Status           => Status);
      Check ("Open fails with wrong key",
             Status = COSE_Err_Decryption_Failed);
   end;

   --  Test 3: Tampered ciphertext
   Put_Line ("");
   Put_Line ("Test 3: Tampered ciphertext");
   declare
      Tampered : COSE_Encrypt0_Message := Msg;
      PT       : Byte_Array (1 .. Max_Payload_Length) := [others => 0];
      PT_Len   : Offset;
   begin
      if Tampered.Ciphertext_Length > 16 then
         Tampered.Ciphertext (1) := Tampered.Ciphertext (1) xor 16#FF#;
      end if;
      Encrypt0.Open
        (Msg              => Tampered,
         Key              => Key,
         External_AAD     => Empty_AAD,
         Plaintext        => PT,
         Plaintext_Length => PT_Len,
         Status           => Status);
      Check ("Open fails with tampered ciphertext",
             Status = COSE_Err_Decryption_Failed);
   end;

   --  Test 4: Tampered tag (last 16 bytes)
   Put_Line ("");
   Put_Line ("Test 4: Tampered tag");
   declare
      Tampered : COSE_Encrypt0_Message := Msg;
      PT       : Byte_Array (1 .. Max_Payload_Length) := [others => 0];
      PT_Len   : Offset;
   begin
      --  Flip a bit in the last byte (part of Poly1305 tag)
      Tampered.Ciphertext (Tampered.Ciphertext_Length) :=
        Tampered.Ciphertext (Tampered.Ciphertext_Length) xor 16#01#;
      Encrypt0.Open
        (Msg              => Tampered,
         Key              => Key,
         External_AAD     => Empty_AAD,
         Plaintext        => PT,
         Plaintext_Length => PT_Len,
         Status           => Status);
      Check ("Open fails with tampered tag",
             Status = COSE_Err_Decryption_Failed);
   end;

   --  Test 5: Encode + Decode roundtrip
   Put_Line ("");
   Put_Line ("Test 5: Encode + Decode roundtrip");
   declare
      Encoded     : Byte_Array (1 .. Max_Message_Length) := [others => 0];
      Encoded_Len : Offset;
      Decoded     : COSE_Encrypt0_Message;
      Enc_Status  : COSE_Status;
      Dec_Status  : COSE_Status;
   begin
      Encrypt0.Encode (Msg, Encoded, Encoded_Len, Enc_Status);
      Check ("Encode succeeds", Enc_Status = COSE_OK);
      Check ("Encoded length > 0", Encoded_Len > 0);

      if Enc_Status = COSE_OK then
         Encrypt0.Decode
           (Encoded (1 .. Encoded_Len), Decoded, Dec_Status);
         Check ("Decode succeeds", Dec_Status = COSE_OK);

         if Dec_Status = COSE_OK then
            Check ("Decoded ciphertext length matches",
                   Decoded.Ciphertext_Length = Msg.Ciphertext_Length);
            Check ("Decoded IV length matches",
                   Decoded.IV_Length = Msg.IV_Length);
            Check ("Decoded algorithm matches",
                   Decoded.Protected_Header.Alg = Alg_ChaCha20_Poly);
         end if;
      end if;
   end;

   --  Test 6: Full roundtrip (Create -> Encode -> Decode -> Open)
   Put_Line ("");
   Put_Line ("Test 6: Full roundtrip");
   declare
      Encoded     : Byte_Array (1 .. Max_Message_Length) := [others => 0];
      Encoded_Len : Offset;
      Decoded     : COSE_Encrypt0_Message;
      PT          : Byte_Array (1 .. Max_Payload_Length) := [others => 0];
      PT_Len      : Offset;
   begin
      Encrypt0.Encode (Msg, Encoded, Encoded_Len, Status);
      if Status = COSE_OK then
         Encrypt0.Decode (Encoded (1 .. Encoded_Len), Decoded, Status);
         if Status = COSE_OK then
            Encrypt0.Open
              (Msg              => Decoded,
               Key              => Key,
               External_AAD     => Empty_AAD,
               Plaintext        => PT,
               Plaintext_Length => PT_Len,
               Status           => Status);
            Check ("Full roundtrip open succeeds",
                   Status = COSE_OK);
            if Status = COSE_OK then
               Check ("Full roundtrip plaintext length",
                      PT_Len = Payload'Length);
            end if;
         else
            Check ("Full roundtrip decode", False);
         end if;
      else
         Check ("Full roundtrip encode", False);
      end if;
   end;

   --  Test 7: External AAD
   Put_Line ("");
   Put_Line ("Test 7: External AAD");
   declare
      AAD     : constant Byte_Array (0 .. 7) :=
        [16#AA#, 16#BB#, 16#CC#, 16#DD#,
         16#EE#, 16#FF#, 16#00#, 16#11#];
      AAD_Msg : COSE_Encrypt0_Message;
      PT      : Byte_Array (1 .. Max_Payload_Length) := [others => 0];
      PT_Len  : Offset;
   begin
      Encrypt0.Create
        (Payload      => Payload,
         Key          => Key,
         Nonce        => Nonce,
         External_AAD => AAD,
         Msg          => AAD_Msg,
         Status       => Status);
      Check ("Create with AAD succeeds", Status = COSE_OK);

      if Status = COSE_OK then
         Encrypt0.Open
           (Msg              => AAD_Msg,
            Key              => Key,
            External_AAD     => AAD,
            Plaintext        => PT,
            Plaintext_Length => PT_Len,
            Status           => Status);
         Check ("Open with matching AAD succeeds",
                Status = COSE_OK);

         Encrypt0.Open
           (Msg              => AAD_Msg,
            Key              => Key,
            External_AAD     => Empty_AAD,
            Plaintext        => PT,
            Plaintext_Length => PT_Len,
            Status           => Status);
         Check ("Open with wrong AAD fails",
                Status = COSE_Err_Decryption_Failed);
      end if;
   end;

   --  Test 8: Different nonce produces different ciphertext
   Put_Line ("");
   Put_Line ("Test 8: Nonce uniqueness");
   declare
      Msg2 : COSE_Encrypt0_Message;
      Diff : Boolean := False;
   begin
      Encrypt0.Create
        (Payload      => Payload,
         Key          => Key,
         Nonce        => Nonce2,
         External_AAD => Empty_AAD,
         Msg          => Msg2,
         Status       => Status);
      Check ("Create with different nonce succeeds",
             Status = COSE_OK);

      if Status = COSE_OK
        and then Msg2.Ciphertext_Length = Msg.Ciphertext_Length
      then
         for I in 1 .. Msg.Ciphertext_Length loop
            if Msg.Ciphertext (I) /= Msg2.Ciphertext (I) then
               Diff := True;
               exit;
            end if;
         end loop;
         Check ("Different nonce produces different ciphertext", Diff);
      end if;
   end;

   --  Test 9: RFC / cose-wg test vector "chacha-poly-enc-01"
   --  ChaCha20-Poly1305 Encrypt0
   --  Source: https://github.com/cose-wg/Examples/blob/master/chacha-poly-examples/chacha-poly-enc-01.json
   Put_Line ("");
   Put_Line ("Test 9: RFC test vector chacha-poly-enc-01");
   declare
      --  Key: 0F1E2D3C4B5A69788796A5B4C3D2E1F01F2E3D4C5B6A798897A6B5C4D3E2F100
      RFC_Key : constant Byte_Array (0 .. 31) :=
        [16#0F#, 16#1E#, 16#2D#, 16#3C#, 16#4B#, 16#5A#, 16#69#, 16#78#,
         16#87#, 16#96#, 16#A5#, 16#B4#, 16#C3#, 16#D2#, 16#E1#, 16#F0#,
         16#1F#, 16#2E#, 16#3D#, 16#4C#, 16#5B#, 16#6A#, 16#79#, 16#88#,
         16#97#, 16#A6#, 16#B5#, 16#C4#, 16#D3#, 16#E2#, 16#F1#, 16#00#];

      --  Nonce: 5C3A9950BD2852F66E6C8D4F
      RFC_Nonce : constant Byte_Array (0 .. 11) :=
        [16#5C#, 16#3A#, 16#99#, 16#50#, 16#BD#, 16#28#, 16#52#, 16#F6#,
         16#6E#, 16#6C#, 16#8D#, 16#4F#];

      --  Expected CBOR:
      --  D08344A1011818A1054C5C3A9950BD2852F66E6C8D4F
      --  5824CA119C45926DA993D29B5D0CAC9A84228C7668D492A1B9D7E32020EF21372E74DEF431B9
      Expected_CBOR : constant Byte_Array (0 .. 59) :=
        [16#D0#, 16#83#, 16#44#, 16#A1#, 16#01#, 16#18#, 16#18#,
         16#A1#, 16#05#, 16#4C#,
         16#5C#, 16#3A#, 16#99#, 16#50#, 16#BD#, 16#28#, 16#52#, 16#F6#,
         16#6E#, 16#6C#, 16#8D#, 16#4F#,
         16#58#, 16#24#,
         16#CA#, 16#11#, 16#9C#, 16#45#, 16#92#, 16#6D#, 16#A9#, 16#93#,
         16#D2#, 16#9B#, 16#5D#, 16#0C#, 16#AC#, 16#9A#, 16#84#, 16#22#,
         16#8C#, 16#76#, 16#68#, 16#D4#, 16#92#, 16#A1#, 16#B9#, 16#D7#,
         16#E3#, 16#20#, 16#20#, 16#EF#, 16#21#, 16#37#, 16#2E#, 16#74#,
         16#DE#, 16#F4#, 16#31#, 16#B9#];

      --  Expected ciphertext (including 16-byte tag):
      --  CA119C45926DA993D29B5D0CAC9A84228C7668D492A1B9D7E32020EF21372E74DEF431B9
      Expected_CT : constant Byte_Array (1 .. 36) :=
        [16#CA#, 16#11#, 16#9C#, 16#45#, 16#92#, 16#6D#, 16#A9#, 16#93#,
         16#D2#, 16#9B#, 16#5D#, 16#0C#, 16#AC#, 16#9A#, 16#84#, 16#22#,
         16#8C#, 16#76#, 16#68#, 16#D4#, 16#92#, 16#A1#, 16#B9#, 16#D7#,
         16#E3#, 16#20#, 16#20#, 16#EF#, 16#21#, 16#37#, 16#2E#, 16#74#,
         16#DE#, 16#F4#, 16#31#, 16#B9#];

      RFC_Msg : COSE_Encrypt0_Message;
      PT      : Byte_Array (1 .. Max_Payload_Length) := [others => 0];
      PT_Len  : Offset;
   begin
      --  Create Encrypt0 with RFC key and nonce
      Encrypt0.Create
        (Payload      => Payload,
         Key          => RFC_Key,
         Nonce        => RFC_Nonce,
         External_AAD => Empty_AAD,
         Msg          => RFC_Msg,
         Status       => Status);
      Check ("RFC chacha-poly-enc-01: Create succeeds", Status = COSE_OK);

      if Status = COSE_OK then
         Check ("RFC chacha-poly-enc-01: Ciphertext length = 36",
                RFC_Msg.Ciphertext_Length = 36);

         --  Compare ciphertext with expected
         if RFC_Msg.Ciphertext_Length = 36 then
            declare
               CT_Match : Boolean := True;
            begin
               for I in Offset range 1 .. 36 loop
                  if RFC_Msg.Ciphertext (I) /= Expected_CT (I) then
                     CT_Match := False;
                     exit;
                  end if;
               end loop;
               Check ("RFC chacha-poly-enc-01: Ciphertext matches", CT_Match);
            end;
         end if;

         --  Roundtrip: decrypt and verify plaintext
         Encrypt0.Open
           (Msg              => RFC_Msg,
            Key              => RFC_Key,
            External_AAD     => Empty_AAD,
            Plaintext        => PT,
            Plaintext_Length => PT_Len,
            Status           => Status);
         Check ("RFC chacha-poly-enc-01: Open succeeds", Status = COSE_OK);
         if Status = COSE_OK then
            Check ("RFC chacha-poly-enc-01: Plaintext length matches",
                   PT_Len = Payload'Length);
         end if;
      end if;

      --  Decode the expected CBOR and decrypt
      declare
         Dec_Msg : COSE_Encrypt0_Message;
      begin
         Encrypt0.Decode (Expected_CBOR, Dec_Msg, Status);
         Check ("RFC chacha-poly-enc-01: Decode CBOR succeeds",
                Status = COSE_OK);

         if Status = COSE_OK then
            Check ("RFC chacha-poly-enc-01: Decoded CT length = 36",
                   Dec_Msg.Ciphertext_Length = 36);

            if Dec_Msg.Ciphertext_Length >= 16
              and then Dec_Msg.IV_Length = 12
            then
               Encrypt0.Open
                 (Msg              => Dec_Msg,
                  Key              => RFC_Key,
                  External_AAD     => Empty_AAD,
                  Plaintext        => PT,
                  Plaintext_Length => PT_Len,
                  Status           => Status);
               Check ("RFC chacha-poly-enc-01: Open decoded msg succeeds",
                      Status = COSE_OK);
            end if;
         end if;
      end;
   end;

   --  Test 10: Malformed CBOR input
   Put_Line ("");
   Put_Line ("Test 10: Malformed CBOR input");
   declare
      Bad_CBOR : constant Byte_Array (0 .. 7) :=
        [16#FF#, 16#FE#, 16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#];
      Dec_Msg : COSE_Encrypt0_Message;
   begin
      Encrypt0.Decode (Bad_CBOR, Dec_Msg, Status);
      Check ("Malformed CBOR: Decode fails",
             Status /= COSE_OK);
   end;

   declare
      Truncated : constant Byte_Array (0 .. 2) :=
        [16#D0#, 16#83#, 16#40#];  --  tag(16), array(3), bstr(0) - incomplete
      Dec_Msg : COSE_Encrypt0_Message;
   begin
      Encrypt0.Decode (Truncated, Dec_Msg, Status);
      Check ("Truncated CBOR: Decode fails",
             Status /= COSE_OK);
   end;

   --  Test 11: Invalid algorithm in message
   Put_Line ("");
   Put_Line ("Test 11: Invalid algorithm in decoded message");
   declare
      Tampered_Msg : COSE_Encrypt0_Message;
      Empty_AAD : constant Byte_Array (1 .. 0) := [others => 0];
      PT      : Byte_Array (1 .. Max_Payload_Length) := [others => 0];
      PT_Len  : Offset;
   begin
      Encrypt0.Create
        (Payload      => Payload,
         Key          => Key,
         Nonce        => Nonce,
         External_AAD => Empty_AAD,
         Msg          => Tampered_Msg,
         Status       => Status);
      if Status = COSE_OK then
         --  Set algorithm to EdDSA (wrong for Encrypt0)
         Tampered_Msg.Protected_Header.Alg := Alg_EdDSA;
         Encrypt0.Open
           (Msg              => Tampered_Msg,
            Key              => Key,
            External_AAD     => Empty_AAD,
            Plaintext        => PT,
            Plaintext_Length => PT_Len,
            Status           => Status);
         Check ("Wrong algorithm: Open fails",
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

end Test_COSE_Encrypt0;
