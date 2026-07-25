--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

--  Test program for COSE_Encrypt (multi-recipient) with ChaCha20-Poly1305.

with Ada.Command_Line;
with Ada.Text_IO;
with COSE;
with COSE.Encrypt;

procedure Test_COSE_Encrypt is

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

   Payload_Text : constant String := "This is the content.";
   Payload : Byte_Array (0 .. Payload_Text'Length - 1);

   Key_32 : constant Byte_Array (0 .. 31) :=
     [16#84#, 16#9b#, 16#57#, 16#21#, 16#9d#, 16#ae#, 16#48#, 16#de#,
      16#64#, 16#6d#, 16#07#, 16#db#, 16#b5#, 16#33#, 16#56#, 16#6e#,
      16#97#, 16#6a#, 16#9b#, 16#2f#, 16#57#, 16#5a#, 16#12#, 16#b8#,
      16#a1#, 16#e4#, 16#c5#, 16#9b#, 16#02#, 16#41#, 16#5e#, 16#72#];

   Wrong_Key : constant Byte_Array (0 .. 31) :=
     [16#00#, 16#01#, 16#02#, 16#03#, 16#04#, 16#05#, 16#06#, 16#07#,
      16#08#, 16#09#, 16#0a#, 16#0b#, 16#0c#, 16#0d#, 16#0e#, 16#0f#,
      16#10#, 16#11#, 16#12#, 16#13#, 16#14#, 16#15#, 16#16#, 16#17#,
      16#18#, 16#19#, 16#1a#, 16#1b#, 16#1c#, 16#1d#, 16#1e#, 16#1f#];

   Nonce_12 : constant Byte_Array (0 .. 11) :=
     [16#89#, 16#F5#, 16#2F#, 16#65#, 16#A1#, 16#C5#, 16#80#, 16#93#,
      16#3B#, 16#52#, 16#61#, 16#DD#];

   Empty_AAD : constant Byte_Array (1 .. 0) := [others => 0];

   Msg    : COSE_Encrypt_Message;
   Status : COSE_Status;

begin
   Put_Line ("=== COSE_Encrypt (Multi-Recipient) Tests ===");

   for I in Payload_Text'Range loop
      Payload (COSE.Offset (I - Payload_Text'First)) :=
        COSE.Byte (Character'Pos (Payload_Text (I)));
   end loop;

   ---------------------------------------------------------------------------
   Put_Line ("Test 1: Create + Open roundtrip");
   Encrypt.Create
     (Payload      => Payload,
      Key          => Key_32,
      Nonce        => Nonce_12,
      External_AAD => Empty_AAD,
      Msg          => Msg,
      Status       => Status);
   Check ("Create succeeds", Status = COSE_OK);
   Check ("Recipient_Count = 1", Msg.Recipient_Count = 1);
   Check ("Ciphertext_Length > 0", Msg.Ciphertext_Length > 0);

   declare
      PT     : Byte_Array (1 .. Max_Payload_Length) := [others => 0];
      PT_Len : Offset;
   begin
      Encrypt.Open
        (Msg              => Msg,
         Key              => Key_32,
         External_AAD     => Empty_AAD,
         Plaintext        => PT,
         Plaintext_Length => PT_Len,
         Status           => Status);
      Check ("Open succeeds", Status = COSE_OK);
      Check ("Plaintext length matches", PT_Len = Payload'Length);
      Check ("Plaintext matches payload",
             PT (1 .. PT_Len) = Payload);
   end;

   ---------------------------------------------------------------------------
   Put_Line ("Test 2: Open fails with wrong key");
   declare
      PT     : Byte_Array (1 .. Max_Payload_Length) := [others => 0];
      PT_Len : Offset;
   begin
      Encrypt.Open
        (Msg              => Msg,
         Key              => Wrong_Key,
         External_AAD     => Empty_AAD,
         Plaintext        => PT,
         Plaintext_Length => PT_Len,
         Status           => Status);
      Check ("Open with wrong key fails",
             Status = COSE_Err_Decryption_Failed);
   end;

   ---------------------------------------------------------------------------
   Put_Line ("Test 3: Add recipient");
   Encrypt.Add_Recipient (Msg, Status);
   Check ("Add_Recipient succeeds", Status = COSE_OK);
   Check ("Recipient_Count = 2", Msg.Recipient_Count = 2);

   declare
      PT     : Byte_Array (1 .. Max_Payload_Length) := [others => 0];
      PT_Len : Offset;
   begin
      Encrypt.Open
        (Msg              => Msg,
         Key              => Key_32,
         External_AAD     => Empty_AAD,
         Plaintext        => PT,
         Plaintext_Length => PT_Len,
         Status           => Status);
      Check ("Open still works after add recipient", Status = COSE_OK);
   end;

   ---------------------------------------------------------------------------
   Put_Line ("Test 4: Encode + Decode roundtrip");
   declare
      Encoded : Byte_Array (1 .. Max_Message_Length) := [others => 0];
      Enc_Len : Offset;
      Dec_Msg : COSE_Encrypt_Message;
   begin
      Encrypt.Encode (Msg, Encoded, Enc_Len, Status);
      Check ("Encode succeeds", Status = COSE_OK);
      Check ("Encoded length > 0", Enc_Len > 0);

      Encrypt.Decode (Encoded (1 .. Enc_Len), Dec_Msg, Status);
      Check ("Decode succeeds", Status = COSE_OK);
      Check ("Decoded recipient count matches",
             Dec_Msg.Recipient_Count = Msg.Recipient_Count);
      Check ("Decoded ciphertext matches",
             Dec_Msg.Ciphertext (1 .. Dec_Msg.Ciphertext_Length) =
             Msg.Ciphertext (1 .. Msg.Ciphertext_Length));
      Check ("Decoded IV matches",
             Dec_Msg.IV (1 .. Dec_Msg.IV_Length) =
             Msg.IV (1 .. Msg.IV_Length));
   end;

   ---------------------------------------------------------------------------
   Put_Line ("Test 5: Full roundtrip Create->Encode->Decode->Open");
   declare
      Msg5    : COSE_Encrypt_Message;
      Encoded : Byte_Array (1 .. Max_Message_Length) := [others => 0];
      Enc_Len : Offset;
      Dec_Msg : COSE_Encrypt_Message;
      PT      : Byte_Array (1 .. Max_Payload_Length) := [others => 0];
      PT_Len  : Offset;
   begin
      Encrypt.Create
        (Payload      => Payload,
         Key          => Key_32,
         Nonce        => Nonce_12,
         External_AAD => Empty_AAD,
         Msg          => Msg5,
         Status       => Status);
      Check ("Create succeeds", Status = COSE_OK);

      Encrypt.Encode (Msg5, Encoded, Enc_Len, Status);
      Check ("Encode succeeds", Status = COSE_OK);

      Encrypt.Decode (Encoded (1 .. Enc_Len), Dec_Msg, Status);
      Check ("Decode succeeds", Status = COSE_OK);

      Encrypt.Open
        (Msg              => Dec_Msg,
         Key              => Key_32,
         External_AAD     => Empty_AAD,
         Plaintext        => PT,
         Plaintext_Length => PT_Len,
         Status           => Status);
      Check ("Open after roundtrip succeeds", Status = COSE_OK);
      Check ("Plaintext matches", PT (1 .. PT_Len) = Payload);
   end;

   ---------------------------------------------------------------------------
   Put_Line ("Test 6: External AAD");
   declare
      Msg6 : COSE_Encrypt_Message;
      AAD  : constant Byte_Array (0 .. 3) :=
        [16#AA#, 16#BB#, 16#CC#, 16#DD#];
      PT     : Byte_Array (1 .. Max_Payload_Length) := [others => 0];
      PT_Len : Offset;
   begin
      Encrypt.Create
        (Payload      => Payload,
         Key          => Key_32,
         Nonce        => Nonce_12,
         External_AAD => AAD,
         Msg          => Msg6,
         Status       => Status);
      Check ("Create with AAD succeeds", Status = COSE_OK);

      Encrypt.Open
        (Msg              => Msg6,
         Key              => Key_32,
         External_AAD     => AAD,
         Plaintext        => PT,
         Plaintext_Length => PT_Len,
         Status           => Status);
      Check ("Open with same AAD succeeds", Status = COSE_OK);

      Encrypt.Open
        (Msg              => Msg6,
         Key              => Key_32,
         External_AAD     => Empty_AAD,
         Plaintext        => PT,
         Plaintext_Length => PT_Len,
         Status           => Status);
      Check ("Open with different AAD fails",
             Status = COSE_Err_Decryption_Failed);
   end;

   ---------------------------------------------------------------------------
   Put_Line ("Test 7: Malformed CBOR -> Decode fails");
   declare
      Malformed : constant Byte_Array (0 .. 3) :=
        [16#FF#, 16#FF#, 16#FF#, 16#FF#];
      Bad_Msg   : COSE_Encrypt_Message;
   begin
      Encrypt.Decode (Malformed, Bad_Msg, Status);
      Check ("Decode malformed CBOR fails", Status /= COSE_OK);
   end;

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

end Test_COSE_Encrypt;
