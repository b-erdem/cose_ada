--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

with SPARKNaCl;
with SPARKNaCl.Hashing.SHA512;

package body COSE.HMAC_SHA512 is

   pragma SPARK_Mode;

   use type Interfaces.Unsigned_8;
   use type SPARKNaCl.I32;

   procedure Compute
     (Key     : Byte_Array;
      Message : Byte_Array;
      Msg_Len : Offset;
      Digest  : out Byte_Array)
   is
      use SPARKNaCl;
      use SPARKNaCl.Hashing.SHA512;

      IL : constant I32 := I32 (Msg_Len);

      --  Padded key (128 bytes)
      K0 : Byte_Seq (0 .. 127) := [others => 0];

      --  Inner input: ipad_key(128) || message
      Inner_Input  : Byte_Seq (0 .. 127 + IL) := [others => 0];
      Inner_Digest : SPARKNaCl.Hashing.SHA512.Digest := [others => 0];

      --  Outer input: opad_key(128) || inner_digest(64)
      Outer_Input  : Byte_Seq (0 .. 191) := [others => 0];
      Outer_Digest : SPARKNaCl.Hashing.SHA512.Digest := [others => 0];
   begin
      Digest := [others => 0];

      --  Step 1: Derive K0 (pad or hash the key)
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

      --  Step 2: Build inner input = (K0 XOR ipad) || message
      for I in K0'Range loop
         Inner_Input (I) := K0 (I) xor 16#36#;
      end loop;
      for I in I32 range 0 .. IL - 1 loop
         Inner_Input (128 + I) := SPARKNaCl.Byte (Message (Offset (I) + 1));
      end loop;

      --  Step 3: Hash inner
      Hash (Inner_Digest, Inner_Input);

      --  Step 4: Build outer input = (K0 XOR opad) || inner_digest
      for I in K0'Range loop
         Outer_Input (I) := K0 (I) xor 16#5C#;
      end loop;
      Outer_Input (128 .. 191) := Inner_Digest;

      --  Step 5: Hash outer
      Hash (Outer_Digest, Outer_Input);

      --  Step 6: Copy result to output
      for I in I32 range 0 .. 63 loop
         Digest (Offset (I) + 1) := Byte (Outer_Digest (I));
      end loop;

      --  Scrub sensitive key material (Fix #3).  These writes are
      --  intentional even though the locals go out of scope immediately
      --  after — we silence "possibly useless assignment" warnings here.
      pragma Warnings (Off, "possibly useless assignment");
      K0          := [others => 0];
      Inner_Input := [others => 0];
      Outer_Input := [others => 0];
      pragma Warnings (On, "possibly useless assignment");
   end Compute;

end COSE.HMAC_SHA512;
