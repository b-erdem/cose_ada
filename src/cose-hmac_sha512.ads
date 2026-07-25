--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

--  Private helper: HMAC-SHA-512 (one-shot) used by COSE.Mac0 and COSE.Mac
--  for the HS512 algorithm.  Built on top of SPARKNaCl SHA-512.  Shared
--  here to avoid duplicating the HMAC construction (see review finding #8).

private package COSE.HMAC_SHA512 is

   pragma SPARK_Mode;

   Digest_Len : constant Offset := 64;

   --  Compute HMAC-SHA-512 (Key, Message (1 .. Msg_Len)).  The Digest
   --  out parameter MUST be a 64-byte slice beginning at index 1.
   --
   --  The internal key/ipad/opad buffers are scrubbed on return.
   procedure Compute
     (Key     : Byte_Array;
      Message : Byte_Array;
      Msg_Len : Offset;
      Digest  : out Byte_Array)
     with Pre  => Key'First >= 0
                  and then Key'Length >= 16
                  and then Message'First = 1
                  and then Msg_Len >= 0
                  and then Msg_Len <= Max_Structure_Length
                  and then Message'Length >= Msg_Len
                  and then Digest'First = 1
                  and then Digest'Length = Digest_Len;

end COSE.HMAC_SHA512;
