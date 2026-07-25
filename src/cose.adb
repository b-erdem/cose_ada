--  Copyright (C) 2025 Baris Erdem <brserdem@proton.me>
--  SPDX-License-Identifier: Apache-2.0

package body COSE is

   pragma SPARK_Mode;

   procedure Append
     (Buf    : in out Write_Buffer;
      Chunk  : Byte_Array;
      Status : out COSE_Status)
   is
      Len : constant Offset := Chunk'Length;
   begin
      if Len = 0 then
         Status := COSE_OK;
         return;
      end if;

      if Len > Buf.Capacity - Buf.Length then
         Status := COSE_Err_Buffer_Too_Small;
         return;
      end if;

      Buf.Data (Buf.Length + 1 .. Buf.Length + Len) := Chunk;
      Buf.Length := Buf.Length + Len;
      Status := COSE_OK;
   end Append;

end COSE;
