?bytefield@@YAHPEBUS@@0HH@Z  (from our listing: opsites.py orig)
+0x0  movzx  r10d, byte ptr [rcx + 0x10]
+0x5  movzx  r11d, byte ptr [rdx + 0x10]
+0xa  lea  ecx, [r11 + r9]
+0xe  lea  eax, [r10 + r8]
+0x12  imul  eax, ecx
+0x15  mov  ecx, r11d
+0x18  or  r11d, r8d
+0x1b  xor  ecx, r10d
+0x1e  and  r8d, r9d
+0x21  add  eax, ecx
+0x23  add  eax, r11d
+0x26  add  eax, r8d
+0x29  ret  
