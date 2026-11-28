iacc  (from our listing: opsites.py orig)
+0x0  mov  qword ptr [rsp + 8], rbx
+0x5  mov  r10d, 2
+0xb  mov  rbx, rcx
+0xe  movsxd  r11, r8d
+0x11  lea  r9d, [r10 - 1]
+0x15  test  r8d, r8d
+0x18  jle  0x3b
+0x1a  sub  rbx, rdx
+0x1d  npad  3
+0x20  mov  eax, dword ptr [rbx + rdx]
+0x23  lea  rdx, [rdx + 4]
+0x27  lea  ecx, [rax + rax*2]
+0x2a  mov  eax, dword ptr [rdx - 4]
+0x2d  add  eax, 5
+0x30  xor  r9d, ecx
+0x33  xor  r10d, eax
+0x36  dec  r11
+0x39  jne  0x20
+0x3b  mov  rbx, qword ptr [rsp + 8]
+0x40  mov  eax, r9d
+0x43  and  r9d, r10d
+0x46  or  eax, r10d
+0x49  imul  eax, r8d
+0x4d  add  eax, r9d
+0x50  ret  
