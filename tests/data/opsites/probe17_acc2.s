acc2  (from our listing: opsites.py orig)
+0x0  xorps  xmm1, xmm1
+0x3  movsxd  r9, r8d
+0x6  xor  r10d, r10d
+0x9  mov  r11, rdx
+0xc  movaps  xmm0, xmm1
+0xf  cmp  r9, 4
+0x13  jl  0x79
+0x15  mov  r8, rdx
+0x18  lea  rdx, [r9 - 4]
+0x1c  lea  rax, [rcx + 8]
+0x20  shr  rdx, 2
+0x24  sub  r8, rcx
+0x27  inc  rdx
+0x2a  lea  r10, [rdx*4]
+0x32  npad  14
+0x40  addss  xmm0, dword ptr [rax - 8]
+0x45  addss  xmm1, dword ptr [r8 + rax - 8]
+0x4c  add  rax, 0x10
+0x50  addss  xmm0, dword ptr [rax - 0x14]
+0x55  addss  xmm1, dword ptr [r8 + rax - 0x14]
+0x5c  addss  xmm0, dword ptr [rax - 0x10]
+0x61  addss  xmm1, dword ptr [r8 + rax - 0x10]
+0x68  addss  xmm0, dword ptr [rax - 0xc]
+0x6d  addss  xmm1, dword ptr [r8 + rax - 0xc]
+0x74  dec  rdx
+0x77  jne  0x40
+0x79  cmp  r10, r9
+0x7c  jge  0x9a
+0x7e  sub  rcx, r11
+0x81  lea  rax, [r11 + r10*4]
+0x85  sub  r9, r10
+0x88  addss  xmm0, dword ptr [rcx + rax]
+0x8d  addss  xmm1, dword ptr [rax]
+0x91  add  rax, 4
+0x95  dec  r9
+0x98  jne  0x88
+0x9a  mulss  xmm0, xmm1
+0x9e  ret  
