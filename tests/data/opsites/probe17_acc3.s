acc3  (from our listing: opsites.py orig)
+0x0  movss  xmm2, dword ptr [rip -> __real@3f800000]
+0x8  movsxd  r9, r8d
+0xb  xor  r10d, r10d
+0xe  mov  r11, rdx
+0x11  movaps  xmm1, xmm3
+0x14  cmp  r9, 4
+0x18  jl  0x99
+0x1a  mov  r8, rdx
+0x1d  lea  rdx, [r9 - 4]
+0x21  lea  rax, [rcx + 8]
+0x25  shr  rdx, 2
+0x29  sub  r8, rcx
+0x2c  inc  rdx
+0x2f  lea  r10, [rdx*4]
+0x37  npad  9
+0x40  mulss  xmm1, dword ptr [rax - 8]
+0x45  mulss  xmm2, dword ptr [r8 + rax - 8]
+0x4c  add  rax, 0x10
+0x50  addss  xmm1, xmm3
+0x54  subss  xmm2, xmm3
+0x58  mulss  xmm1, dword ptr [rax - 0x14]
+0x5d  mulss  xmm2, dword ptr [r8 + rax - 0x14]
+0x64  addss  xmm1, xmm3
+0x68  subss  xmm2, xmm3
+0x6c  mulss  xmm1, dword ptr [rax - 0x10]
+0x71  mulss  xmm2, dword ptr [r8 + rax - 0x10]
+0x78  addss  xmm1, xmm3
+0x7c  subss  xmm2, xmm3
+0x80  mulss  xmm1, dword ptr [rax - 0xc]
+0x85  mulss  xmm2, dword ptr [r8 + rax - 0xc]
+0x8c  addss  xmm1, xmm3
+0x90  subss  xmm2, xmm3
+0x94  dec  rdx
+0x97  jne  0x40
+0x99  cmp  r10, r9
+0x9c  jge  0xc2
+0x9e  sub  rcx, r11
+0xa1  lea  rax, [r11 + r10*4]
+0xa5  sub  r9, r10
+0xa8  mulss  xmm1, dword ptr [rcx + rax]
+0xad  mulss  xmm2, dword ptr [rax]
+0xb1  add  rax, 4
+0xb5  addss  xmm1, xmm3
+0xb9  subss  xmm2, xmm3
+0xbd  dec  r9
+0xc0  jne  0xa8
+0xc2  movaps  xmm0, xmm1
+0xc5  mulss  xmm1, xmm2
+0xc9  addss  xmm0, xmm2
+0xcd  mulss  xmm0, xmm3
+0xd1  addss  xmm0, xmm1
+0xd5  ret  
