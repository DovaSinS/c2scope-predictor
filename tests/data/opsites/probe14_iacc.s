iacc  (from our listing: opsites.py orig)
+0x0  push  ebp
+0x1  mov  ebp, dword ptr [esp + 0x10]
+0x5  test  ebp, ebp
+0x7  push  edi
+0x8  mov  edi, 2
+0xd  lea  edx, [edi - 1]
+0x10  jle  0x39
+0x12  mov  eax, dword ptr [esp + 0x10]
+0x16  push  ebx
+0x17  push  esi
+0x18  mov  esi, dword ptr [esp + 0x14]
+0x1c  sub  esi, eax
+0x1e  mov  ebx, ebp
+0x20  mov  ecx, dword ptr [esi + eax]
+0x23  lea  ecx, [ecx + ecx*2]
+0x26  xor  edx, ecx
+0x28  mov  ecx, dword ptr [eax]
+0x2a  add  ecx, 5
+0x2d  xor  edi, ecx
+0x2f  add  eax, 4
+0x32  sub  ebx, 1
+0x35  jne  0x20
+0x37  pop  esi
+0x38  pop  ebx
+0x39  mov  eax, edx
+0x3b  or  eax, edi
+0x3d  imul  eax, ebp
+0x40  and  edx, edi
+0x42  pop  edi
+0x43  add  eax, edx
+0x45  pop  ebp
+0x46  ret  
