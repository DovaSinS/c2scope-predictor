sse_sort_probe  (from our listing: opsites.py orig)
+0x0  sub  rsp, 0x28
+0x4  movdqa  xmm5, xmmword ptr [rcx]
+0x8  movdqa  xmm3, xmmword ptr [rcx + 0x10]
+0xd  movdqa  xmm4, xmmword ptr [rcx + 0x20]
+0x12  movaps  xmmword ptr [rsp + 0x10], xmm6
+0x17  movaps  xmm6, xmmword ptr [rdx + 0x10]
+0x1b  movaps  xmmword ptr [rsp], xmm7
+0x1f  movaps  xmm7, xmmword ptr [rdx]
+0x22  movdqa  xmm2, xmm4
+0x26  movdqa  xmm0, xmm5
+0x2a  pand  xmm0, xmm3
+0x2e  pand  xmm2, xmm5
+0x32  movdqa  xmmword ptr [r8], xmm0
+0x37  movdqa  xmm0, xmm5
+0x3b  movdqa  xmm1, xmm5
+0x3f  pxor  xmm0, xmm3
+0x43  por  xmm1, xmm3
+0x47  movdqa  xmmword ptr [r8 + 0x20], xmm0
+0x4d  movdqa  xmmword ptr [r8 + 0x10], xmm1
+0x53  movdqa  xmm0, xmm4
+0x57  pandn  xmm4, xmm5
+0x5b  pandn  xmm0, xmm3
+0x5f  por  xmm2, xmm0
+0x63  movdqa  xmmword ptr [r8 + 0x40], xmm2
+0x69  movaps  xmm0, xmm7
+0x6c  movdqa  xmm1, xmm5
+0x70  andps  xmm0, xmm6
+0x73  paddd  xmm1, xmm3
+0x77  movdqa  xmmword ptr [r8 + 0x30], xmm1
+0x7d  movaps  xmmword ptr [r9], xmm0
+0x81  movaps  xmm0, xmm7
+0x84  xorps  xmm0, xmm6
+0x87  movaps  xmmword ptr [r9 + 0x20], xmm0
+0x8c  movaps  xmm1, xmm7
+0x8f  movaps  xmm0, xmm7
+0x92  orps  xmm1, xmm6
+0x95  mulps  xmm0, xmm6
+0x98  movaps  xmmword ptr [r9 + 0x10], xmm1
+0x9d  movaps  xmm1, xmm7
+0xa0  movaps  xmmword ptr [r9 + 0x40], xmm0
+0xa5  addps  xmm1, xmm6
+0xa8  movaps  xmm0, xmm7
+0xab  movaps  xmmword ptr [r9 + 0x30], xmm1
+0xb0  movdqa  xmmword ptr [r8 + 0x50], xmm4
+0xb6  subps  xmm7, xmm6
+0xb9  andnps  xmm0, xmm6
+0xbc  movaps  xmm6, xmmword ptr [rsp + 0x10]
+0xc1  movaps  xmmword ptr [r9 + 0x60], xmm7
+0xc6  movaps  xmm7, xmmword ptr [rsp]
+0xca  movaps  xmmword ptr [r9 + 0x50], xmm0
+0xcf  add  rsp, 0x28
+0xd3  ret  
