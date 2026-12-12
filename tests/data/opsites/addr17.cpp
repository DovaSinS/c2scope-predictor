// opsites (docs/c2/symkeys.md section 13), c2scope issue #5 claim 2 (reported by DovaSinS): `p + *q`, a pointer plus a
// load. /DEXTRA="EXTRA=, int d1, .., int d7" (seven unused int parameters) moves every parameter's key up by 7: q
// gets key 8, the load's hash 8 + (h(q) << 8) wraps to 8, and every OPADD (p, *q) sorts p first instead of the load.
// The code is the same both ways: the load is the destination (`mov rbx, [rdx]; add rbx, rcx`, lea2..lea5) or
// folded (`add rcx, [rdx]`), and in an address the index of a store or a mov load (`mov [rcx + rax], r8b`); only a
// movsx / movzx load follows the sort (rd2, rd2u: `[rax + rcx]` / `[rcx + rax]`). The address sums are no
// instruction of their own (opsites: gone); the adds were read as `same` before the rule.
#include <stddef.h>
#ifndef EXTRA
#define EXTRA
#endif
extern "C" void use(const void*);
__declspec(noinline) void lea2(char* p, const size_t* q EXTRA) { char* r = p + *q; use(r); use(r); use(p); }
__declspec(noinline) void lea3(char* p, const size_t* q EXTRA) { use(p + *q); use(p); }
__declspec(noinline) void lea4(char* p, const size_t* q EXTRA) { char* r = p + *q; *r = 0; use(p); use(r); }
__declspec(noinline) char* lea5(char* p, const size_t* q EXTRA) { char* r = p + *q; r[1] = 0; r[2] = p[3]; return r; }
__declspec(noinline) void st2(char* p, const size_t* q EXTRA) { p[*q] = 1; use(p); }
__declspec(noinline) int rd2(const char* p, const size_t* q EXTRA) { return p[*q]; }
__declspec(noinline) int rd2u(const unsigned char* p, const size_t* q EXTRA) { return p[*q]; }
__declspec(noinline) int rd24(const int* p, const size_t* q EXTRA) { return *(const int*)((const char*)p + *q); }
__declspec(noinline) long long rd28(const long long* p, const size_t* q EXTRA) { return *(const long long*)((const char*)p + *q); }
