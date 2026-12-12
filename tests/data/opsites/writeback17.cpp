// opsites (docs/c2/symkeys.md section 13), c2scope issue #5 claim 1 (reported by DovaSinS): `x = y OP x` written
// back into an operand, in a loop (x and y live across it). /DSWAP references y before x (the keys swap, so every sort
// flips). addps / mulps / addpd / mulpd (dop2_PostLowerPreRegAllocGlobalOpts) and andps / orps / xorps
// (LateGlobalOptimize) then keep x in the destination whatever the sort: the listing shows `op x, y` both ways. The
// pd logic ops and the packed integer ops keep the sort's order (`movdqa t, y; pand t, x; movdqa x, t`). /fp:fast
// changes nothing. z_*: the result in a new variable (no write-back), every op follows the sort.
#include <emmintrin.h>
#ifdef SWAP
#define FIRST(T) T y = io[1]; T x = io[0];
#else
#define FIRST(T) T x = io[0]; T y = io[1];
#endif
__declspec(noinline) void l_add_ps(__m128* io, int n) { FIRST(__m128) for (int i = 0; i < n; i++) x = _mm_add_ps(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_mul_ps(__m128* io, int n) { FIRST(__m128) for (int i = 0; i < n; i++) x = _mm_mul_ps(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_add_pd(__m128d* io, int n) { FIRST(__m128d) for (int i = 0; i < n; i++) x = _mm_add_pd(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_mul_pd(__m128d* io, int n) { FIRST(__m128d) for (int i = 0; i < n; i++) x = _mm_mul_pd(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_and_ps(__m128* io, int n) { FIRST(__m128) for (int i = 0; i < n; i++) x = _mm_and_ps(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_or_ps(__m128* io, int n) { FIRST(__m128) for (int i = 0; i < n; i++) x = _mm_or_ps(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_xor_ps(__m128* io, int n) { FIRST(__m128) for (int i = 0; i < n; i++) x = _mm_xor_ps(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_and_pd(__m128d* io, int n) { FIRST(__m128d) for (int i = 0; i < n; i++) x = _mm_and_pd(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_or_pd(__m128d* io, int n) { FIRST(__m128d) for (int i = 0; i < n; i++) x = _mm_or_pd(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_xor_pd(__m128d* io, int n) { FIRST(__m128d) for (int i = 0; i < n; i++) x = _mm_xor_pd(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_cmpeq_ps(__m128* io, int n) { FIRST(__m128) for (int i = 0; i < n; i++) x = _mm_cmpeq_ps(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_add_epi8(__m128i* io, int n) { FIRST(__m128i) for (int i = 0; i < n; i++) x = _mm_add_epi8(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_add_epi16(__m128i* io, int n) { FIRST(__m128i) for (int i = 0; i < n; i++) x = _mm_add_epi16(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_add_epi32(__m128i* io, int n) { FIRST(__m128i) for (int i = 0; i < n; i++) x = _mm_add_epi32(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_add_epi64(__m128i* io, int n) { FIRST(__m128i) for (int i = 0; i < n; i++) x = _mm_add_epi64(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_adds_epi16(__m128i* io, int n) { FIRST(__m128i) for (int i = 0; i < n; i++) x = _mm_adds_epi16(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_adds_epu8(__m128i* io, int n) { FIRST(__m128i) for (int i = 0; i < n; i++) x = _mm_adds_epu8(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_and_si128(__m128i* io, int n) { FIRST(__m128i) for (int i = 0; i < n; i++) x = _mm_and_si128(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_or_si128(__m128i* io, int n) { FIRST(__m128i) for (int i = 0; i < n; i++) x = _mm_or_si128(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_xor_si128(__m128i* io, int n) { FIRST(__m128i) for (int i = 0; i < n; i++) x = _mm_xor_si128(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_mullo_epi16(__m128i* io, int n) { FIRST(__m128i) for (int i = 0; i < n; i++) x = _mm_mullo_epi16(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_mulhi_epi16(__m128i* io, int n) { FIRST(__m128i) for (int i = 0; i < n; i++) x = _mm_mulhi_epi16(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_mul_epu32(__m128i* io, int n) { FIRST(__m128i) for (int i = 0; i < n; i++) x = _mm_mul_epu32(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void l_cmpeq_epi32(__m128i* io, int n) { FIRST(__m128i) for (int i = 0; i < n; i++) x = _mm_cmpeq_epi32(y, x); io[2] = x; io[3] = y; }
__declspec(noinline) void z_add_ps(__m128* io) { FIRST(__m128) __m128 z = _mm_add_ps(y, x); io[2] = z; io[3] = y; io[4] = x; }
__declspec(noinline) void z_and_ps(__m128* io) { FIRST(__m128) __m128 z = _mm_and_ps(y, x); io[2] = z; io[3] = y; io[4] = x; }
__declspec(noinline) void z_and_si128(__m128i* io) { FIRST(__m128i) __m128i z = _mm_and_si128(y, x); io[2] = z; io[3] = y; io[4] = x; }
