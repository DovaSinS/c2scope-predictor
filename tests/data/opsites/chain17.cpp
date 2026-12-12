// opsites (tools/opsites.py, docs/c2/symkeys.md section 13), c2scope issue #3 (reported by DovaSinS): chained SSE
// intrinsics. An intrinsic is lowered into new tuples made in the memory of freed ones (its OPARGs' among them, in
// no fixed relation to it), so the instruction of a sort is found in the IL as lowered. /DPAD adds 579 dead
// initialised locals first: every key moves up by 579 and the 16-bit arm weights h(x) + 2*h(y) + 0x74 of
// out[1] and out[2] wrap on one side only, so those two outer sorts flip (the code is otherwise the same).
#include <emmintrin.h>
#define P1(n) int pad##n = 0;
#define P2(n) P1(n##0) P1(n##1)
#define P4(n) P2(n##0) P2(n##1)
#define P8(n) P4(n##0) P4(n##1)
#define P16(n) P8(n##0) P8(n##1)
#define P32(n) P16(n##0) P16(n##1)
#define P64(n) P32(n##0) P32(n##1)
#define P128(n) P64(n##0) P64(n##1)
#define P256(n) P128(n##0) P128(n##1)
#define P512(n) P256(n##0) P256(n##1)

__declspec(noinline) void chain(const __m128* in, __m128* out, const __m128i* ii, __m128i* oi)
{
#ifdef PAD
    P512(a) P64(b) P2(c) P1(d)
#endif
    __m128 a = in[0], b = in[1], c = in[2], d = in[3];
    __m128i u = ii[0], v = ii[1], w = ii[2];
    out[0] = _mm_and_ps(_mm_and_ps(a, b), c);
    out[1] = _mm_add_ps(_mm_mul_ps(a, b), _mm_mul_ps(c, d));
    out[2] = _mm_or_ps(_mm_xor_ps(a, c), _mm_and_ps(b, d));
    out[3] = _mm_mul_ps(_mm_add_ps(a, d), c);
    out[4] = _mm_add_ps(_mm_add_ps(_mm_mul_ps(a, c), b), d);
    out[5] = _mm_and_ps(_mm_or_ps(_mm_and_ps(a, d), b), c);
    oi[0] = _mm_and_si128(_mm_and_si128(u, v), w);
    oi[1] = _mm_or_si128(_mm_xor_si128(u, w), _mm_and_si128(v, w));
    oi[2] = _mm_add_epi32(_mm_add_epi32(u, v), w);
}
