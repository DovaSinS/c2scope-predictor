// Which operand order an intrinsic's hash takes when the intrinsic is itself sorted (docs/c2/symkeys.md 10.1):
// the inner _mm_and_si128(a, m) is written a, m and sorted m, a (m's key is higher); the outer _mm_or_si128's
// weight for that arm is h(m) + 2*h(a) + 0x74 if the hash follows the sorted order, h(a) + 2*h(m) + 0x74 if the
// source order. /DM_FIRST (m declared first) is `swap:m,a` on the base. A variant of the probe in sse_intrin_sort_probe.cpp (c2scope issue #2, DovaSinS).
#include <emmintrin.h>

__declspec(noinline) void sse_order_probe(const __m128i* in_i, __m128i* out_i)
{
#ifdef M_FIRST
    __m128i m = in_i[2];        // m declared first: its key drops below a's and b's, the inner sorts flip
    __m128i a = in_i[0];
    __m128i b = in_i[1];
#else
    __m128i a = in_i[0];
    __m128i b = in_i[1];
    __m128i m = in_i[2];
#endif
    out_i[0] = _mm_or_si128(_mm_and_si128(a, m), _mm_andnot_si128(m, b));
    out_i[1] = _mm_or_si128(_mm_xor_si128(_mm_and_si128(a, m), b), _mm_andnot_si128(b, m));
}
