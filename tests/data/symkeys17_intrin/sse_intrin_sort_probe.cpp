// SSE intrinsic operand sorts on cl 17.00 x64 (docs/c2/symkeys.md 10.1): the probe from c2scope issue #2, reported
// by GitHub user DovaSinS, as posted. Commutative intrinsics (Intrin_attrs flag 0x800000) are sorted by
// OptLeftWeightTree; their operands are OPARG temporaries whose weight is their definition's (h(x) + 0x17; a nested
// intrinsic arm h(arg0) + 2*h(arg1) + 0x74). /DFLIP_KEYS declares b before a and y before x (`swap:b,a swap:y,x`).
// Exports: base.json, flip.json (/TP /O2 /GS- /MD /GR [/DFLIP_KEYS], --func sse_sort_probe); run_tests
// symkeys17_intrin_tests.
#include <emmintrin.h>

__declspec(noinline) void sse_sort_probe(
    const __m128i* in_i, const __m128* in_f,
    __m128i* out_i, __m128* out_f)
{
#ifdef FLIP_KEYS
    __m128i b = in_i[1];
    __m128i a = in_i[0];
    __m128 y = in_f[1];
    __m128 x = in_f[0];
#else
    __m128i a = in_i[0];
    __m128i b = in_i[1];
    __m128 x = in_f[0];
    __m128 y = in_f[1];
#endif
    __m128i m = in_i[2];

    // Commutative integer SSE2 intrinsics
    out_i[0] = _mm_and_si128(a, b);
    out_i[1] = _mm_or_si128(a, b);
    out_i[2] = _mm_xor_si128(a, b);
    out_i[3] = _mm_add_epi32(a, b);

    // Nested SSE2 select pattern: or(and(m, a), andnot(m, b))
    out_i[4] = _mm_or_si128(_mm_and_si128(m, a), _mm_andnot_si128(m, b));

    // Commutative float SSE/SSE2 intrinsics
    out_f[0] = _mm_and_ps(x, y);
    out_f[1] = _mm_or_ps(x, y);
    out_f[2] = _mm_xor_ps(x, y);
    out_f[3] = _mm_add_ps(x, y);
    out_f[4] = _mm_mul_ps(x, y);

    // Non-commutative controls (not logged by sites)
    out_i[5] = _mm_andnot_si128(m, a);
    out_f[5] = _mm_andnot_ps(x, y);
    out_f[6] = _mm_sub_ps(x, y);
}
