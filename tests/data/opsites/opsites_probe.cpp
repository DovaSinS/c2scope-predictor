// opsites (tools/opsites.py, docs/c2/symkeys.md section 13): wanted operand orders read off the original's code.
// /DSWAP first-references t before s (and v before u) in every function: `swap:t,s` (`swap:v,u`), code-neutral;
// the products and sums of s and t then come out in the other order (x87: which is loaded first; SSE: which
// register is the destination). Compiled as the base (ours) and the SWAP variant (the "original").
#ifdef SWAP
#define FIRST(a, b) b; a
#else
#define FIRST(a, b) a; b
#endif

float acc2(const float* a, const float* b, int n)
{
    float s, t;
    FIRST(s = 0, t = 0);
    for (int i = 0; i < n; i++) {
        s += a[i];
        t += b[i];
    }
    return s * t;
}

float acc3(const float* a, const float* b, int n, float k)
{
    float s, t;
    FIRST(s = k, t = 1);
    for (int i = 0; i < n; i++) {
        s = s * a[i] + k;
        t = t * b[i] - k;
    }
    return s * t + (s + t) * k;
}

int iacc(const int* a, const int* b, int n)
{
    int u, v;
    FIRST(u = 1, v = 2);
    for (int i = 0; i < n; i++) {
        u ^= a[i] * 3;
        v ^= b[i] + 5;
    }
    return (u & v) + (u | v) * n;
}
