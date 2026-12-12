/* c2force x64 probes (cl 17.00 NColor; docs/c2/c2force.md "x64"; tests/probes/c2force.py). Each function is called by
 * driver64.cpp, which prints what they compute. extern "C": the names c2ncol and the directives use. */
#include <malloc.h>

extern "C" {
int g64;

/* a leaf loop: every value gets a scratch register (rax rcx rdx r8..r11 first), no callee-saved register is used */
int sum64(const int *a, int n, int k)
{
    int i, s = 0, t = 1;
    for (i = 0; i < n; i++) {
        s += a[i] * k;
        t ^= a[i] + s;
    }
    g64 = t;
    return s + t;
}

int h64(int);

/* x lives across two calls: rax rcx rdx r8..r11 are not available to it */
int across64(int x, int y)
{
    int r = h64(y);
    r += h64(r + x);
    return r * x + (x ^ y);
}

/* _alloca: rbp is the frame pointer */
int frame64(int n, int k)
{
    int *p = (int *)_alloca(n * sizeof(int)), i, s = 0;
    for (i = 0; i < n; i++)
        p[i] = i * k;
    for (i = 0; i < n; i++)
        s += p[i] ^ k;
    return s;
}

/* v lives across a call to cb, which may throw: v is in a callee-saved register, saved in the prologue and restored
 * by the unwind data when the exception passes through */
int keep64(int (*cb)(int), int x)
{
    int v = x * 7 + 3;
    int w = cb(v);
    return v * w + x;
}
}

extern "C" {
/* a 32-byte aligned local: the frame is aligned dynamically (FUNC+0x84 != +0x80), r13 is trimmed from every
 * candidate's useable set (NColMdTrimUseableRegisters) */
int align64(const int *a, int n)
{
    __declspec(align(32)) int buf[8];
    int i, s = 0;
    for (i = 0; i < 8; i++)
        buf[i] = a[i] * n;
    for (i = 0; i < n; i++)
        s += buf[i & 7] ^ i;
    return s;
}
}
