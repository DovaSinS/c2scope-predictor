/* c2force probes (docs/c2/c2force.md; tests/run_tests.py c2force_tests). Each function is called by driver.c. */
int g;

/* the tracer demo: i, t132, s, t, n, a take eax, ecx, edx, esi, edi, ebx in pop order (all weights 0) */
int sum(int *a, int n, int k)
{
    int i, s = 0, t = 1;
    for (i = 0; i < n; i++) {
        s += a[i] * k;
        t ^= a[i] + s;
    }
    g = t;
    return s + t;
}

/* c is a byte value (stored as a byte): only eax, ebx, ecx, edx have a byte form */
void bytes(unsigned char *d, const unsigned char *s, int n)
{
    int i;
    unsigned char c = 0;
    for (i = 0; i < n; i++) {
        c = (unsigned char)(c * 3 + s[i]);
        d[i] = c;
    }
}

int h(int);

/* x lives across a call: eax, ecx, edx are not in its avail set */
int across(int x, int y)
{
    int r = h(y);
    r += h(r + x);
    return r * x + (x ^ y);
}

int g2, g3;

/* constants kept in registers (immediate candidates, regs rows imm0): the zero and the minus one each go to globals
   three times, so each is a Color web; `reg FUNC k0 REG` / `k-1` name them by value */
void consts(const int *p, int n)
{
    int i;
    for (i = 0; i < n; i++) {
        if (p[i] > 2) { g = 0; g2 = 0; g3 = 0; }
        else { g = -1; g2 = -1; g3 = -1; }
        g2 += p[i];
    }
}

/* the zero stored twice: an immediate candidate with 2 references and benefit 0, so SpillObvious spills it and each
   store takes the immediate; `unspill FUNC k0` keeps it in a register (`xor ecx, ecx`, the stores from ecx / cl) */
struct KZ { int a, b, c; char f; };
void kzero(struct KZ *p, int n)
{
    p->a = 0;
    p->f = 0;
    p->c = n;
}

/* i has two webs (two loops with a call between): the first loop's (#1, pop 1) and the second's (#2); moving only
   the second leaves i's votes mixed, so the derive searches its colourings */
int twowebs(const int *p, int n)
{
    int i, s = 0;
    for (i = 0; i < n; i++)
        s += p[i] * 3;
    s = h(s);
    for (i = 0; i < n; i++)
        s ^= p[i] + i;
    g = s;
    return s;
}
