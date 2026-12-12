/* c2force x64 slot probes (cl 17.00 StackPack; docs/c2/c2force.md "x64 slots"; tests/probes/c2force64.py). Each
 * function is called by slotdrv64.cpp, which prints what they compute. extern "C": the names the directives use. */
extern "C" {
void use64(int *p);
void use64q(long long *p);
void fill64(char *p, int n);
int gs64;

/* x is dead before a and b are live; a and b are live together. n is used in arithmetic: its home is offered */
int apart64(int n)
{
    int x, a, b, r;
    use64(&x);
    r = x * 3;
    use64(&a);
    use64(&b);
    r += a - b;
    return r + n;
}

/* more locals than homes, all live together (each read after every call): local colours as well as the homes */
int many64(int n)
{
    int a, b, c, d, e, f;
    long long q;
    use64(&a); use64(&b); use64(&c); use64(&d); use64(&e); use64(&f); use64q(&q);
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + (int)q + n;
}

/* n is only passed on as a call argument: its home is never shared (fl6 & 4) */
int keepn64(int n)
{
    int x;
    use64(&x);
    use64(&n);
    return x + n;
}

/* a 32-byte aligned local: the frame is aligned dynamically, and c2 offers no parameter homes (FUNC+0x9c clear) */
int dyn64(int n)
{
    __declspec(align(32)) int v[8];
    int x, y;
    use64(v);
    use64(&x);
    use64(&y);
    return v[n & 7] + x - y;
}

/* three values across the calls (callee-saved registers, saved in the homes the locals leave free) and two locals */
int saves64(int a, int b)
{
    int x, y, k = a * 3, m = b ^ 5, j = a + b;
    use64(&x);
    use64(&y);
    return x * k + y * m + j;
}

void take64(int v);

/* t (indexed: a stack element with exact liveness) is dead before x, y, z are live; a is only a call argument (its
 * home is refused to locals and stays free for a save); k, m, j live across the calls in callee-saved registers.
 * x, y, z take the other three homes, so one home is free and c2 pushes all three registers. Moving z out of its home
 * into t's bytes frees a second one, and c2's frame then saves two registers in homes instead (frame check) */
int frame64b(int a, int b)
{
    int t[4], x, y, z, i, k = b * 3, m = b ^ 5, j = b + 11;
    for (i = 0; i < 4; i++)
        t[i] = b + i;
    k += t[b & 3];
    take64(a);
    use64(&x);
    use64(&y);
    use64(&z);
    return x * k + m * j + (m ^ k) + y - z;
}

/* /GS: a char buffer and the cookie */
int gsbuf64(int n)
{
    char buf[40];
    int x;
    fill64(buf, n);
    use64(&x);
    return buf[n & 31] + x;
}
}
