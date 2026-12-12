/* c2force spill probes (docs/c2/c2force.md "Spill"; tests/probes/c2force.py). Each function is called by spilldrv.c. */
struct S { int a[8]; int n; int bias; };
int ext(int);

/* p lives across every call of the loop: Color gives it a callee-saved register (esi, edi or ebx) */
int walk(struct S *p, int k)
{
    int i, s = 0;
    for (i = 0; i < p->n; i++)
        s += ext(p->a[i] + k) + p->bias;
    return s;
}

/* one block, no call: lo and hi stay in registers unforced */
int span(const int *v, int n)
{
    int lo = v[0], hi = v[0], i;
    for (i = 1; i < n; i++) {
        if (v[i] < lo) lo = v[i];
        if (v[i] > hi) hi = v[i];
    }
    return hi - lo;
}
