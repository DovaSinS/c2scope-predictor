/* c2force's return-value review (tests/probes/c2force_retval.py; docs/c2/c2force.md "Return values"; the c2force
 * audit of 2026-11-30, R1). sum is declared void; sum_r is the same body returning s, as "retail". Stock cl gives
 * sum s in ecx and i in eax, sum_r s in eax and i in ecx. Forcing `reg _sum s eax` and `reg _sum i ecx` makes sum's
 * code sum_r's byte for byte, and the forced code then leaves s in eax at the ret: a value our void source drops. */
int g;
void sum(int *p, int n)
{
    int i, s = 0;
    for (i = 0; i < n; i++)
        s += p[i];
    g = s;
}
int sum_r(int *p, int n)
{
    int i, s = 0;
    for (i = 0; i < n; i++)
        s += p[i];
    g = s;
    return s;
}
/* cl 17.00 x64 (tests/probes/c2force64.py): sum vectorises there and sum_r gets one `mov eax, r10d` more, so the x64
 * check uses pick: stock cl gives pick a in r8d and the sum a + b in eax, pick_r a in eax and the sum in ecx. Forcing
 * t131 rdx, a$1 rax, b$1 r8 and t132 rcx makes pick's code pick_r's; a - b then stays in eax at the ret. */
int cnt;
void pick(int *p, int n)
{
    int a = p[n], b = p[n + 1];
    g = a + b;
    cnt = a - b;
}
int pick_r(int *p, int n)
{
    int a = p[n], b = p[n + 1];
    g = a + b;
    cnt = a - b;
    return a - b;
}
