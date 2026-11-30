// opsites, the P.S. of c2scope issue #3: a byte field at 0x10 (`movzx r10d, byte ptr [rcx + 0x10]`) in an offset-form
// listing (+0xOFF) was taken for a byte index table inside the function: tsweep cut the addresses at +0x10 and
// the report of a site after it raised IndexError.
struct S { int a[4]; unsigned char f; int g, h; };
__declspec(noinline) int bytefield(const S* p, const S* q, int x, int y)
{
    int s = p->f;
    int t = q->f;
    return (s + x) * (t + y) + (s ^ t) + (x & y) + (x | t);
}
