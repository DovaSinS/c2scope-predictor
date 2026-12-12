// T37: `realize.py edit SRC --func F keep:VAR[@LINE]` (docs/c2/realize.md 2.11, docs/c2/opt.md 6): a store the
// original keeps and ours removes as dead. The tool names the removing pass, then tries opt.md 6's constructs.
void hv(int*); float fg(float);
struct KP { int m, k; };
// x's address escaped before the store, but no call follows it: dead (opt.md 6.7); a call after it keeps it
int ks_addr(int a) { int x; hv(&x); x = a * 5; return a; }
// two stores through p in one block: the first is dead (6.4); in a block of its own it stays (6.6)
int ks_ptr(KP* p, int a) {
    p->m = a;
    p->m = a + 1;
    return a;
}
// an x87 local stored and never read again
float ks_x87(float a) { float b = a * 2.0f; float c = fg(b); b = c + 1.0f; return c * 3.0f; }
