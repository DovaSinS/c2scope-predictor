// R1280 on cl 17.00 x64 (docs/c2/opt.md 8.1 item 6, rules_xref.md R1280): a null-checked child pointer feeds a second
// null test, `test rcx, rcx; je J; mov rcx, [rcx+16]; J: test rcx, rcx; je exit`. On the path where the first test
// found 0 the second test's value is known (the copy `o = c` before the branch), and GlobalOptimize's
// GoptConstantFoldCompareBlk redirects that arc past the join (GoptRedirectConstantCompareJump): the first `je` goes
// straight to the exit (the *_ours forms). It folds a block only when its compare is the block's first instruction
// at that point; a copy in the join (the x86 lever, copy_ours) is gone by then, a compiler barrier is not
// (barrier_orig): the join stays, with the same instructions (the barrier emits nothing). A barrier before the first
// test (pred_barrier_ours) does not block it. Compile: /O2 /GS- (C2_BUILD=17.00).
#include <intrin.h>

struct Obj { int pad[10]; int refs; };
struct Child { int pad[4]; Obj* obj; };            // the child pointer's target at +0x10
struct Rec { char pad[0x88]; Child* child; };      // the child pointer at +0x88
Obj* Resolve(Obj*);
void Use(Obj*);
void Lock(void*);
void Unlock(void*);

void direct_ours(Rec** t, int i) {
    Lock(t); Rec* r = t[i]; Unlock(t);
    Obj* o = r->child ? r->child->obj : 0;
    if (o) { Obj* q = Resolve(o); if (q) Use(q); }
}

void if_ours(Rec** t, int i) {
    Lock(t); Rec* r = t[i]; Unlock(t);
    Child* c = r->child;
    Obj* o = (Obj*)c;
    if (c) o = c->obj;
    if (o) { Obj* q = Resolve(o); if (q) Use(q); }
}

void copy_ours(Rec** t, int i) {
    Lock(t); Rec* r = t[i]; Unlock(t);
    Child* c = r->child;
    Obj* o = (Obj*)c;
    if (c) o = c->obj;
    Obj* w = o;
    if (w) { Obj* q = Resolve(w); if (q) Use(q); }
}

void pred_barrier_ours(Rec** t, int i) {
    Lock(t); Rec* r = t[i]; Unlock(t);
    Child* c = r->child;
    Obj* o = (Obj*)c;
    _ReadWriteBarrier();
    if (c) o = c->obj;
    if (o) { Obj* q = Resolve(o); if (q) Use(q); }
}

void barrier_orig(Rec** t, int i) {
    Lock(t); Rec* r = t[i]; Unlock(t);
    Child* c = r->child;
    Obj* o = (Obj*)c;
    if (c) o = c->obj;
    _ReadWriteBarrier();
    if (o) { Obj* q = Resolve(o); if (q) Use(q); }
}
