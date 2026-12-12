// R1280 on cl 17.00 x64 (docs/c2/opt.md 8.1 item 6, rules_xref.md R1280): a null-checked child pointer feeds a second
// null test, `test rcx, rcx; je J; mov rcx, [rcx+16]; J: test rcx, rcx; je exit`. On the path where the first test
// found 0 the second test's value is known (the copy `o = c` before the branch), and GlobalOptimize's
// GoptConstantFoldCompareBlk redirects that arc past the join (GoptRedirectConstantCompareJump): the first `je` goes
// straight to the exit (the *_ours forms). It folds a block only when its compare is the block's first instruction
// at that point; a copy in the join (the x86 lever, copy_ours) is gone by then, a compiler barrier is not
// (barrier_orig): the join stays, with the same instructions (the barrier emits nothing). A barrier before the first
// test (pred_barrier_ours) does not block it. Plain source keeps the join too, by leaving a copy at its head:
// an inline accessor as the `?:` arm (accessor_orig, the same code as barrier_orig; the `if` form accessor_if_ours
// threads), and a smart pointer built from `new` that is swapped in only when it differs (swap_orig: the constructor's
// copy of the pointer has a second definition reaching the destructor, so it stays; one variable, swap_plain_ours,
// or an unconditional swap, swap_always_ours, thread). Compile: /O2 /GS- (C2_BUILD=17.00).
#include <intrin.h>

struct Obj { int pad[10]; int refs; };
struct Child { int pad[4]; Obj* obj;               // the child pointer's target at +0x10
    Obj* GetObj() const { return obj; } };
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

void accessor_orig(Rec** t, int i) {
    Lock(t); Rec* r = t[i]; Unlock(t);
    Child* c = r->child;
    Obj* o = c ? c->GetObj() : 0;
    if (o) { Obj* q = Resolve(o); if (q) Use(q); }
}

void accessor_if_ours(Rec** t, int i) {
    Lock(t); Rec* r = t[i]; Unlock(t);
    Child* c = r->child;
    Obj* o = 0;
    if (c) o = c->GetObj();
    if (o) { Obj* q = Resolve(o); if (q) Use(q); }
}

struct Shared {
    virtual ~Shared();
    volatile long refs;
    Shared() : refs(0) {}
    void IncRef() { _InterlockedIncrement(&refs); }
    long DecRef() { return _InterlockedDecrement(&refs); }
};
template <class T> struct Ref {
    T* p;
    explicit Ref(T* x) : p(x) { if (p) p->IncRef(); }
    ~Ref() { if (p && p->DecRef() == 0) delete p; }
};

void swap_orig(Shared** out) {
    Ref<Shared> t(new Shared);
    Shared* old = *out;
    if (old != t.p) { *out = t.p; t.p = old; }
}

void swap_plain_ours(Shared** out) {
    Shared* n = new Shared;
    if (n) n->IncRef();
    Shared* old = *out;
    if (old != n) { *out = n; n = old; }
    if (n && n->DecRef() == 0) delete n;
}

void swap_always_ours(Shared** out) {
    Ref<Shared> t(new Shared);
    Shared* old = *out;
    *out = t.p; t.p = old;
}
