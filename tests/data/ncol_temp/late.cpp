// A compiler temporary's register (docs/c2/ncolor.md 10.5): the vtable pointer of `obj->KindOf()` is a temporary
// (no source variable). Here `hit` is first referenced after `obj`, so obj (tied to rax by the call result) has the
// lower lifetime index and its preference window heads rax's list: the window covers the vtable load, rax is a
// fallback, and the temporary takes rdx (`mov rdx, [rax]; mov rcx, rax; call [rdx+16]`). early.cpp declares `hit`
// first: hit heads the list with a window that begins later, obj's window is off the walk, the temporary takes rax
// (`mov rax, [rax]; mov rcx, rdi; call [rax+16]`). `realize --from-ncol --want-regs tN=rax` on this file finds the
// declaration swap.
struct Kind {
    void* tag;
    Kind* base;
};

struct Thing {
    virtual void Touch();
    virtual void Drop();
    virtual Kind* KindOf();
};

extern Kind g_wanted;
extern char g_table[];
Thing* Lookup(void* where, void* table);

static inline bool Derives(Kind* k, Kind* want)
{
    for (; k; k = k->base) {
        if (k == want)
            return true;
    }
    return false;
}

Thing* pick(void* where)
{
    if (!where)
        return 0;
    Thing* obj = Lookup(where, g_table);
    Thing* hit = 0;
    if (obj) {
        bool ok = Derives(obj->KindOf(), &g_wanted);
        hit = ok ? obj : hit;
    }
    return hit;
}
