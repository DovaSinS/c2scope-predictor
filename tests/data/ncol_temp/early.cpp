// late.cpp with the two declarations exchanged: the original that realize recovers (docs/c2/ncolor.md 10.5).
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
    Thing* hit = 0;
    Thing* obj = Lookup(where, g_table);
    if (obj) {
        bool ok = Derives(obj->KindOf(), &g_wanted);
        hit = ok ? obj : hit;
    }
    return hit;
}
