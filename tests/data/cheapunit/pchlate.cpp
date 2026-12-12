// tools/cheapunit.py test unit (tests/run_tests.py cheapunit_tests): the text before target() does not compile on
// its own. count() makes Vec<Late>::size a pending instantiation, done at the end of the unit, and Late is completed
// only after target(): a precompiled header of the head alone fails there (C2027, as Mount & Blade 0x4e6a70 failed
// in vector(516)); /Yc over the whole unit at the same point builds.
template <class T> struct Vec {
    T* first;
    T* last;
    int size() const { return (int)(last - first); }
};

struct Late;
struct Holder {
    Vec<Late> v;
    int base;
};

inline int count(const Holder& h) { return h.v.size() + h.base; }

int helper(int x) { return x * 5 + 2; }

int target(Holder* h, int n)
{
    int a = count(*h) + n;
    int b = helper(a) - n;
    h->base = a ^ b;
    return a + b;
}

struct Late {
    int x, y, z;
};

int late_size(const Holder& h) { return h.v.size(); }
