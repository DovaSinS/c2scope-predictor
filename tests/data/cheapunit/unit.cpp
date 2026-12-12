// tools/cheapunit.py test unit (tests/run_tests.py cheapunit_tests): a target with a callee before it, definitions
// it does not reach before and after it, and a template member instantiated from tmpl.h
#include "tmpl.h"

static int helper(int x) { return x * 3 + 1; }

int unrelated(int* p, int n)
{
    int s = 0;
    for (int i = 0; i < n; i++)
        s += p[i];
    return s;
}

int target(Acc* q, int n)
{
    int x = q->a + n;
    int y = q->b - n;
    int z = helper(x) + y;
    q->a = z;
    q->b = x ^ y;
    return z + x;
}

int after_unused(int k) { return k * 7; }

int uses_box(Box<int>* b) { return b->get() + 1; }
