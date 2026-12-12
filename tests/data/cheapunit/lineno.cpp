// tools/cheapunit.py test unit (tests/run_tests.py cheapunit_tests): target() puts __LINE__ in its code (an assert's
// line argument does the same), after a definition trim removes and the pch's `#pragma hdrstop`: the cheap unit keeps
// the full unit's line numbers only with its #line directives.
static int helper(int x) { return x * 3 + 1; }

int unrelated(int a, int b)
{
    int s = 0;
    for (int i = a; i < b; ++i)
        s += i * i;
    return s;
}

int target(int x)
{
    return helper(x) + __LINE__;
}
