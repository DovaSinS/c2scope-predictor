// tests/run_tests.py civerify_tests: rwsweep --ci / converge score a variant under the CI rule with the row's own
// compiler build. The image these tests score against is this unit compiled by cl 13.10.3052 and linked into a DLL;
// cl 14.00 compiles scan() to 68 bytes, 13.10.3052 to 64 (the bug: converge verified 13.10 rows with 14.00). No
// floating point: the DLL links without a CRT.

struct Acc { int a, b; };

int target(Acc* q, int n)
{
    int x = q->a + n;
    int y = q->b - n;
    int z = x * 3 + y;
    q->a = z;
    q->b = x ^ y;
    return z + x;
}

int scan(const int* p, int n, int key)
{
    int hits = 0, last = -1;
    for (int i = 0; i < n; i++) {
        if (p[i] == key) { hits++; last = i; }
        else if (p[i] > key) hits -= 2;
    }
    return hits * 16 + last;
}
