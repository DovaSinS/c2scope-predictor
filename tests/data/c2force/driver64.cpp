/* c2force x64 run-time check (docs/c2/c2force.md "x64"): links with force64.cpp's object, forced or not, and prints
 * what its functions compute. keep64's callback throws on some inputs: the exception unwinds through keep64 (its
 * unwind data must restore the callee-saved registers it saved), and eh_test checks that its own values, live in
 * callee-saved registers across the try, survive. */
#include <stdio.h>

extern "C" {
extern int g64;
int sum64(const int *a, int n, int k);
int across64(int x, int y);
int frame64(int n, int k);
int keep64(int (*cb)(int), int x);
int h64(int v) { return v * 3 - 1; }
}

static int cb_ok(int v) { return v + 1; }
static int cb_throw(int v) { if (v & 1) throw v; return v - 2; }

static int __declspec(noinline) eh_test(int x)
{
    int a = x * 3, b = x ^ 0x55, c = x + 11, d = x * x, e = x - 7, f = x * 5 + 1, g = ~x, h = x << 2;
    int r = 0;
    try {
        r = keep64(cb_throw, x);
    } catch (int t) {
        r = -t;
    }
    return r + a * 1 + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8;
}

int main()
{
    int a[40], i, n;
    for (i = 0; i < 40; i++)
        a[i] = (i * 37) % 23 - 9;
    for (n = 0; n < 40; n += 3)
        printf("sum64 %d %d %d\n", n, sum64(a, n, n % 5 + 1), g64);
    for (i = -3; i < 4; i++)
        printf("across64 %d %d\n", i, across64(i * 13, i + 2));
    for (n = 1; n < 30; n += 7)
        printf("frame64 %d %d\n", n, frame64(n, n + 3));
    for (i = -4; i < 5; i++)
        printf("keep64 %d %d %d\n", i, keep64(cb_ok, i), eh_test(i));
    return 0;
}
