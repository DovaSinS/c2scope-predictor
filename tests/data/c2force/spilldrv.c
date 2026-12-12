/* c2force run-time check for spill.c: the forced build must print what the unforced one prints */
#include <stdio.h>
struct S { int a[8]; int n; int bias; };
int walk(struct S *p, int k);
int span(const int *v, int n);
static int calls;
int ext(int x) { calls++; return x * 3 - calls; }

int main(void)
{
    struct S s = { { 4, -7, 19, 0, 33, -2, 8, 1 }, 0, 5 };
    int v[9] = { 6, -40, 12, 99, 3, -41, 7, 100, 0 }, n, k;
    for (n = 0; n <= 8; n++)
        for (k = -2; k <= 2; k++) {
            s.n = n;
            s.bias = k * 7;
            printf("walk %d %d %d %d\n", n, k, walk(&s, k), calls);
        }
    for (n = 1; n <= 9; n++)
        printf("span %d %d\n", n, span(v, n));
    return 0;
}
