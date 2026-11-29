/* c2force run-time check for sched.c: the forced build must print what the unforced one prints */
#include <stdio.h>
void args(int *p);
int stores(int *p, int a, int b);
int shl(int *p, int *q);
extern int gx, gy;
void sink(int a, int b, int c) { printf("sink %d %d %d\n", a, b, c); }

int main(void)
{
    int v[3] = { 4, -7, 19 }, n;
    args(v);
    shl(v, v + 1);
    for (n = -2; n <= 2; n++) {
        printf("stores %d -> %d gx %d gy %d\n", n, stores(&v[1], n, n * 3), gx, gy);
        printf("stores gx -> %d\n", stores(&gx, n + 1, n - 1));
    }
    return 0;
}
