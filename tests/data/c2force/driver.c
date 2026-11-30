/* c2force run-time check: the forced build of force.c must print what the unforced one prints */
#include <stdio.h>
extern int g;
int sum(int *a, int n, int k);
void bytes(unsigned char *d, const unsigned char *s, int n);
int across(int x, int y);
void consts(const int *p, int n);
struct KZ { int a, b, c; char f; };
void kzero(struct KZ *p, int n);
int twowebs(const int *p, int n);
extern int g2, g3;
int h(int v) { return v * 7 - 3; }

int main(void)
{
    static int a[] = { 3, -1, 4, 1, -5, 9, 2, -6, 5, 3 };
    static unsigned char s[] = "c2force oracle probe", d[sizeof s];
    int n, k, i;
    for (n = 0; n <= 10; n += 2)
        for (k = -3; k <= 5; k += 4) {
            int r = sum(a, n, k);
            printf("sum %d %d -> %d g=%d\n", n, k, r, g);
        }
    for (n = 0; n < (int)sizeof s; n += 5) {
        bytes(d, s, n);
        printf("bytes %d:", n);
        for (i = 0; i < n; i++) printf(" %02x", d[i]);
        printf("\n");
    }
    for (k = -2; k <= 2; k++) printf("across %d -> %d\n", k, across(k * 11, k + 5));
    for (n = 0; n <= 10; n += 3) { consts(a, n); printf("consts %d -> %d %d %d\n", n, g, g2, g3); }
    for (n = -1; n <= 1; n++) {
        struct KZ z = { 5, 6, 7, 8 };
        kzero(&z, n);
        printf("kzero %d -> %d %d %d %d\n", n, z.a, z.b, z.c, z.f);
    }
    for (n = 0; n <= 10; n += 5) { int r = twowebs(a, n); printf("twowebs %d -> %d g=%d\n", n, r, g); }
    return 0;
}
