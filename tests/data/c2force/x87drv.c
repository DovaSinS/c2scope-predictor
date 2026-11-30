/* c2force run-time check for x87.c: the forced build must print what the unforced one prints (%.17g: every bit) */
#include <stdio.h>
struct V { float x, y, z; };
double prod(struct V *p, struct V *q);
float sum3(struct V *p);
double mix(struct V *p, int *r);
double dot2(double *p, double *q, int *r);
void nest3(const double *p);
void across(const double *p);
void store3(const double *p);
extern int gi[4];
extern double gd[8];
void fsink(double a, int b) { printf("fsink %.17g %d\n", a, b); }

int main(void)
{
    struct V v[3] = { { 1.5f, -2.25f, 3.1f }, { 1e-3f, 7.7f, -0.3f }, { 1e8f, 1.0f, -1e8f } };
    double d[6] = { 1.1, -2.7, 3.3, 0.1, 1e10, -7.25 };
    int r[2] = { 5, -9 }, i, j, k;
    for (i = 0; i < 3; i++) {
        printf("sum3 %.9g\n", sum3(&v[i]));
        printf("mix %.17g %d %d\n", mix(&v[i], r), gi[0], gi[1]);
        printf("dot2 %.17g %d %d\n", dot2(d + i, d + 2, r), gi[2], gi[3]);
        for (j = 0; j < 3; j++)
            printf("prod %d %d %.17g\n", i, j, prod(&v[i], &v[j]));
    }
    for (k = 0; k < 3; k++) {
        nest3(d);
        across(d);
        store3(d + k);
        for (i = 0; i < 8; i++)
            printf("gd %d %.17g\n", i, gd[i]);
        d[k] *= -3.5;
        d[k + 3] += 0.125;
    }
    return 0;
}
