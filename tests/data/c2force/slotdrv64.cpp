/* c2force x64 slot run-time check (docs/c2/c2force.md "x64 slots"): links with slots64.cpp's object, forced or not,
 * and prints what its functions compute. use64 writes a value that depends on the slot's address bits only through
 * a counter, so a moved slot computes the same; it also checks that no two live locals share an address. */
#include <stdio.h>
#include <string.h>

extern "C" {
int apart64(int n);
int many64(int n);
int keepn64(int n);
int dyn64(int n);
int saves64(int a, int b);
int frame64b(int a, int b);
static int ctr;
static int *seen[16];
static int nseen;
void take64(int v) { ctr += v & 3; }
void use64(int *p)
{
    int k;
    for (k = 0; k < nseen; k++)
        if (seen[k] == p && *p != -1) printf("  shared address with a live local (%d)\n", k);
    if (nseen < 16) seen[nseen++] = p;
    *p = (ctr++ * 7) % 11 + 1;
}
void use64q(long long *p) { *p = (long long)(ctr++ * 13 % 17) << 33 | 5; }
void fill64(char *p, int n) { memset(p, n & 0x7f, 40); }
}

int main()
{
    int n;
    for (n = -3; n < 4; n++) {
        ctr = n * 5; nseen = 0;
        printf("apart64 %d %d\n", n, apart64(n));
        ctr = n * 3; nseen = 0;
        printf("many64 %d %d\n", n, many64(n));
        ctr = n; nseen = 0;
        printf("keepn64 %d %d\n", n, keepn64(n));
        ctr = n * 2; nseen = 0;
        printf("dyn64 %d %d\n", n, dyn64(n));
        ctr = n + 9; nseen = 0;
        printf("saves64 %d %d\n", n, saves64(n, n * 7));
        ctr = n + 4; nseen = 0;
        printf("frame64b %d %d\n", n, frame64b(n * 5, n + 2));
    }
    return 0;
}
