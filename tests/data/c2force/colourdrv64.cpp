/* c2force x64 colour run-time check (docs/c2/c2force.md "x64 colours"): links with colours64.cpp's object, forced or
 * not, and prints what its functions compute. use64 / usec64 write values from a counter (not from the address), so a
 * reordered or widened colour computes the same; use64 also reports two live locals at one address. */
#include <stdio.h>
#include <string.h>

extern "C" {
int three64(int n);
int mixed64(int n);
int twoin64(int n);
int onechar64(int a, int b, int c, int d);
int inhome64(int n);
static int ctr;
static void *seen[32];
static int nseen;
static void see(void *p)
{
    int k;
    for (k = 0; k < nseen; k++)
        if (seen[k] == p) printf("  shared address with a live local (%d)\n", k);
    if (nseen < 32) seen[nseen++] = p;
}
void use64(int *p) { see(p); *p = (ctr++ * 7) % 11 + 1; }
void usea64(int *p)
{
    int k;
    see(p);
    for (k = 0; k < 4; k++) p[k] = (ctr++ * 7) % 11 + 1;
}
void usec64(char *p) { see(p); *p = (char)((ctr++ * 5) % 13 + 1); }
void fill64(char *p, int n) { memset(p, n & 0x7f, 40); }
}

int main()
{
    int n;
    for (n = -3; n < 4; n++) {
        ctr = n * 5; nseen = 0;
        printf("three64 %d %d\n", n, three64(n));
        ctr = n * 4; nseen = 0;
        printf("mixed64 %d %d\n", n, mixed64(n));
        ctr = n * 3; nseen = 0;
        printf("twoin64 %d %d\n", n, twoin64(n));
        ctr = n + 2; nseen = 0;
        printf("onechar64 %d %d\n", n, onechar64(n, n * 2, n * 3, n ^ 9));
        ctr = n; nseen = 0;
        printf("inhome64 %d %d\n", n, inhome64(n));
    }
    return 0;
}
