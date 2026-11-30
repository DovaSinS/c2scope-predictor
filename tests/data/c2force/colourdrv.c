/* c2force run-time check for colours.c: the forced build must print what the unforced one prints */
#include <stdio.h>
int three(int n);
int twoin(int n);
int onechar(int n);
int gsbuf(int n);
int three2(int n);
static int k, acc;
void ext(int *p) { *p = ++k * 7; }
void extc1(char *p) { *p = (char)(++k * 5); }
void extc(char *p) { int i; for (i = 0; i < 16; i++) p[i] = (char)(++k * 3 - i); }
int ext2(int v) { return v * 5 + k; }
void use(const int *p) { acc = acc * 31 + *p; }

int main(void)
{
    int n;
    for (n = -3; n <= 3; n++) {
        printf("three %d -> %d\n", n, three(n));
        printf("twoin %d -> %d acc %d\n", n, twoin(n), acc);
        printf("onechar %d -> %d\n", n, onechar(n));
        printf("gsbuf %d -> %d\n", n, gsbuf(n));
        printf("three2 %d -> %d acc %d\n", n, three2(n), acc);
    }
    return 0;
}
