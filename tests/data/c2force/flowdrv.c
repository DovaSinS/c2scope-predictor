/* c2force run-time check for flow.c: the forced build must print what the unforced one prints */
#include <stdio.h>
extern int g1, g2, g3, g4, g5, g6;
extern char b1, b2;
void tshort(int x);
void tlong(int x);
int cjoin(int x);
int cbig(int x);
int skips(int x);
void h(int x) { printf("h %d\n", x); }

static void show(const char *what, int x, int r)
{
    printf("%s %d -> %d: %d %d %d %d %d %d %d %d\n", what, x, r, g1, g2, g3, g4, g5, g6, b1, b2);
    g1 = g2 = g3 = g4 = g5 = g6 = 0;
    b1 = b2 = 0;
}

int main(void)
{
    int x;
    for (x = 0; x <= 5; x++) {
        tshort(x); show("tshort", x, 0);
        tlong(x); show("tlong", x, 0);
        show("cjoin", x, cjoin(x));
        show("cbig", x, cbig(x));
        g4 = 40 + x; g6 = 60 + x;
        show("skips", x, skips(x));
    }
    return 0;
}
