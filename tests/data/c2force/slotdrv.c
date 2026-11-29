/* c2force run-time check for slots.c: the forced build must print what the unforced one prints */
#include <stdio.h>
int apart(int n);
int live(int n);
int undo(int p);
int unsafe(int p);
int gsbuf(int n);
int swap(int n);
static int k, acc;
void ext(int *p) { *p = ++k * 7; }
void ext4(int *p) { int i; for (i = 0; i < 4; i++) p[i] = ++k * 7 - i; }
void use(const int *p) { acc = acc * 31 + *p; }
int ext2(int v) { return v * 5 + k; }

int main(void)
{
    int n;
    for (n = -3; n <= 3; n++) {
        printf("apart %d -> %d acc %d\n", n, apart(n), acc);
        printf("live %d -> %d\n", n, live(n));
        printf("undo %d -> %d\n", n, undo(n));
        printf("unsafe %d -> %d\n", n, unsafe(n));
        printf("gsbuf %d -> %d\n", n, gsbuf(n));
        printf("swap %d -> %d\n", n, swap(n));
    }
    return 0;
}
