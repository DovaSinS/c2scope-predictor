/* c2force slot probes (ticket T32 M2; docs/c2/c2force.md "Slots"; tests/probes/c2force.py). Called by slotdrv.c. */
void ext(int *p);
void use(const int *p);
void ext4(int *p);
int ext2(int v);

/* x and a are never live at the same time (x's last use is use(&x)), and c2 gives them two slots (a is more than
   twice x's size): x may move anywhere into a's slot; n is a parameter */
int apart(int n)
{
    int r = n;
    { int x; ext(&x); use(&x); }
    { int a[4]; ext4(a); r += a[0] + a[3]; }
    return r;
}

/* x is read after ext() fills it, so it stays in the points-at set of every later call (frame.md 4.4): x and a
   conflict, and x may not move into a's slot */
int live(int n)
{
    int r = n;
    { int x; ext(&x); r += x * 3; }
    { int a[4]; ext4(a); r += a[0] + a[3]; }
    return r;
}

/* x took p's home, then the undo (an ESP frame, T >= 112) moved it into the frame: p's home is free again, and
   x does not conflict with p (p is dead after its first use) */
int undo(int p)
{
    int r = p * 3;
    { int x; ext(&x); r += x; }
    { int a[30]; ext4(a); r += a[3] + a[0]; }
    return r;
}

/* p is a cdecl parameter used only as a call argument: its home never shares (MdmFlagUnsafeForStackPackParams) */
int unsafe(int p)
{
    int x;
    ext(&x);
    return ext2(p) + x;
}

/* a /GS buffer (char array) */
int gsbuf(int n)
{
    char b[16];
    int x;
    ext(&x);
    ext4((int *)b);
    return b[n & 15] + x;
}

/* a and b are live at the same time, in two slots: they may swap (the directives are checked as one layout) */
int swap(int n)
{
    int a, b;
    ext(&a);
    ext(&b);
    return a * 3 + b + n;
}
