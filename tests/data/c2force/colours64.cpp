/* c2force x64 colour probes (cl 17.00 StackPack; docs/c2/c2force.md "x64 colours"; tests/probes/c2force64.py). Each
 * function is called by colourdrv64.cpp, which prints what they compute. extern "C": the names the directives use. */
extern "C" {
void use64(int *p);     /* one int */
void usea64(int *p);    /* four */
void usec64(char *p);
void fill64(char *p, int n);

/* three 16-byte arrays live at the same time (each escapes before the others are read): too big for an 8-byte home,
 * three local colours in creation order (a small frame: no sort). corder may put them in any order */
int three64(int n)
{
    int x[4], y[4], z[4];
    usea64(x);
    usea64(y);
    usea64(z);
    return x[n & 3] * 7 + y[1] * 3 + z[2] + n;
}

/* colours of two sizes (16 and 32 bytes): a new order is a new layout, which no slot move inside the old one gives */
int mixed64(int n)
{
    int x[4], y[8], z[4];
    usea64(x);
    usea64(y); usea64(y + 4);
    usea64(z);
    return x[n & 3] * 7 + y[n & 7] * 3 + z[2] + n;
}

/* x and y are never live at the same time and are the same size: one colour (z another) */
int twoin64(int n)
{
    int z[4];
    usea64(z);
    { int x[4]; usea64(x); n += x[n & 3]; }
    { int y[4]; usea64(y); n += y[n & 3]; }
    return n + z[0];
}

/* the four parameters escape, so no home is offered to a local (each never shares): the two chars and i are local
 * colours; the second char's 1-byte colour sits unaligned at 1 (allotemp aligns nothing for one byte) */
int onechar64(int a, int b, int c, int d)
{
    char c1, c2;
    int i;
    use64(&a); use64(&b); use64(&c); use64(&d);
    usec64(&c1);
    usec64(&c2);
    use64(&i);
    return c1 * 3 + c2 * 5 + i + a + b + c + d;
}

/* a local in a parameter home (n is used in arithmetic, so its home is offered) next to a local colour */
int inhome64(int n)
{
    int h, w[4];
    use64(&h);
    usea64(w);
    return h + w[n & 3] + n;
}

/* /GS: a char buffer and the cookie */
int gsbufc64(int n)
{
    char buf[40];
    int x[4];
    fill64(buf, n);
    usea64(x);
    return buf[n & 31] + x[1];
}
}
