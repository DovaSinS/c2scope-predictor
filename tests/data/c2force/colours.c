/* c2force colour order / width probes (docs/c2/c2force.md "Colours"; tests/probes/c2force.py). Called by colourdrv.c. */
void ext(int *p);
void use(const int *p);
void extc(char *p);      /* fills 16 bytes */
void extc1(char *p);     /* fills one */
int ext2(int v);

/* a, b and c are live at the same time (each escapes before the others are read): three colours. Their order comes
   from the uses (creation order in a small frame): corder may put them in any order */
int three(int n)
{
    int a, b, c;
    ext(&a);
    ext(&b);
    ext(&c);
    return a * 7 + b * 3 + c + n;
}

/* x and y are never live at the same time (each one's last use is use(&..)) and are the same size: one colour */
int twoin(int n)
{
    int r = n, z;
    ext(&z);
    { int x; ext(&x); use(&x); }
    { int y; ext(&y); use(&y); }
    return r + z;
}

/* a lone char local is a 1-byte colour, which 13.10's allotemp does not align (frame.md 4.6, slots.md rule 8) */
int onechar(int n)
{
    char ch;
    int i;
    extc1(&ch);
    ext(&i);
    return ch * 3 + i + n;
}

/* a /GS buffer (char array) */
int gsbuf(int n)
{
    char b[16];
    int x;
    ext(&x);
    extc(b);
    return b[n & 15] + x;
}

/* colour membership (csplit / cjoin): a and b are live at once (two colours); c is live with neither, so colorElemental
   puts it in the newest colour that takes it (a's), d (live with none) the newest of all (b's): csplit a gives a a colour of
   its own, cjoin d c puts d with c and a */
int three2(int n)
{
    int r = n;
    { int a; ext(&a); { int b; ext(&b); use(&a); use(&b); } }
    { int c; ext(&c); use(&c); use(&c); }
    { int d; ext(&d); }
    return r;
}
