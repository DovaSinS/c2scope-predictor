/* c2force cross-block placement probes (docs/c2/c2force.md "Flow"; tests/probes/c2force.py). Called by flowdrv.c.
 * Each function is written one statement per line: a site is named by its jumps' source lines. */
int g1, g2, g3, g4, g5, g6;
char b1, b2;
void h(int x);

/* a short common tail: `mov g3, 7` + the jmp is 15 bytes, under the 20-byte size rule (il_fg.md 7.2): the two arms
   keep their copies; `tailmerge ... on` merges them */
void tshort(int x)
{
    if (x == 1) {
        g1 = 1;
        g3 = 7;
    } else if (x == 2) {
        g2 = 2;
        g3 = 7;
    } else {
        g4 = x;
    }
    h(x);
    h(1);
    h(2);
    h(3);
}

/* a long common tail (stores of 7, 7 and 10 bytes counted: 24 > 20): merged; `tailmerge ... off` keeps both copies */
void tlong(int x)
{
    if (x == 1) {
        g1 = 1;
        b1 = 3;
        b2 = 4;
        g3 = 7;
        g6 = 9;
    } else if (x == 2) {
        g2 = 2;
        b1 = 3;
        b2 = 4;
        g3 = 7;
        g6 = 9;
    } else {
        g4 = x;
    }
    h(x);
    h(1);
    h(2);
    h(3);
}

/* a small join (a store and the return: under 20 bytes) is copied over the arm's jmp by FgCodeMotion pass 2
   (il_fg.md 8); `codemotion ... off` keeps the jmp */
int cjoin(int x)
{
    if (x > 3)
        g1 = x;
    else
        g2 = x;
    g3 = 5;
    return x + 1;
}

/* a join of more than 20 bytes is not copied; `codemotion ... on` copies it */
int cbig(int x)
{
    if (x > 3)
        g1 = x;
    else
        g2 = x;
    g3 = 5;
    g4 = 6;
    g5 = 7;
    return x + 1;
}

/* the skippable calls: a tail both arms end with (g2 = 9: FgTryTailMerge, a jump against fall-through), a head both
   arms start with (g5 = 5: the head merges), an if/else assigning one variable (r: FgCrossJumpRemove) */
int skips(int x)
{
    int r;
    if (x > 2) {
        g1 = x;
        g2 = 9;
    } else {
        g3 = x;
        g2 = 9;
    }
    if (x > 4) {
        g5 = 5;
        h(1);
    } else {
        g5 = 5;
        h(2);
    }
    if (x == 3)
        r = g4;
    else
        r = g6;
    return r;
}
