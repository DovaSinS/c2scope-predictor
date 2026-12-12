/* c2force schedule probes (ticket T32 M4; docs/c2/c2force.md "Schedule"; tests/probes/c2force.py). Called by scheddrv.c. */
void sink(int a, int b, int c);
int gx, gy;

/* three loads feed three pushes: the push chain gives the first-pushed argument's load the greatest height
   (sched.md rule 10), so the loads come out c, b, a; any order of the three loads is legal */
void args(int *p)
{
    sink(p[0], p[1], p[2]);
}

/* two stores to globals and a load through p: the stores tie and keep source order (rule 10); gx's store may go
   after gy's; the load of *p may not cross either store (p may point at them) */
int stores(int *p, int a, int b)
{
    gx = a;
    gy = b;
    return *p + a;
}

/* x87: the loads and the multiply are x87 instructions, the pointer load an integer one */
double fp(double *p, double *q)
{
    return p[0] * 2.0 + q[1];
}

/* scratch picks: the shift count goes in ecx (a bare physreg), so the temp holding p[1] while ecx is set conflicts
   with ecx */
int shl(int *p, int *q)
{
    sink(p[1] << p[2], q[0], q[1]);
    return 0;
}
