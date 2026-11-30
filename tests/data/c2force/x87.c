/* c2force x87 probes (ticket T35 M3; docs/c2/c2force.md "x87"; tests/probes/c2force.py). Called by x87drv.c. */
struct V { float x, y, z; };
extern void fsink(double a, int b);
int gi[4];

/* one commutative product of two memory operands: which one is loaded (`fld`) and which is the memory operand
   (`fmul`) is the operand sort's order (x87.md rule 2); `swap` gives the other one, the same value */
double prod(struct V *p, struct V *q)
{
    return p->y * q->z;
}

/* a float chain of three: OptLeftWeightTree sorts the three operands of one OPADD; another order would be another
   rounding (refused assoc) */
float sum3(struct V *p)
{
    return p->x + p->y + p->z;
}

/* x87 work next to integer work in one region: the integer loads and stores may issue before or after the x87
   instructions they do not depend on (order) */
double mix(struct V *p, int *r)
{
    double s = p->x * p->y + p->z;
    gi[0] = r[0] + 1;
    gi[1] = r[1] + 2;
    return s;
}

/* FPColor (13.10): a, b, c defined in order, then a+b, b+c, c+a. b dies while c is above it, so c, popped after a
   and b (equal priority, larger defOrd first), is split where b ends and stays in memory; popped first (`fpreg c st`)
   it nests and b or a gives way; `fpreg b mem` leaves b in memory (x87.md section 11, tieorder.c tf_blk) */
double gd[8];
void nest3(const double *p)
{
    double a = p[0] * p[3], b = p[1] * p[4], c = p[2] * p[5];
    gd[0] = a + b; gd[1] = b + c; gd[2] = c + a;
}

/* x lives across a call to an external function: FPInitialRegPressure splits it there whatever its priority, so
   `fpreg x st` can keep only its pieces on the stack */
void across(const double *p)
{
    double x = p[0] * p[1];
    gd[3] = x + p[2];
    fsink(x, 1);
    gd[4] = x * p[3] + x;
}

/* two products and their sum, then integer work: the scheduler (one x87 and one integer instruction per cycle)
   issues the integer stores before the final faddp (its fmul's latency); `order` may put the faddp first */
double dot2(double *p, double *q, int *r)
{
    double s = p[0] * q[1] + p[2] * q[3];
    gi[2] = r[0] + 1;
    gi[3] = r[1] + 2;
    return s;
}

/* one value stored three times: `fst; fst; fstp` (x87.md rule 9); the two fst only read ST(0), so the DAG may leave
   them unordered, but c2 issues x87 instructions in IL order (the FP stack order): another order is refused */
void store3(const double *p)
{
    gd[5] = gd[6] = gd[7] = p[0] * p[1];
}
