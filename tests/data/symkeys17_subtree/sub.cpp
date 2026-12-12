// symkeys 17.00 x64, weights through subtrees (docs/c2/symkeys.md 10.5): commutative sorts whose operands are
// subtrees or single-definition temporaries of the same (SU, count), so the hash decides and moves with the leaves'
// keys. /DPAD puts 30 initialised dead locals before the marked local (its key moves to the next frame block, 128+).
extern float g1(), g2(), g3(), g4();
extern int h1(), h2(), h3(), h4();
#ifdef PAD
#define P int p0 = 0, p1 = 1, p2 = 2, p3 = 3, p4 = 4, p5 = 5, p6 = 6, p7 = 7, p8 = 8, p9 = 9, p10 = 10, p11 = 11, \
    p12 = 12, p13 = 13, p14 = 14, p15 = 15, p16 = 16, p17 = 17, p18 = 18, p19 = 19, p20 = 20, p21 = 21, p22 = 22, \
    p23 = 23, p24 = 24, p25 = 25, p26 = 26, p27 = 27, p28 = 28, p29 = 29;
#else
#define P
#endif

float s_mul2(float k1, float k2) {
    float u = g1();
    P
    float v = g2();
    return u * k1 + v * k2;
}

float s_mul3(float k) {
    float u = g1(), w = g3();
    P
    float v = g2();
    return (u * w) * k + (v * w) * k;
}

int s_int(int k1, int k2) {
    int u = h1();
    P
    int v = h2();
    return (u * k1) + (v * k2) + (u ^ v);
}

int s_and(int m) {
    int u = h1();
    P
    int v = h2();
    return (u & m) | (v & m);
}

int s_arr(int *a, int i) {
    int u = h1();
    P
    int v = h2();
    return a[u + i] * a[v + i];
}

float s_tmp(float k1, float k2) {
    float u = g1();
    P
    float v = g2();
    float x = u * k1 - k2, y = v * k1 - k2;
    return x * g3() + y * g4();
}
