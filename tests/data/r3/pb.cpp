// R3 probe B: table reads
extern int ext(int);
extern const int g_tab[8];
static const int s_tab[6] = { 3, 9, 27, 81, 243, 729 };
static const float s_ftab[4] = { 1.5f, 2.5f, 3.5f, 4.5f };
int b_dense(int a, int x) {            // dense switch, calls
    switch (a) {
    case 0: return ext(x);
    case 1: return ext(x + 1);
    case 2: return ext(x * 3);
    case 3: return ext(x - 7);
    case 4: return ext(x ^ 5);
    case 5: return ext(x >> 2);
    }
    return -1;
}
int b_sparse(int a, int x) {           // holes -> byte index table
    switch (a) {
    case 1: return ext(x);
    case 2: return ext(x + 1);
    case 7: return ext(x * 3);
    case 9: return ext(x - 7);
    case 14: return ext(x ^ 5);
    case 20: return ext(x >> 2);
    case 21: return ext(x + 9);
    }
    return -1;
}
int b_small(int a, int x) {            // 3 cases: compare chain?
    switch (a) {
    case 0: return ext(x);
    case 1: return ext(x + 1);
    case 2: return ext(x * 3);
    }
    return -1;
}
int b_four(int a, int x) {             // 4 cases
    switch (a) {
    case 0: return ext(x);
    case 1: return ext(x + 1);
    case 2: return ext(x * 3);
    case 3: return ext(x - 7);
    }
    return -1;
}
int b_data(int i) { return s_tab[i]; }                 // one static table read
int b_data2(int i, int j) { return s_tab[i] + s_tab[j]; } // two reads, one base?
int b_ext(int i) { return g_tab[i]; }                  // extern table
float b_fdata(int i) { return s_ftab[i]; }
int b_loop(const int* p, int n) {      // table read in loop: lea hoisted?
    int s = 0;
    for (int i = 0; i < n; ++i) s += s_tab[p[i]];
    return s;
}
int b_loopsw(const int* p, int n) {    // switch in loop
    int s = 0;
    for (int i = 0; i < n; ++i) {
        switch (p[i]) {
        case 0: s += 3; break;
        case 1: s ^= 5; break;
        case 2: s *= 7; break;
        case 3: s -= 9; break;
        case 4: s += ext(s); break;
        }
    }
    return s;
}
int b_two(int a, int b, int x) {       // two switches + data table in one fn
    int r = s_tab[x];
    switch (a) {
    case 0: r += 1; break;
    case 1: r += ext(x); break;
    case 2: r ^= 3; break;
    case 3: r *= 5; break;
    case 4: r -= 9; break;
    }
    switch (b) {
    case 10: r += 11; break;
    case 11: r += ext(r); break;
    case 12: r ^= 13; break;
    case 13: r *= 15; break;
    case 14: r -= 19; break;
    }
    return r;
}
int b_const(int a) {                   // switch that only yields constants
    switch (a) {
    case 0: return 11;
    case 1: return 22;
    case 2: return 37;
    case 3: return 41;
    case 4: return 58;
    case 5: return 63;
    }
    return 0;
}
