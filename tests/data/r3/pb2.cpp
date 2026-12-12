// R3 probe B2: more table reads
extern int ext(int);
static const int s_tab[6] = { 3, 9, 27, 81, 243, 729 };
static const int s_tab2[6] = { 2, 4, 8, 16, 32, 64 };
static const unsigned char s_btab[8] = { 1, 2, 3, 5, 8, 13, 21, 34 };
int b_two6(int a, int b, int x) {
    int r = x;
    switch (a) {
    case 0: r += 1; break;
    case 1: r += ext(x); break;
    case 2: r ^= 3; break;
    case 3: r *= 5; break;
    case 4: r -= 9; break;
    case 5: r += 77; break;
    }
    switch (b) {
    case 10: r += 11; break;
    case 11: r += ext(r); break;
    case 12: r ^= 13; break;
    case 13: r *= 15; break;
    case 14: r -= 19; break;
    case 15: r -= 99; break;
    }
    return r;
}
int b_loopsw6(const int* p, int n) {
    int s = 0;
    for (int i = 0; i < n; ++i) {
        switch (p[i]) {
        case 0: s += 3; break;
        case 1: s ^= 5; break;
        case 2: s *= 7; break;
        case 3: s -= 9; break;
        case 4: s += ext(s); break;
        case 5: s += 1234; break;
        }
    }
    return s;
}
int b_mix(int a, int x) {
    int r = s_tab[x];
    switch (a) {
    case 0: r += 1; break;
    case 1: r += ext(x); break;
    case 2: r ^= 3; break;
    case 3: r *= 5; break;
    case 4: r -= 9; break;
    case 5: r += s_tab2[x]; break;
    }
    return r;
}
int b_2tabs(int i, int j) { return s_tab[i] + s_tab2[j]; }
int b_3tabs(int i, int j, int k) { return s_tab[i] + s_tab2[j] + s_btab[k]; }
int b_wide(int a, int x) {
    switch (a) {
    case 1: return ext(x);
    case 3: return ext(x + 1);
    case 40: return ext(x * 3);
    case 77: return ext(x - 7);
    case 120: return ext(x ^ 5);
    case 200: return ext(x >> 2);
    case 250: return ext(x + 9);
    }
    return -1;
}
int b_u8(unsigned char a, int x) {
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
int b_i64(__int64 a, int x) {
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
int b_share(int a, int x) {            // two cases share one body, default inside range
    switch (a) {
    case 0: case 3: return ext(x);
    case 1: return ext(x + 1);
    case 2: case 6: return ext(x * 3);
    case 5: return ext(x - 7);
    case 7: return ext(x ^ 5);
    case 8: return ext(x >> 2);
    }
    return -1;
}
