// R3 probe B3: extern vs static tables, same block vs different blocks
extern int ext(int);
extern const int g_t1[16];
extern const int g_t2[16];
extern const unsigned short g_t3[4][16];
static const int s_tab[6] = { 3, 9, 27, 81, 243, 729 };
static const int s_tab2[6] = { 2, 4, 8, 16, 32, 64 };
int b_2ext(int i, int j) { return g_t1[i] + g_t2[j]; }                 // two extern tables, one block
int b_ext_static(int i, int j) { return g_t1[i] + s_tab[j]; }          // extern + static
int b_2ext_blocks(int i, int j) { int r = g_t1[i]; if (r > 5) r += ext(r); return r + g_t2[j]; } // two blocks, call between
int b_2st_blocks(int i, int j) { int r = s_tab[i]; if (r > 5) r += ext(r); return r + s_tab2[j]; }
int b_ext2d(int i, int j) { return g_t3[i][j] + g_t1[j]; }             // 2-d extern table + another
int b_ext_sw(int a, int x) {                                           // extern table + jump table
    int r = g_t1[x];
    switch (a) {
    case 0: r += 1; break;
    case 1: r += ext(x); break;
    case 2: r ^= 3; break;
    case 3: r *= 5; break;
    case 4: r -= 9; break;
    case 5: r += 77; break;
    }
    return r;
}
int b_ext_loop(const int* p, int n) {                                  // extern tables in a loop
    int s = 0;
    for (int i = 0; i < n; ++i) s += g_t1[p[i]] ^ g_t2[p[i] & 15];
    return s;
}
