// R3 probe A4: is it "read after the escape" or true overlap that keeps helper locals apart
struct V4 { float x, y, z, w; };
struct Big { __int64 a, b, c, d; };
extern void sink(const Big&);
extern void sinkv(const V4&);
extern void sink2(int);
extern int ext(int);
inline Big mk(int k) { Big r; r.a = k; r.b = ext(k); r.c = k + 1; r.d = 0; return r; }
inline int fill2(int k) { int t[4]; t[0] = ext(k); t[1] = k; t[2] = 0; t[3] = 0; sinkv(*(const V4*)t); return t[0]; }
inline int use(Big b) { sink(b); return (int)b.a; }
// read after escape, value consumed by a call before the next copy starts
void a_seq(int k) { int a = fill2(k); sink2(a); int b = fill2(k + 7); sink2(b); }
// read after escape, both values combined at the end
int a_late(int k) { int a = fill2(k); int b = fill2(k + 7); return a + b; }
// by-value parameter copies, consumed at once
void a_byval_seq(int k) { Big p = mk(k); int a = use(p); sink2(a); int b = use(p); sink2(b); }
