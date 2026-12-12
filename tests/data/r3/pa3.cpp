// R3 probe A3: when do helper locals share a slot
struct V4 { float x, y, z, w; };
struct Big { __int64 a, b, c, d; };
extern void sink(const Big&);
extern void sinkv(const V4&);
extern int ext(int);
inline Big mk(int k) { Big r; r.a = k; r.b = ext(k); r.c = k + 1; r.d = 0; return r; }
// helper local array, NOT escaped, indexed by a run-time value
inline int pick3(int k) { int t[4]; t[0] = ext(k); t[1] = ext(k + 1); t[2] = ext(k + 2); t[3] = k; return t[ext(k) & 3]; }
int a_noesc(int k) { int a = pick3(k); int b = pick3(k + 7); return a + b; }
// helper local escaped, result used at once (no late reads)
inline void fill(int k) { int t[4]; t[0] = ext(k); t[1] = k; t[2] = 0; t[3] = 0; sinkv(*(const V4*)t); }
void a_esc(int k) { fill(k); fill(k + 7); }
void a_esc_arms(int k) { if (k & 1) fill(k); else fill(k + 7); }
void a_esc_loop(int k, int n) { fill(k); for (int i = 0; i < n; ++i) fill(i); }
// by-value struct parameter of a helper (callee copy)
inline int use(Big b) { sink(b); return (int)b.a; }
int a_byval(int k) { return use(mk(k)) + use(mk(k + 5)); }
int a_byval2(int k) { Big p = mk(k); int a = use(p); int b = use(p); return a + b; }
// caller locals: sibling scopes with escape, then a later sibling
void a_sib3(int k) { { Big p = mk(k); sink(p); } { Big q = mk(k + 5); sink(q); } Big z = mk(k + 9); sink(z); }
