// R3 probe A: shared values between inline copies
struct V4 { float x, y, z, w; };
struct Big { __int64 a, b, c, d; };
extern void sink(const Big&);
extern void sinkv(const V4&);
extern int ext(int);
extern Big g_big;
inline Big mk(int k) { Big r; r.a = k; r.b = ext(k); r.c = k + 1; r.d = 0; return r; }
inline V4 mkv(float k) { V4 r; r.x = k; r.y = k + 1.0f; r.z = 0.0f; r.w = 1.0f; return r; }
// two copies, each result passed straight on (unnamed temps): share a slot?
void a_two(int k) { sink(mk(k)); sink(mk(k + 5)); }
// three copies
void a_three(int k) { sink(mk(k)); sink(mk(k + 5)); sink(mk(k + 9)); }
// named locals in the same scope: both live at once
void a_named(int k) { Big p = mk(k); Big q = mk(k + 5); sink(p); sink(q); }
// named locals in separate block scopes
void a_scoped(int k) { { Big p = mk(k); sink(p); } { Big q = mk(k + 5); sink(q); } }
// same named local, assigned twice
void a_reassign(int k) { Big p = mk(k); sink(p); p = mk(k + 5); sink(p); }
// branches: one copy per arm
void a_arms(int k) { if (k & 1) sink(mk(k)); else sink(mk(k + 5)); }
// float vector helper
void a_vtwo(float k) { sinkv(mkv(k)); sinkv(mkv(k + 5.0f)); }
// helper with its own local array inlined twice
inline int sum3(int k) { int t[3]; t[0] = ext(k); t[1] = ext(k + 1); t[2] = ext(k + 2); sinkv(*(const V4*)t); return t[0] + t[1] + t[2]; }
int a_arr(int k) { return sum3(k) + sum3(k + 7); }
// same argument twice: is the second copy's work reused?
int a_same(int k) { Big p = mk(k); Big q = mk(k); return (int)(p.a + q.c); }
