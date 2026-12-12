// R3 probe A2: inline copies, scopes, return slot
struct V4 { float x, y, z, w; };
struct Big { __int64 a, b, c, d; };
extern void sink(const Big&);
extern void sinkv(const V4&);
extern int ext(int);
inline Big mk(int k) { Big r; r.a = k; r.b = ext(k); r.c = k + 1; r.d = 0; return r; }
inline int sum3(int k) { int t[3]; t[0] = ext(k); t[1] = ext(k + 1); t[2] = ext(k + 2); sinkv(*(const V4*)t); return t[0] + t[1] + t[2]; }
inline int sq(int x) { return x * x + 1; }
// helper local array, two statements
int a_arr2(int k) { int a = sum3(k); int b = sum3(k + 7); return a + b; }
// helper local array, sibling blocks
int a_arr3(int k) { int s = 0; { s += sum3(k); } { s += sum3(k + 7); } return s; }
// helper local array, two arms
int a_arr4(int k) { if (k & 1) return sum3(k); return sum3(k + 7); }
// return slot: two inline copies feed the caller's own return value
Big a_ret(int k) { if (k & 1) return mk(k); return mk(k + 5); }
// return slot through a named result
Big a_ret2(int k) { Big r = mk(k); if (k & 1) r = mk(k + 5); return r; }
// conditional pick between two copies
void a_pick(int k) { Big p = (k & 1) ? mk(k) : mk(k + 5); sink(p); }
// pure helper, same argument twice / different argument
int a_pure(int k) { return sq(k) + sq(k); }
int a_pure2(int k, int j) { return sq(k) * sq(j) + sq(k); }
// temp + named in one statement
void a_mix(int k) { Big p = mk(k); sink(mk(k + 5)); sink(p); sink(mk(k + 9)); }
// loop: copy inside and outside
void a_loop(int k, int n) { sink(mk(k)); for (int i = 0; i < n; ++i) sink(mk(i)); }
