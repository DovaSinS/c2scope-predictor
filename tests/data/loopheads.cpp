// T36: `c2trace.py loopheads` (tools/c2loops.py, docs/c2/layout.md 6a). A loop head is padded only when its label
// carries the loop-head flag (set by LgFindLoops) and AlignmentWins says yes for its offset.
extern int n; extern char gb[8]; extern float f[100];
// the head at o = 15: padded (npad 1) on every build
int lh_pad(int* p) { int s = 0; int i = 0; do { s += p[i]; } while (++i < n); return s; }
// the same loop with a 7-byte store before it: the head at o = 6, F = 4, not padded (the "original" of the OFFSET case)
int lh_off(int* p) { int s = 0; gb[1] = 3; int i = 0; do { s += p[i]; } while (++i < n); return s; }
// x87: on 14.00 / 15.00 the flag goes to an airlock block's label (InsertConstraintAirLockBlockBetween) that
// FgDoLateFlowOpts removes: the loop heads end without it and are never padded; 13.10 keeps it
void lh_x87(void) { for (int i = 0; i < n; i++) f[i] = f[i]*2.5f + f[i+1]; }
// an inline helper's loop on the line of the call (the spelling search respells the helper and a copy for this call)
template<class T> static __forceinline void lh_fill(T* a, T* b, const T& v) { for (; a != b; ++a) *a = v; }
void lh_call(int* p, int k) { gb[0] = 1; lh_fill(p, p + k, n); }
