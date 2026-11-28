// /O2 shapes of the lifter (docs/c2/lift2il.md): compiled /O2 /arch:SSE, lifted back from its bytes, recompiled
struct P { float v; int k; };
int o2_fsel(P* a, int i, int n) { if (a[i + 1].v > a[i].v) i = i - 1; return a[i].k + n; }
int o2_sx(const signed char* t, int i) { return t[i] * 3; }
// fucomip / fcomip (capstone: fucompi / fcompi) pop the x87 stack, so the second compare reads the right values
int o2_fcomip(double* p, int n) { double z = p[0] - p[2]; if (z != p[4]) n = n + 2; return n + (p[1] < p[3] ? 1 : 0); }
// a virtual call on a member object: the vtable is read through the owner's base before `this` is formed, and a
// store comes between (`((V*)(p + 288))->f()` at the call, not a named `this` computed first: Spore 00971b60)
struct L2M { virtual int f0(); virtual int f1(); };
struct L2O { char pad[288]; L2M m; int k; };
int o2_vmem(L2O* o, int a) { o->k = a; return o->m.f1() + 1; }
// two cdecl calls through pointers whose arguments one `add esp, 0x18` pops, then an esp frame's pops and its
// `add esp, 0xc`: the cleanups are the calls', the second call's ecx is its target, not `this` (Spore 00656b80)
struct L2FP { void (*c3)(int*, int, int); };
void o2_cfp(L2FP* f, int a, int b) { int loc[3]; loc[0] = a; loc[1] = b; loc[2] = a + b; f->c3(loc, a, b); f->c3(loc, b, a); }
// a bool variable returned as is (`mov al, bl`), also a bool callee's result kept in one (Spore 006bd430)
struct L2B { virtual bool t(); virtual void u(); };
bool o2_bret(L2B* p, L2B* q) { bool r = true; if (!p->t()) r = false; q->u(); return r; }
bool o2_bret2(L2B* p, L2B* q) { bool r = p->t(); q->u(); return r; }
// a switch with two sparse cases: `sub eax, K; je; sub eax, 8; je`, a chain of differences only the next sub reads
// (Spore 00ea2670)
struct L2S { virtual int s0(); };
int o2_subsw(L2S* p, int* q) { switch (p->s0()) { case 84027824: return q[1]; case 84027832: return q[2]; } return 0; }
// calls through pointers with the callee's convention from the bytes: a COM-style interface (the object pushed
// first, the callee pops: __stdcall, Spore 011fd6f0), a pointer to member (`this` in ecx, Spore 00dddb10), a call
// nested in another's arguments (its cleanup pops only its own: Spore 010527f0)
struct L2I; struct L2IV { int (__stdcall* f)(L2I*, int); }; struct L2I { L2IV* vt; };
int o2_com(L2I* p, int a) { return p->vt->f(p, a) + 1; }
struct L2P { void (L2P::*fn)(int); };
void o2_pmf(L2P* o, L2P* t, int a) { (t->*(o->fn))(a); }
struct L2N { int (*f)(int, int, int); void (*g)(int, int); };
void o2_nest(L2N* n, int x) { n->g(n->f(1, 2, x), x); }
// `sar ebx, 2; lea eax, [eax + ebx*4]`: an element count scaled back is a multiply (a shift folds into `and`)
int o2_idx(int* p, int a, int b) { int n = (b - a) >> 2; return (int)(p + n); }
// goto shapes (lift2il.md "No goto"): sources whose lift had a goto the structuring left; the lift is goto-free
// backward: a loop whose test the structuring could not place (`while (a && b)`), a break out of a counted loop
int o2_gback(int* p, int k) { while (*p != k && *p != 0) p++; return (int)p; }
int o2_gbrk(int* p, int n, int k) { int i = 0; for (; i < n; i++) { if (p[i] == k) break; p[i] += 1; } return i * 3 + n; }
// to-return: two arms reaching one return
struct G7 { int f, m; };
void o2_gfwd(G7* p, int a, int b) { if (p->f & 32) { if ((p->m & 768) == 768) return; } else if (p->m & 2048) return; p->m = a + b; }
// forward-into-code (a loop entered at two points, one shared `p = 0` block: Spore 00992480), forward (Spore
// 00ed0c60): the goto-free lifts of Spore functions (a switch: o2_subsw above)
struct o2_gring_v0 {
    virtual void s0();
    virtual double s1();
};
struct o2_gring_v1 {
    virtual void s0();
    virtual void s1();
    virtual void s2();
    virtual void s3();
    virtual void s4();
    virtual void s5();
    virtual void s6();
    virtual void s7();
    virtual void s8();
    virtual void s9();
    virtual void s10();
    virtual void s11();
    virtual void s12();
    virtual void s13();
    virtual void s14();
    virtual void s15();
    virtual void s16();
    virtual void s17();
    virtual void s18();
    virtual void s19();
    virtual void s20();
    virtual void s21();
    virtual void s22();
    virtual void s23();
    virtual void s24();
    virtual void s25();
    virtual void s26();
    virtual void s27();
    virtual void s28();
    virtual void s29();
    virtual void s30();
    virtual void s31();
    virtual void s32();
    virtual void s33();
    virtual void s34();
    virtual void s35();
    virtual int s36();
};


bool __fastcall o2_gring(char* self, int edx_unused)
{
    int t1004;
    int t1005;
    int t1006;
    int t1007;
    int t1008;
    int t1011;
    double t6;
    int t1015;
    int t1016;
    int t1017;
    int t1018;
    bool t1027;
    t1004 = (int)((int)(self));
    t1005 = (int)(*(int*)((char*)(t1004) + 524));
    t1006 = (int)(t1004 + (int)524);
    if (t1005 != (int)0) {
        t1007 = (int)(t1005 + (int)(-4));
    } else {
        t1007 = (int)((int)0);
    }
    for (;;) {
        if (t1006 != (int)0) {
            t1008 = (int)(t1006 + (int)(-4));
        } else {
            t1008 = (int)((int)0);
        }
        if (t1007 == t1008) {
            break;
        }
        if ((int)*(int*)((char*)(t1007) + 20) != (int)0) {
            t1011 = (int)(t1007);
            t6 = (double)((o2_gring_v0*)(t1011))->s1();
            t1015 = (int)(*(int*)((char*)(t1004) + 548));
            t1016 = (int)(*(int*)((char*)(t1007) + 20));
            *(float*)((char*)(t1016) + (t1015)*4) = (float)(t6);
        }
        t1017 = (int)(*(int*)((char*)(t1007) + 4));
        if (t1017 == (int)0) {
            t1007 = (int)((int)0);
        } else {
            t1007 = (int)(t1017 + (int)(-4));
        }
    }
    *(int*)((char*)(t1004) + 548) += (int)1;
    t1018 = (int)(*(int*)((char*)(t1004) + 548));
    if ((unsigned int)(t1018) >= (unsigned int)*(int*)((char*)(t1004) + 544)) {
        *(int*)((char*)(t1004) + 548) = (int)((int)0);
    }
    ((o2_gring_v1*)((t1004 + (int)(4))))->s36();
    t1027 = true;
    return (bool)(t1027);
}
struct o2_gfw_v0 {
    virtual void s0();
    virtual void s1();
    virtual void s2();
    virtual void s3();
    virtual void s4();
    virtual int s5();
};
struct o2_gfw_v1 {
    virtual void s0();
    virtual int s1();
};
struct o2_gfw_v2 {
    virtual void s0();
    virtual void s1();
    virtual int s2();
};


bool __fastcall o2_gfw(char* self, int edx_unused, int a4, int a8)
{
    int t1000;
    int t1003;
    int t1004;
    bool t1010;
    int t1013;
    int t1015;
    int t1018;
    int t1023;
    bool t1028;
    t1000 = (int)((int)(a4));
    t1003 = (int)((int)(self));
    if (t1000 != (int)51122631) {
        if (t1000 == (int)120314641) {
            t1004 = (int)(*(int*)((char*)(t1003) + 16));
            ((o2_gfw_v0*)(t1004))->s5();
            t1010 = false;
            return (bool)(t1010);
        }
    } else if ((unsigned char)*(unsigned char*)((char*)(t1003) + 4) != (unsigned char)0) {
        t1013 = (int)(*(int*)((char*)(t1003) + 44));
        t1015 = (int)((int)(a8));
        if (t1015 != t1013) {
            if (t1015 != (int)0) {
                t1018 = (int)(t1015);
                t1000 = (int)((o2_gfw_v1*)(t1018))->s1();
            }
            *(int*)((char*)(t1003) + 44) = (int)(t1015);
            if (t1013 != (int)0) {
                t1023 = (int)(t1013);
                t1000 = (int)((o2_gfw_v2*)(t1023))->s2();
            }
        }
    }
    t1028 = false;
    return (bool)(t1028);
}
