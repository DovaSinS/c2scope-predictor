# the lifter at /O2 (docs/c2/lift2il.md): small sources compiled /O2 /arch:SSE /fp:fast, lifted from their own bytes
# and recompiled (o2_sx: a movsx load is a signed char); o2_fsel: `comiss; jbe` skips the code that runs when a > b
# (fcomi's flags: unordered jumps), written `a > b`, not the NaN-inclusive `!(a <= b)` that loads the operands the
# other way round (Spore 00745e00)
_r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, 'tools'); import il2c_od, json; "
                     "print(json.dumps(il2c_od.selfcheck('tests/data/lift/lift_o2.cpp', "
                     "'/O2 /MD /Gy /TP /arch:SSE /fp:fast')))"],
                    capture_output=True, text=True, cwd=HERE, env=dict(os.environ, C2_BUILD="15.00"))
try:
    _got = json.loads(_r.stdout.strip().splitlines()[-1])
except Exception:
    _got = {"?o2_sx@@": _r.stderr[-300:]}
check("lift /O2: a movsx load is a signed char", next((v for k, v in _got.items() if k.startswith("?o2_sx@@")), "?"),
      "MATCH")
import glob as _glob, hashlib as _hl
_g = os.path.join(HERE, "work", "scratch", "il2c_od", "gen_%s.cpp" % _hl.md5(b"?o2_fsel@@YAHPAUP@@HH@Z").hexdigest()[:8])
check("lift /O2: comiss + jbe skips the code that runs when a > b",
      bool(os.path.exists(_g) and re.search(r"\bt\d+ > \(float\)", open(_g).read())), True)
_g = os.path.join(HERE, "work", "scratch", "il2c_od", "gen_%s.cpp" % _hl.md5(b"?o2_fcomip@@YAHPANH@Z").hexdigest()[:8])
check("lift /O2: fucomip / fcomip pop the x87 stack (an int function, no float left for the ret)",
      bool(os.path.exists(_g) and 'int __cdecl FUN_' in open(_g).read() and "return (float)" not in open(_g).read()),
      True)
for _nm, _what in (("?o2_vmem@@", "a virtual call on a member object, the vtable read through the owner's base"),
                   ("?o2_cfp@@", "merged cdecl cleanups and an esp frame's own teardown; `call ecx` passes no this"),
                   ("?o2_bret@@", "a bool variable returned as is (mov al, bl)"),
                   ("?o2_bret2@@", "a bool callee's result kept in a bool variable"),
                   ("?o2_subsw@@", "a chain of subs tested against 0 is a switch (sub eax, K; je; sub eax, 8; je)"),
                   ("?o2_com@@", "a COM-style call through the object's vtable, the object pushed first: __stdcall"),
                   ("?o2_pmf@@", "a call through a pointer to member (this in ecx, no virtual slot)"),
                   ("?o2_nest@@", "a call nested in another's arguments: its cleanup pops only its own"),
                   ("?o2_idx@@", "sar + lea of a scaled index: a multiply, not a shift")):
    check("lift /O2: %s" % _what, next((v for k, v in _got.items() if k.startswith(_nm)), "?"), "MATCH")
# no goto in the lift (docs/c2/lift2il.md "No goto"): each function's lift had a goto of the shape named (the
# `#goto:` entry: the shapes of the goto form, and the rewrite that matched); the goto-free rewrite matches
for _nm, _shape, _what in (("?o2_gback@@", "backward", "a loop test the structuring left as a goto"),
                           ("?o2_gbrk@@", "backward", "a counted loop with a break"),
                           ("?o2_gfwd@@", "to-return", "two arms reaching one return"),
                           ("?o2_subsw@@", "switch", "a switch's compare chain"),
                           ("?o2_gring@@", "forward-into-code", "a loop entered at two points (a shared `p = 0` block)"),
                           ("?o2_gfw@@", "forward", "forward gotos out of nested ifs")):
    _gs = next((v for k, v in _got.items() if k.startswith("#goto:" + _nm)), "")
    check("lift /O2, no goto: %s (%s)" % (_what, _shape),
          (next((v for k, v in _got.items() if k.startswith(_nm)), "?"), _shape in _gs.split()[0].split(",") if _gs else False),
          ("MATCH", True))
# degoto's rewrites on small goto texts (no compile): a goto to a loop's exit is a break; a loop exit to code placed
# after the return keeps it there behind a flag (one of the variants); a case sharing the default's code keeps a block
# of its own; a loop entered in its middle is `for (;;)` with the test inside
sys.path.insert(0, os.path.join(HERE, "tools"))
import degoto as _dg
_DG = {
    "break": ("int f(int* p, int n)\n{\n    int i;\n    i = 0;\n    do {\n        if (p[i] == 0) goto L1;\n"
              "        i = i + 1;\n    } while (i < n);\n    L1:;\n    p[1] = i;\n    return i;\n}", ["break;"]),
    "flagexit": ("int f(int* s, int c)\n{\n    int p;\n    do {\n        if (s[4] != 0) goto L2;\n        c = c - 1;\n"
                 "    } while (c != 0);\n    p = 0;\n    L1:;\n    s[1] = p;\n    return p;\n    L2:;\n    p = s[4];\n"
                 "    s[4] = 0;\n    goto L1;\n}", ["il2c_f1 = 1;", "if (il2c_f1 != 0) {"]),
    "switch": ("int f(int x)\n{\n    int r;\n    r = 5;\n    switch ((unsigned int)(x)) { case 0: goto L3; case 1: goto L1; "
               "case 2: goto L2; default: goto L3; }\n    goto L1;\n    goto L2;\n    goto L3;\n    L1:;\n    return 7;\n"
               "    L2:;\n    r = 9;\n    L3:;\n    return r;\n}", ["case 0:\n        return r;\n      case 1:", "default:"]),
    "into": ("int f(int* p, int n)\n{\n    int s;\n    s = 0;\n    goto L2;\n    L1:;\n    s = s ^ n;\n    L2:;\n"
             "    s = s + p[n];\n    n = n - 1;\n    if (n != 0) goto L1;\n    return s;\n}", ["for (;;) {", "break;"]),
}
for _k, (_src, _want) in _DG.items():
    _vs = [t for _n, t in _dg.variants(_src)]
    check("degoto: %s" % _k, (any(_dg.HAS_GOTO.search(t) for t in _vs), any(all(w in t for w in _want) for t in _vs)),
          (False, True))
