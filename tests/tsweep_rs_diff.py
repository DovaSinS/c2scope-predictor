#!/usr/bin/env python3
"""Differential test: tools/tsweep.py against `c2scope tsweep` (crates/sweep/src/tsweep.rs).

Inputs: tests/data/slotwant/scope.cpp turned into templates with `{{a<|>b}}` spots, scored against an orig.s made from
our own compile of scope_orig.cpp (as tests/slotwant_rs_diff.py makes it) with cl 17.00 x64 (--c2 17.00, the one
traced toolchain installed): the --asm-vs metrics (rdiff, bdiff, regdiff, posdiff), the scratch names (cur, sat, ins,
dst, gone: no scratch events on 17.00), prio (no regs events: "not register-allocated"), the NColor names (maxlive,
live, live4, ...), metric errors (NameError, SyntaxError, ZeroDivisionError, TypeError), tuple metrics, --show, --top,
METRIC 0; the template checks (nested spots, a lone `|`, --max), the default build (no traced 14.00: "trace failed")
and the CLI errors. stdout, exit code and stderr must be equal (a traceback by its last line; the progress lines'
seconds are blanked).

usage: python tests/tsweep_rs_diff.py [--bin C2SCOPE] [-v]"""
import os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
sys.path.insert(0, os.path.join(HERE, "tests"))
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
VERBOSE = "-v" in sys.argv
D = os.path.join(HERE, "tests", "data", "slotwant")


def norm(s):
    s = re.sub(r"\[(\d+/\d+) +\d+s\]", r"[\1 Ns]", s.replace("\r\n", "\n"))
    k = s.find("Traceback (most recent call last):")
    if k < 0:
        return s
    last = [l for l in s[k:].split("\n") if l.strip()][-1]
    return s[:k] + "Traceback (most recent call last):\n" + last


def run(args, env):
    res = []
    for cmd in ([sys.executable, os.path.join(TOOLS, "tsweep.py")], [RS, "tsweep"]):
        p = subprocess.run(cmd + args, capture_output=True, text=True, cwd=HERE, env=env, errors="replace")
        res.append((p.returncode, p.stdout.replace("\r\n", "\n"), norm(p.stderr)))
    return res


def main():
    import slotwant_rs_diff as S
    tmp = tempfile.mkdtemp(prefix="tsweep_rs_")
    env = dict(os.environ)
    env.pop("C2_BUILD", None)
    env.pop("C2TRACE_FUNC", None)
    keep = os.path.join(tmp, "o")
    sco = os.path.join(D, "scope_orig.cpp")
    subprocess.run([RS, "slots", "trace", sco, "--func", "f", "--quiet", "--keep", keep, "--c2", "17.00"], capture_output=True, env=env)
    code = S.func_bytes(os.path.join(keep, "scope_orig.obj"), "?f@@YAXH@Z")
    if not code:
        sys.exit("no orig: the 17.00 compile of scope_orig.cpp failed")
    orig = os.path.join(tmp, "orig.s")
    S.orig_s(code, orig)
    src = open(os.path.join(D, "scope.cpp")).read()
    t2 = os.path.join(tmp, "t2.cpp")          # 2 spots, 4 variants
    open(t2, "w").write(src.replace("char a[64];", "char a[{{64<|>32}}];").replace("g += n;", "g {{+=<|>-=}} n;"))
    t1 = os.path.join(tmp, "T1.cpp")          # 1 spot (a capital stem), a lone bar, a code {{..}}
    open(t1, "w").write(src.replace("g += n;", "g {{+=<|>^=<|>|=}} n; // {{a|b}}\nint q[1][1] = {{0}};"))
    t0 = os.path.join(tmp, "t0.cpp")          # no spot
    open(t0, "w").write(src)
    tn = os.path.join(tmp, "tn.cpp")
    open(tn, "w").write(src.replace("g += n;", "g {{+= {{1<|>2}} +<|>-=}} n;"))
    c2 = ["--c2", "17.00"]
    av = ["--asm-vs", orig]
    cases = [
        [t2, "--func", "f"] + av + c2,
        [t2, "--func", "f", "--metric", "bdiff", "--show", "regdiff", "--show", "posdiff", "--show", "rdiff*2+1", "--top", "2"] + av + c2,
        [t2, "--func", "f", "--metric", "hinge(bdiff, 3) + 10*(dst(0)!='rax')", "--show", "ins(0)", "--show", "gone()",
         "--show", "dst(4)", "--jobs", "2"] + av + c2,
        [t2, "--func", "f", "--metric", "cur(1)"] + av + c2,
        [t2, "--func", "f", "--metric", "sat(4)"] + av + c2,
        [t2, "--func", "f", "--metric", "nope + bdiff"] + av + c2,
        [t2, "--func", "f", "--metric", "1 +"] + c2,
        [t2, "--func", "f", "--metric", "bdiff / 0"] + av + c2,
        [t2, "--func", "f", "--metric", "-bdiff", "--top", "-1", "--show", "(bdiff, 'x', 1.5, None, True)"] + av + c2,
        [t2, "--func", "f", "--metric", "max(bdiff, regdiff) - min((1, 2)) + abs(-1) + sum([1, 2]) ** 2 // 3 % 5"] + av + c2,
        [t2, "--func", "f", "--metric", "0 if bdiff < 1000 else 1", "--show", "bdiff > 3 and 'big' or 'small'"] + av + c2,
        [t2, "--func", "f", "--metric", "(0, 0)"] + c2,
        [t2, "--func", "f", "--metric", "prio('a')"] + c2,
        [t2, "--func", "f", "--metric", "None"] + c2,
        [t2, "--func", "f", "--metric", "(1, 'a') < (1, 2)"] + c2,
        [t2, "--func", "f", "--metric", "maxlive", "--show", "live(3)", "--show", "live4", "--show", "dyn_live4",
         "--show", "const_spills", "--show", "(sub_cnt, add_cnt, mov32_cnt, filt_hb, unfilt_hb, grp_ac_ok)"] + c2,
        [t1, "--func", "f"] + av + c2,
        [t1, "--func", "f", "--metric", "bdiff", "--asm-func", "?f@@YAXH@Z"] + av + c2,
        [t1, "--func", "f", "--metric", "bdiff", "--asm-func", "nosuch"] + av + c2,
        [t1, "--func", "f", "--max", "2"] + av + c2,
        [t0, "--func", "f", "--metric", "bdiff - bdiff"] + av + c2,
        [t0, "--func", "f", "--metric", "bdiff", "--jobs", "0"] + av + c2,
        [t0, "--func", "f", "--metric", "bdiff"] + av + c2 + ["--", "/O1"],
        [tn, "--func", "f"] + av + c2,
        [t2, "--func", "f", "--metric", "prio('a')"],
        [t2, "--func", "f", "--metric", "cur(1)", "--show", "1"],
        [t2, "--func", "f"],
        [], ["-h"], [t2], [t2, "--func", "f", "--jobs", "x"], [os.path.join(tmp, "missing.cpp"), "--func", "f", "--metric", "1"],
        [t2, "--func", "f", "--asm-vs", os.path.join(tmp, "missing.s")] + c2,
        [t2, "--func", "f", "--bogus"], [t2, "--fu", "f", "--met", "1"] + c2,
    ]
    n = ok = 0
    for args in cases:
        r = run(args, env)
        n += 1
        same = r[0] == r[1]
        ok += same
        name = " ".join(a.replace(tmp, "$T") for a in args)
        if VERBOSE or not same:
            print("  %-4s %s" % ("ok" if same else "DIFF", name[:160]), flush=True)
        if not same:
            import difflib
            for i, k in enumerate(("exit", "stdout", "stderr")):
                if r[0][i] != r[1][i]:
                    print("    %s:" % k)
                    print("\n".join(list(difflib.unified_diff(str(r[0][i]).splitlines(), str(r[1][i]).splitlines(),
                                                              "python", "rust", lineterm="", n=1))[:30]))
    shutil.rmtree(tmp, ignore_errors=True)
    print("tsweep parity: %d/%d" % (ok, n))
    return 0 if ok == n else 1


if __name__ == "__main__":
    sys.exit(main())
