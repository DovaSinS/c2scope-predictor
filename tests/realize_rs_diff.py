#!/usr/bin/env python3
"""Differential test: tools/realize.py's x64 path (cl 17.00, NColor: edit, --from-ncol --want-regs, measure, pairs)
against `c2scope realize` (tools/c2rs/crates/realize), each side compiling traced, one after the other (they share
work/realize/<tu>@17.00..): tests/data/ncol c2.cpp, eqif/eqif.cpp, bucket/scope.cpp with appearance, order, bucket and
fpflag edits, --list, --limit, the pair search, --asm-vs (an unrelated x64 listing: only the numbers are compared),
the pipeline on small functions, measure of a base and a variant, pairs on a probe file, and the CLI errors.
stdout, stderr (a traceback by its last line) and exit code must be equal.

usage: uv run python tests/realize_rs_diff.py [-v] [N..]      (C2SCOPE_RS=PATH: another c2scope binary; N: case numbers)"""
import difflib, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RS = os.path.abspath(os.environ["C2SCOPE_RS"]) if os.environ.get("C2SCOPE_RS") else \
    os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
D = os.path.join(HERE, "tests", "data", "ncol")
C, E, S = os.path.join(D, "c2.cpp"), os.path.join(D, "eqif", "eqif.cpp"), os.path.join(D, "bucket", "scope.cpp")
ASM = os.path.join(HERE, "tests", "data", "opsites", "probe17_iacc.s")

PROBE = """extern void g(int);
extern int h(int *);
int f__base(int *a, int n) { int *p = a + 1; int s = n * 3; g(p[0]); g(s); if (n > 2) { g(p[1]); g(s + 1); } g(h(p)); return s; }
int f__swap(int *a, int n) { int s = n * 3; int *p = a + 1; g(p[0]); g(s); if (n > 2) { g(p[1]); g(s + 1); } g(h(p)); return s; }
int f__more(int *a, int n) { int *p = a + 1; int s = n * 3; g(p[0]); g(s); g(s); if (n > 2) { g(p[1]); g(s + 1); } g(h(p)); return s; }
int f__eq(int *a, int n) { int *p = a + 1; int s = n * 3; g(p[0]); if (s & 1) { g(s); } else { g(s); } if (n > 2) { g(p[1]); g(s + 1); } g(h(p)); return s; }
int k__base(int x) { int y = x * 7; g(y); g(x); return y + x; }
int k__same(int x) { int y = x * 7; g(y); g(x); return y + x; }
"""


def tb(s):
    k = s.find("Traceback (most recent call last):")
    return s if k < 0 else s[:k] + [l for l in s[k:].split("\n") if l.strip()][-1]


def main():
    verbose = "-v" in sys.argv
    only = [int(x) for x in sys.argv[1:] if x.isdigit()]
    tmp = tempfile.mkdtemp(prefix="realize_rs_")
    env = dict(os.environ, MSYS_NO_PATHCONV="1")
    env.pop("C2_BUILD", None)
    env.pop("C2TRACE_FUNC", None)
    src = open(E).read()
    var = os.path.join(tmp, "eqif_v.cpp")
    open(var, "w").write(src.replace("int *p = a + 1;\n    int s = n * 3;\n    g(p[0]);\n    g(s);\n    if (n > 2)",
                                     "int s = n * 3;\n    int *p = a + 1;\n    g(p[0]);\n    g(s);\n    if (n > 2)", 1))
    probe = os.path.join(tmp, "probe.cpp")
    open(probe, "w").write(PROBE)
    bad = os.path.join(tmp, "bad.cpp")
    open(bad, "w").write("int f(int a) { return a + ; }\n")
    c2 = ["--c2", "17.00"]
    cases = [
        ["edit", C, "--func", "f2", "+app:r:1"],
        ["edit", E, "--func", "swap1", "before:s:p", "--list"],
        ["edit", E, "--func", "swap1", "before:s:p", "--asm-vs", ASM],
        ["edit", E, "--func", "swap2", "+app:s:1:2", "ref:s:1", "--limit", "6", "--want-regs", "s=rbx"],
        ["edit", S, "--func", "plain", "bucket:saved=aggr", "--", "/O2", "/GS-", "/EHsc"],
        ["edit", E, "--func", "swap1", "fpflag", "--constructs", "fpleaf,swap", "--all-variants"],
        [E, "--func", "swap1", "--from-ncol", "--want-regs", "s=rbx,p=rdi", "--max-compiles", "10"],
        [E, "--func", "loop1", "--from-ncol", "--want-regs", "t=rbx", "--max-compiles", "8", "--pairs", "2",
         "--pair-compiles", "3", "--asm-vs", ASM],
        [E, "--func", "swap2", "--from-ncol", "--want-regs", "s=rbx", "--max-compiles", "6", "--max-answers", "3"],
        ["measure", E, var, "--func", "swap1"],
        ["measure", E, E, "--func", "swap2"],
        ["pairs", probe, "--diff"],
        ["pairs", probe, "--only", "^k$", "--keep", os.path.join(tmp, "pk")],
        ["edit", E, "--func", "swap1", "bogus:x"],
        [],
        ["edit"],
        ["x", E, "e"],
        ["edit", E, "--func", "nosuch", "+app:s:1"],
        ["edit", E, "--pa", "1"],
        ["edit", E, "--top", "x"],
        ["measure", E, "--func", "swap1"],
        ["edit", bad, "--func", "f", "+app:a:1"],
        [E, "--func", "swap1", "--from-ncol"],
        [E, "--func", "swap1", "--from-ncol", "--want-regs", "t9=rbx"],
    ]
    ok = n = 0
    for i, args in enumerate(cases):
        if only and i not in only:
            continue
        n += 1
        r = []
        for cmd in ([sys.executable, os.path.join(HERE, "tools", "realize.py")], [RS, "realize"]):
            k = args.index("--") if "--" in args else len(args)
            p = subprocess.run(cmd + args[:k] + c2 + args[k:], capture_output=True, text=True, env=env, cwd=HERE, errors="replace")
            r.append((p.returncode, p.stdout.replace("\r\n", "\n"), tb(p.stderr.replace("\r\n", "\n"))))
        same = r[0] == r[1]
        ok += same
        print("%-4s %2d %s" % ("ok" if same else "DIFF", i, " ".join(os.path.basename(a) for a in args)[:110]))
        if not same or verbose:
            if r[0][0] != r[1][0]:
                print("   rc %s vs %s" % (r[0][0], r[1][0]))
            for k, nm in ((1, "stdout"), (2, "stderr")):
                if r[0][k] != r[1][k]:
                    print("   %s:" % nm)
                    for ln in list(difflib.unified_diff(r[0][k].split("\n"), r[1][k].split("\n"), "py", "rs", lineterm="", n=1))[:30]:
                        print("     " + ln)
    print("realize: %d of %d cases equal" % (ok, n))
    return 0 if ok == n else 1


if __name__ == "__main__":
    sys.exit(main())
