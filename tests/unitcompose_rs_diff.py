#!/usr/bin/env python3
"""Differential test: tools/unitcompose.py against `c2scope unitcompose`, and the --unit / --f3pack argv rewrite
(unitcompose.take_argv) through `c2trace.py il` / `c2scope c2trace il` (a composed unit compiled, cache-key parity).

Cases: compose to stdout and to -o OUT (the unit bytes and the .map json), `line OUT N..`, `extract OUT`, an edited
variant, the f3pack adapter spec (a directory with pack.json), missing map / bad command errors.

usage: python tests/unitcompose_rs_diff.py [-v]      (C2SCOPE_RS=path: the c2scope binary to test)
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
UNIT = os.path.join(HERE, "tests", "data", "unit")
EXE = ".exe" if os.name == "nt" else ""
RS = os.environ.get("C2SCOPE_RS") or next((p for p in (os.path.join(TOOLS, "c2rs", t, "release", "c2scope" + EXE)
                                                       for t in ("target-a", "target")) if os.path.isfile(p)), "")
VERBOSE = "-v" in sys.argv


def run(cmd, extra=None):
    env = dict(os.environ, C2_BUILD="17.00", PYTHONIOENCODING="utf-8", C2TRACE_REMOTE="0", **(extra or {}))
    env.pop("C2SCOPE_PY", None)
    p = subprocess.run(cmd, capture_output=True, env=env, cwd=HERE)
    n = lambda b: b.decode("utf-8", "replace").replace("\r\n", "\n")
    return p.returncode, n(p.stdout), n(p.stderr)


def main():
    if not RS:
        sys.exit("no c2scope binary")
    ok = bad = 0

    def check(name, good, why=""):
        nonlocal ok, bad
        ok, bad = ok + good, bad + (not good)
        if not good or VERBOSE:
            print("%s %s  %s" % ("ok  " if good else "DIFF", name, "" if good else why[:1500]))

    work = tempfile.mkdtemp(prefix="unitcompose_rs_diff_")
    spec, cand, pack = os.path.join(UNIT, "spec.json"), os.path.join(UNIT, "cand.cpp"), os.path.join(UNIT, "pack")
    py = lambda a, e=None: run([sys.executable, os.path.join(TOOLS, "unitcompose.py")] + a, e)
    rs = lambda a, e=None: run([RS, "unitcompose"] + a, e)

    def same(name, a, mask=()):
        p, r = py(a), rs(a)
        for x, y in mask:
            r = tuple(v.replace(y, x) if isinstance(v, str) else v for v in r)
        check(name, p == r, "py %r\nrs %r" % (p, r))

    same("compose to stdout", ["compose", spec, cand])
    same("compose spec only", ["compose", spec])
    same("compose f3pack dir", ["compose", pack])
    same("compose f3pack dir + cand", ["compose", pack, cand])
    same("no args", [])
    same("bad command", ["frob"])
    outs = {}
    for side, fn in (("py", py), ("rs", rs)):
        o = os.path.join(work, side, "unit.cpp")
        os.makedirs(os.path.dirname(o))
        outs[side] = (o, fn(["compose", spec, cand, "-o", o]))
    (po, pr), (ro, rr) = outs["py"], outs["rs"]
    check("compose -o (output line)", pr[0] == rr[0] and pr[1].replace(po, "<O>") == rr[1].replace(ro, "<O>"), "%r / %r" % (pr, rr))
    check("compose -o (unit bytes)", open(po, "rb").read() == open(ro, "rb").read())
    pm = [f for f in os.listdir(os.path.dirname(po))]
    rm = [f for f in os.listdir(os.path.dirname(ro))]
    check("compose -o (files)", sorted(pm) == sorted(rm), "%r / %r" % (pm, rm))
    for f in pm:
        if f in rm:
            a = open(os.path.join(os.path.dirname(po), f), "rb").read().replace(po.encode().replace(b"\\", b"\\\\"), b"<O>")
            b = open(os.path.join(os.path.dirname(ro), f), "rb").read().replace(ro.encode().replace(b"\\", b"\\\\"), b"<O>")
            check("compose -o (%s)" % f, a == b, "%r\n%r" % (a[:400], b[:400]))
    for a in (["line", po, "1", "5", "9", "12", "20", "200"], ["extract", po]):
        p = py(a)
        r = rs([x.replace(po, ro) for x in a])
        check(" ".join(a[:1] + a[2:]), p[0] == r[0] and p[1:] == tuple(x.replace(ro, po) for x in r[1:]), "py %r\nrs %r" % (p, r))
    # an edited variant of the unit
    for side, o in (("py", po), ("rs", ro)):
        v = os.path.join(os.path.dirname(o), "variant.cpp")
        shutil.copy(o, v)
        with open(v, "a") as f:
            f.write("int unit_extra_line;\n")
    p = py(["extract", po, os.path.join(os.path.dirname(po), "variant.cpp")])
    r = rs(["extract", ro, os.path.join(os.path.dirname(ro), "variant.cpp")])
    check("extract variant", p[0] == r[0] and p[1] == r[1], "py %r\nrs %r" % (p, r))
    nomap = os.path.join(work, "nomap.cpp")
    open(nomap, "w").write("int x;\n")
    same("line without map", ["line", nomap, "1"])

    # take_argv: --unit SPEC / --f3pack DIR in a traced compile
    for name, args in (("c2trace il --unit", ["il", cand, "--unit", spec, "--func", "Unit_Sum", "--plain"]),
                       ("c2trace il --f3pack", ["il", cand, "--f3pack", pack, "--func", "Unit_Sum", "--plain"])):
        p = run([sys.executable, os.path.join(TOOLS, "c2trace.py")] + args, {"CCACHE": "1"})
        r = run([RS, "c2trace"] + args, {"CCACHE": "1"})
        check(name, p == r, "py %r\nrs %r" % (p, r))
    print("unitcompose_rs_diff: %d ok, %d differ" % (ok, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
