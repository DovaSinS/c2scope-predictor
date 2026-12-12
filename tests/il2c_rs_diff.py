#!/usr/bin/env python3
"""Differential test of tools/il2c.py against `c2scope il2c` (the Rust port, crates/il2c).

Cases (C2_BUILD 17.00, the staged x64 compiler; `-- /O2 /TP`): (1) `emit` for functions of the C++ sources under
tests/data (plain names from helpersweep.functions, a few per file), stdout, stderr and the exit status equal; (2)
`emit -o FILE` (the written unit equal too); (3) `test --rows` over a rows file of such functions (each row's worker
is the same tool's `one`: the compile, listing and bdiff/rdiff numbers equal); (4) the CLI error paths. A Python
traceback is compared by its last line; temp directory names (il2c-XXXX) are masked.
Not covered: decorated (`?..`) --func names (llvm-undname is not installed: both raise `llvm-undname not found`,
checked once), x86 builds (no x86 compiler staged).

usage: python tests/il2c_rs_diff.py [--quick] [--per N] [--bin C2SCOPE] [--jobs J] [-v]"""
import json, os, random, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
os.environ["C2SCOPE_PY"] = "1"
import helpersweep  # noqa: E402

RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
JOBS = int(sys.argv[sys.argv.index("--jobs") + 1]) if "--jobs" in sys.argv else 8
PER = int(sys.argv[sys.argv.index("--per") + 1]) if "--per" in sys.argv else 3
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
CL = ["--c2", "17.00", "--", "/O2", "/TP"]
ENV = dict(os.environ, C2_BUILD="17.00")
SCR = tempfile.mkdtemp(prefix="il2c_rs_diff_")


def norm(s):
    out, tb = [], False
    for l in s.replace("\r\n", "\n").split("\n"):
        if l.startswith("Traceback (most recent call last):"):
            tb = True
            out.append(l)
            continue
        if tb and l.startswith(" "):
            continue
        tb = False
        out.append(l)
    return re.sub(r"il2c-[\w]+", "il2c-X", "\n".join(out))


def run(args, outfile=None):
    res = []
    for cmd in ([sys.executable, os.path.join(HERE, "tools", "il2c.py")], [RS, "il2c"]):
        a = [outfile + (".py" if len(res) == 0 else ".rs") if x == "OUT" else x for x in args]
        p = subprocess.run(cmd + a, capture_output=True, text=True, env=ENV, cwd=HERE, errors="replace")
        extra = ""
        if outfile:
            f = outfile + (".py" if len(res) == 0 else ".rs")
            extra = open(f, "rb").read().decode("latin-1") if os.path.exists(f) else "<none>"
        res.append((p.returncode, norm(p.stdout), norm(p.stderr), extra))
    return res


def report(name, r):
    same = r[0] == r[1]
    if VERBOSE or not same:
        print("  %-4s %s" % ("ok" if same else "DIFF", name[:110]), flush=True)
    if not same:
        import difflib
        for i, k in enumerate(("exit", "stdout", "stderr", "file")):
            if r[0][i] != r[1][i]:
                a, b = str(r[0][i]).splitlines(), str(r[1][i]).splitlines()
                print("    %s:" % k)
                print("\n".join(list(difflib.unified_diff(a, b, "python", "rust", lineterm="", n=1))[:30]))
    return same


def sources():
    out = []
    for root, _d, fs in os.walk(os.path.join(HERE, "tests", "data")):
        for f in sorted(fs):
            if f.endswith(".cpp"):
                out.append(os.path.join(root, f))
    return sorted(out)


def funcs(src):
    text = open(src, errors="replace").read()
    names = []
    for g in helpersweep.functions(text):
        if re.fullmatch(r"[A-Za-z_]\w*", g[0]) and g[0] not in names:
            names.append(g[0])
    rnd = random.Random(src)
    return sorted(rnd.sample(names, min(PER, len(names))))


def main():
    srcs = sources()
    if QUICK:
        srcs = srcs[::12]
    cases = [(os.path.relpath(s, HERE), f) for s in srcs for f in funcs(s)]
    print("il2c parity: %d sources, %d functions (jobs %d)" % (len(srcs), len(cases), JOBS), flush=True)
    n = ok = 0
    tally = {}

    def emit(c):
        return c, run(["emit", c[0], "--func", c[1]] + CL)
    with ThreadPoolExecutor(JOBS) as ex:
        for c, r in ex.map(emit, cases):
            n += 1
            ok += report("emit %s %s" % c, r)
            k = "ok" if r[0][0] == 0 else (r[0][2].strip().splitlines() or ["?"])[-1][:40]
            tally[k] = tally.get(k, 0) + 1
    print("emit: %d/%d equal; Python results: %s" % (ok, n, sorted(tally.items(), key=lambda kv: -kv[1])[:12]),
          flush=True)

    # emit -o: the unit written
    good = [c for c in cases][:40]
    m = mo = 0
    for c in good[:6]:
        m += 1
        mo += report("emit -o %s %s" % c, run(["emit", c[0], "--func", c[1], "-o", "OUT"] + CL,
                                              os.path.join(SCR, "unit")))
        for x in (".py", ".rs"):
            if os.path.exists(os.path.join(SCR, "unit" + x)):
                os.remove(os.path.join(SCR, "unit" + x))

    # test --rows (workers: `one`)
    rows = os.path.join(SCR, "rows.jsonl")
    pick = cases[::max(1, len(cases) // (8 if QUICK else 30))]
    with open(rows, "w") as f:
        for i, c in enumerate(pick):
            f.write(json.dumps(dict(id=i, src=c[0], func=c[1], flags=["/O2", "/TP"], c2="17.00")) + "\n")
        f.write("\n")
    for args in (["test", "--rows", rows, "--jobs", "4"], ["test", "--rows", rows, "--start", "1", "--step", "2",
                                                          "--limit", "3", "--jobs", "2"]):
        m += 1
        mo += report(" ".join(args), run(args))
    od = os.path.join(SCR, "out")
    m += 1
    r = run(["test", "--rows", rows, "--limit", "4", "--out", od])
    mo += report("test --out", r)

    # one directly, a missing file, a decorated name (llvm-undname)
    one_rows = [dict(id=7, src=pick[0][0], func=pick[0][1], flags=["/O2", "/TP"]),
                dict(id="x", src="tests/data/no_such.cpp", func="f", flags=["/O2", "/TP"]),
                dict(src=pick[0][0], func="?f@@YAHH@Z", flags=["/O2", "/TP"])]
    for r1 in one_rows:
        m += 1
        mo += report("one %s" % r1.get("id"), run(["one", json.dumps(r1)]))
    m += 1
    mo += report("emit decorated", run(["emit", pick[0][0], "--func", "?f@@YAHH@Z"] + CL))
    m += 1
    mo += report("emit missing src", run(["emit", "tests/data/no_such.cpp", "--func", "f"] + CL))

    # CLI paths
    bad = os.path.join(SCR, "bad.jsonl")
    open(bad, "w").write('{"id": 1, "src": "x.cpp", "func": "f", "flags": []}\nnot json\n')
    for args in ([], ["nope"], ["emit"], ["emit", "x.cpp"], ["emit", "--func"], ["emit", "-h"], ["emit", "x", "--fu", "f",
                 "--bogus"], ["test"], ["test", "-h"], ["test", "--rows", rows, "--limit", "q"], ["test", "--rows",
                 rows, "--j", "x"], ["test", "--rows", "no_such.jsonl"], ["test", "--rows", bad], ["one"],
                 ["one", "{bad"], ["one", "{}"], ["one", '{"func": "f"}'], ["test", "--rows", rows, "--limit", "0"]):
        m += 1
        mo += report("cli %s" % " ".join(args), run(args))
    print("other: %d/%d equal" % (mo, m))
    total, same = n + m, ok + mo
    print("il2c parity: %d/%d" % (same, total))
    return 0 if same == total else 1


if __name__ == "__main__":
    sys.exit(main())
