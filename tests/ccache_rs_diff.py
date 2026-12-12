#!/usr/bin/env python3
"""Differential test: tools/ccache.py and tools/incsnap.py against `c2scope ccache` and `c2scope trace incsnap`.

ccache: `stats` and `prune` (CCACHE_MAX_GB=100000: nothing removed; `clear` is not run: it deletes the shared cache).
The cache key itself is checked by tests/c2trace_rs_diff.py (a Rust traced compile must hit Python's entry).
incsnap: Snapshot(tu, cl, dest) for test sources with and without /I directories: root, rewritten cl, the header
list, the map (in order) and the copied files (paths and bytes, dest masked).

usage: python tests/ccache_rs_diff.py [-v]      (C2SCOPE_RS=path: the c2scope binary to test)
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # game\, f4check\, claims\ live here
TOOLS = os.path.join(HERE, "tools")
DATA = os.path.join(HERE, "tests", "data")
EXE = ".exe" if os.name == "nt" else ""
RS = os.environ.get("C2SCOPE_RS") or next((p for p in (os.path.join(TOOLS, "c2rs", t, "release", "c2scope" + EXE)
                                                       for t in ("target-a", "target")) if os.path.isfile(p)), "")
VERBOSE = "-v" in sys.argv


def run(cmd, extra=None):
    env = dict(os.environ, C2_BUILD="17.00", PYTHONIOENCODING="utf-8", **(extra or {}))
    p = subprocess.run(cmd, capture_output=True, env=env, cwd=HERE)
    n = lambda b: b.decode("utf-8", "replace").replace("\r\n", "\n")
    return p.returncode, n(p.stdout), n(p.stderr)


def tree(d):
    out = {}
    for root, _, files in os.walk(d):
        for f in files:
            p = os.path.join(root, f)
            out[os.path.relpath(p, d)] = open(p, "rb").read()
    return out


def main():
    if not RS:
        sys.exit("no c2scope binary")
    ok = bad = 0

    def check(name, good, why=""):
        nonlocal ok, bad
        ok, bad = ok + good, bad + (not good)
        if not good or VERBOSE:
            print("%s %s  %s" % ("ok  " if good else "DIFF", name, "" if good else why))

    for name, args, extra in (("stats", ["stats"], None), ("no args", [], None),
                              ("prune (cap 100000 GB)", ["prune"], {"CCACHE_MAX_GB": "100000"})):
        p = run([sys.executable, os.path.join(TOOLS, "ccache.py")] + args, extra)
        r = run([RS, "ccache"] + args, extra)
        check("ccache " + name, p == r, "py %r / rs %r" % (p, r))

    work = tempfile.mkdtemp(prefix="incsnap_rs_diff_")
    golden = os.path.join(F4WORK, "tmp", "golden")
    gsrc = sorted(os.path.join(golden, d, "src.cpp") for d in os.listdir(golden)
                  if os.path.isfile(os.path.join(golden, d, "src.cpp")))[:3] if os.path.isdir(golden) else []
    inc = os.path.join(F4WORK, "f4check", "f4check", "include")
    unit = os.path.join(DATA, "unit", "pack")
    cases = [(os.path.join(DATA, "icount17.cpp"), ["/O2", "/GS-"]),
             (os.path.join(unit, "unit_test.cpp"), ["/I" + unit, "/O2"]),
             (os.path.join(unit, "unit_test.cpp"), ["/I", unit, "/FIh_types.h", "/O2"]),
             (os.path.join(DATA, "unit", "cand.cpp"), ["-I" + os.path.join(DATA, "unit"), "/DX=1"])]
    cases += [(s, ["/I" + inc, "/GS-", "/MD", "/GR"]) for s in gsrc]
    code = ("import json, sys; sys.path.insert(0, %r); import incsnap; s = incsnap.Snapshot(sys.argv[1], sys.argv[3:], "
            "sys.argv[2]); print(json.dumps({'root': s.root, 'dest': s.dest, 'cl': s.cl, 'files': s.files, "
            "'map': s.map}, indent=1))" % TOOLS)
    for k, (tu, cl) in enumerate(cases):
        dp, dr = os.path.join(work, "%d_py" % k), os.path.join(work, "%d_rs" % k)
        p = run([sys.executable, "-c", code, tu, dp] + cl)
        r = run([RS, "trace", "incsnap", tu, dr, "--"] + cl)
        try:
            jp = json.loads(p[1].replace(json.dumps(dp)[1:-1], "<DEST>"))
            jr = json.loads(r[1].replace(json.dumps(dr)[1:-1], "<DEST>"))
        except ValueError:
            check("incsnap %s %s" % (os.path.basename(tu), " ".join(cl)), False, "py %r / rs %r" % (p, r))
            continue
        same = p[0] == r[0] and jp == jr and list(jp["map"]) == list(jr["map"]) and tree(dp) == tree(dr)
        check("incsnap %s %s" % (os.path.basename(tu), " ".join(cl)[:60]), same,
              "py %s\nrs %s" % (json.dumps(jp)[:600], json.dumps(jr)[:600]))
    print("ccache_rs_diff: %d ok, %d differ" % (ok, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
