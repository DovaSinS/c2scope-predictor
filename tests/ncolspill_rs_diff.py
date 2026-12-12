#!/usr/bin/env python3
"""Differential test: tools/ncolspill.py against `c2scope ncolspill` (tools/c2rs/crates/ncolsim/src/spill.rs) on every
c2ncol export under tests/data (each function with --func, the single-function ones without) and the listings under
tests/data (one, and pairs for the side-by-side table); stdout, stderr and exit code must be equal.

usage: uv run python tests/ncolspill_rs_diff.py [-v]      (C2SCOPE_RS=PATH: another c2scope binary)"""
import difflib, gzip, json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = os.path.join(HERE, "tools", "ncolspill.py")
RS = os.path.abspath(os.environ.get("C2SCOPE_RS") or "") if os.environ.get("C2SCOPE_RS") else os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + \
    (".exe" if os.name == "nt" else "")


def files(ext):
    out = []
    for d, _, fs in os.walk(os.path.join(HERE, "tests", "data")):
        out += [os.path.join(d, f) for f in fs if f.endswith(ext)]
    return sorted(out)


def main():
    tmp = tempfile.mkdtemp(prefix="ncolspill_rs_")
    cases = []
    for p in files(".json") + files(".json.gz"):
        if "ncol" not in p:
            continue
        if p.endswith(".gz"):
            q = os.path.join(tmp, os.path.basename(p)[:-3])
            open(q, "wb").write(gzip.open(p).read())
            p = q
        fns = [f for f in json.load(open(p)).get("functions", []) if f.get("cands")]
        cases.append([p])
        for f in fns[:6]:
            cases.append([p, "--func", f.get("func") or "?"])
    asms = files(".s")
    cases.append(["--asm", asms[0]])
    for a, b in zip(asms, asms[1:]):
        cases.append(["--asm", a, "--asm", b, "--top", "5"])
    cases.append([cases[0][0], "--func", "nosuchfunction"])
    n = ok = 0
    for args in cases:
        r = [subprocess.run(c + args, capture_output=True, text=True) for c in ([sys.executable, PY], [RS, "ncolspill"])]
        same = (r[0].stdout, r[0].stderr, r[0].returncode) == (r[1].stdout, r[1].stderr, r[1].returncode)
        n += 1
        ok += same
        print("  %-4s %s" % ("ok" if same else "DIFF", " ".join(os.path.basename(a) for a in args)[-110:]))
        if not same and "-v" in sys.argv:
            for a, b in ((r[0].stdout, r[1].stdout), (r[0].stderr, r[1].stderr)):
                for ln in list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=1))[:20]:
                    print("      " + ln)
    shutil.rmtree(tmp, ignore_errors=True)
    print("%d/%d cases agree" % (ok, n))
    return 0 if ok == n else 1


if __name__ == "__main__":
    sys.exit(main())
