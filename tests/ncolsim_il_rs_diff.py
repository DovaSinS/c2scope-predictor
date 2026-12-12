#!/usr/bin/env python3
"""Differential test: tools/ncolsim.py (C2SCOPE_PY=1) against `c2scope ncolsim` for the IL commands ported after
ncolsim_rs_diff.py's: ilprio, ilprio+live, ilsim (and replay / sim again, whose records ilsim now reuses), per export
and over all exports at once, with the default walk, the earlier walk (--walk '') and --show; stdout, stderr and exit
code must be equal (a Python traceback: the Rust side fails too with the same stdout).

usage: uv run python tests/ncolsim_il_rs_diff.py [--quick] [-v]      (C2SCOPE_RS=PATH: another c2scope binary)
Exports: every *ncol*.json(.gz) under tests/data (gzipped ones unpacked to a temporary folder)."""
import difflib, gzip, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NS = os.path.join(HERE, "tools", "ncolsim.py")
RS = os.path.abspath(os.environ["C2SCOPE_RS"]) if os.environ.get("C2SCOPE_RS") else \
    os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
CMDS = ("ilprio", "ilprio+live", "ilsim")


def exports(tmp):
    out = []
    for d, _, fs in os.walk(os.path.join(HERE, "tests", "data")):
        for f in sorted(fs):
            p = os.path.join(d, f)
            if "ncol" not in p or not (f.endswith(".json") or f.endswith(".json.gz")):
                continue
            if f.endswith(".gz"):
                q = os.path.join(tmp, os.path.relpath(p, HERE).replace(os.sep, "_")[:-3])
                open(q, "wb").write(gzip.open(p).read())
                p = q
            out.append(p)
    return sorted(out)


def main():
    tmp = tempfile.mkdtemp(prefix="ncolsim_il_rs_")
    paths = exports(tmp)
    cases = [[c, p] for p in paths for c in CMDS + (() if "--quick" in sys.argv else ("replay", "sim"))]
    if "--quick" not in sys.argv:
        for c in CMDS:
            cases += [[c] + paths, [c, "--walk", ""] + paths, [c] + paths + ["--show", "1000"]]
    env_py = dict(os.environ, C2SCOPE_PY="1")
    ok = 0
    for args in cases:
        py = subprocess.run([sys.executable, NS] + args, capture_output=True, text=True, env=env_py)
        rs = subprocess.run([RS, "ncolsim"] + args, capture_output=True, text=True)
        if "Traceback" in py.stderr:
            same = py.stdout == rs.stdout and rs.returncode != 0
        else:
            same = (py.stdout, py.stderr, py.returncode) == (rs.stdout, rs.stderr, rs.returncode)
        ok += same
        print("  %-4s %s" % ("ok" if same else "DIFF", " ".join(os.path.basename(a) for a in args)[:150]), flush=True)
        if not same and "-v" in sys.argv:
            for a, b in ((py.stdout, rs.stdout), (py.stderr, rs.stderr)):
                for ln in list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=1))[:20]:
                    print("      " + ln)
    shutil.rmtree(tmp, ignore_errors=True)
    print("%d/%d cases agree" % (ok, len(cases)))
    return 0 if ok == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
