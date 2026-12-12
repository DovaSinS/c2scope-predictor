#!/usr/bin/env python3
"""Differential test: tools/c2ncol.py against `c2scope c2ncol` (tools/c2rs/crates/ncolsim/src/c2ncol.rs), cl 17.00 x64:
the Rust side compiles each case once (--keep), then both read that trace (the Python's c2trace.run_trace replaced by
one returning it, the Rust with --log): heap addresses in the export differ between compiles. Per source: --export (plain, --il, --il --cov --dpa, --absent; the JSON
files compared), and per function the report, --why, --absent, --why --absent; plus --raw, /O1, and as real
compiles on both sides --keep, a --func that matches nothing and a missing --func. stdout, stderr and exit code must be equal (a Python traceback: the Rust side
fails too with the same stdout). The absent report's carrier list ("its value lives in A, B") is compared as a set:
the Python builds it from a set, so its order changes from run to run.

usage: uv run python tests/c2ncol_rs_diff.py [--quick] [-v]      (C2SCOPE_RS=PATH: another c2scope binary)"""
import difflib, json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RS = os.path.abspath(os.environ["C2SCOPE_RS"]) if os.environ.get("C2SCOPE_RS") else \
    os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
D = os.path.join(HERE, "tests", "data")
SRCS = ["ncol/c1.c", "ncol/sum.c", "ncol/c2.cpp", "ncol/fp.cpp", "ncol/calls/calls.c", "absent17.cpp",
        "ncol_levers/levers.cpp", "ncol_temp/early.cpp"]


HARNESS = r"""
import sys
sys.path.insert(0, sys.argv[1])
import c2trace, c2ncol
LOG = sys.argv[2]
c2trace.run_trace = lambda src, hooks, cl, keep=None, func=None, **k: (None, hooks, 0, "", open(LOG, errors="replace").read())
sys.exit(c2ncol.main(sys.argv[3:]))
"""


def norm(s):
    return re.sub(r"its value lives in ([^;\"\n]+)", lambda m: "its value lives in " + ", ".join(sorted(m.group(1).split(", "))), s)


def main():
    quick = "--quick" in sys.argv
    tmp = tempfile.mkdtemp(prefix="c2ncol_rs_")
    env = dict(os.environ, C2_BUILD="17.00")
    for k in ("C2TRACE_ILRAW", "C2TRACE_ILSYMW", "C2TRACE_ILPAS", "C2TRACE_FUNC"):
        env.pop(k, None)
    cases = []          # (label, args, export file or None)
    for s in SRCS[:3] if quick else SRCS:
        src = os.path.join(D, s)
        tag = os.path.basename(s)
        ex = os.path.join(tmp, tag + ".json")
        r = subprocess.run([RS, "c2ncol", src, "--export", ex], capture_output=True, text=True, env=env)
        fs = [f["func"] for f in json.load(open(ex))["functions"]] if r.returncode == 0 else []
        os.remove(ex) if os.path.exists(ex) else None
        cases.append((tag + " --export", [src, "--export", "{EX}"], True))
        cases.append((tag + " --export --il", [src, "--export", "{EX}", "--il"], True))
        cases.append((tag + " --export --absent", [src, "--export", "{EX}", "--absent"], True))
        if s in ("ncol/c1.c", "ncol/sum.c"):
            cases.append((tag + " --export --il --cov --dpa", [src, "--export", "{EX}", "--il", "--cov", "--dpa"], True))
        for f in fs[:2 if quick else 4]:
            for extra in ([], ["--why"], ["--absent"], ["--why", "--absent"]):
                cases.append(("%s %s %s" % (tag, f, " ".join(extra)), [src, "--func", f] + extra, False))
    src = os.path.join(D, SRCS[0])
    cases += [("raw", [src, "--func", "f", "--raw"], False),
              ("flags", [src, "--func", "f", "--why", "--", "/O1"], False)]
    live = [("keep", [src, "--func", "f", "--keep", os.path.join(tmp, "k")], False),
            ("nosuch", [src, "--func", "nosuch_fn"], False),
            ("no func", [src], False)]
    cases = [c + (True,) for c in cases] + [c + (False,) for c in live]
    ok = 0
    kd = os.path.join(tmp, "trace")
    for label, args, isex, replay in cases:
        res = []
        log = os.path.join(kd, "c2trace.log")
        if replay:
            shutil.rmtree(kd, ignore_errors=True)
            a = [x.replace("{EX}", os.path.join(tmp, "x.json")) for x in args]
            k = a.index("--") if "--" in a else len(a)
            subprocess.run([RS, "c2ncol"] + a[:k] + ["--keep", kd] + a[k:], capture_output=True, env=env, cwd=HERE)
        for side in ("py", "rs"):
            ex = os.path.join(tmp, side + ".json")
            if os.path.exists(ex):
                os.remove(ex)
            a = [x.replace("{EX}", ex) for x in args]
            if replay:
                cmd = [sys.executable, "-c", HARNESS, os.path.join(HERE, "tools"), log] + a if side == "py" else [RS, "c2ncol", "--log", log] + a
            else:
                cmd = [sys.executable, os.path.join(HERE, "tools", "c2ncol.py")] + a if side == "py" else [RS, "c2ncol"] + a
            p = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=HERE)
            out = p.stdout.replace(ex, "{EX}")
            body = norm(open(ex).read()) if isex and os.path.exists(ex) else None
            res.append((norm(out), p.stderr, p.returncode, body))
        py, rs = res
        if "Traceback" in py[1]:
            same = py[0] == rs[0] and rs[2] != 0
        else:
            same = py == rs
        ok += same
        print("  %-4s %s" % ("ok" if same else "DIFF", label[:150]), flush=True)
        if not same and "-v" in sys.argv:
            for k, nm in ((0, "stdout"), (1, "stderr"), (3, "export")):
                a, b = py[k] or "", rs[k] or ""
                if k == 3:
                    a, b = a.replace(", ", ",\n"), b.replace(", ", ",\n")
                for ln in list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python " + nm, "rust " + nm, lineterm="", n=1))[:20]:
                    print("      " + ln)
            print("      rc %d / %d" % (py[2], rs[2]))
    shutil.rmtree(tmp, ignore_errors=True)
    print("%d/%d cases agree" % (ok, len(cases)))
    return 0 if ok == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
