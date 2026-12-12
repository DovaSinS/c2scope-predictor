#!/usr/bin/env python3
"""Differential test: tools/ncolsim.py (C2SCOPE_PY=1) against `c2scope ncolsim` for the IL model commands
(il_model_state): ilmodel, ilmodel-fold, ilmodel-read, ilmodel-fit, ilfull, ilfull-fold, ilfull-read, ilfull-sub,
ilfull-fit, per export and over all exports at once, with the default walk, the earlier walk (--walk '') and --show;
stdout, stderr and exit code must be equal (a Python traceback: the Rust side fails too with the same stdout).

usage: uv run python tests/ncolsim_ilmodel_rs_diff.py [--quick] [-v] [--cmd C1,C2]   (C2SCOPE_RS=PATH: another binary)
Exports: every *ncol*.json(.gz) under tests/data (gzipped ones unpacked to a temporary folder)."""
import concurrent.futures, difflib, os, shutil, subprocess, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ncolsim_il_rs_diff import HERE, NS, RS, exports   # noqa: E402

CMDS = ("ilmodel", "ilmodel-fold", "ilmodel-read", "ilmodel-fit", "ilfull", "ilfull-fold", "ilfull-read", "ilfull-sub",
        "ilfull-fit")


def run(args):
    env_py = dict(os.environ, C2SCOPE_PY="1")
    py = subprocess.run([sys.executable, NS] + args, capture_output=True, text=True, env=env_py)
    rs = subprocess.run([RS, "ncolsim"] + args, capture_output=True, text=True)
    if "Traceback" in py.stderr:
        same = py.stdout == rs.stdout and rs.returncode != 0
    else:
        same = (py.stdout, py.stderr, py.returncode) == (rs.stdout, rs.stderr, rs.returncode)
    return args, same, py, rs


def main():
    cmds = CMDS
    if "--cmd" in sys.argv:
        cmds = tuple(sys.argv[sys.argv.index("--cmd") + 1].split(","))
    tmp = tempfile.mkdtemp(prefix="ncolsim_ilmodel_rs_")
    paths = exports(tmp)
    if "--quick" in sys.argv:
        paths = [p for p in paths if os.sep + "ilpre" + os.sep in p or "fold" in p]
    cases = [[c, p] for p in paths for c in cmds]
    if "--quick" not in sys.argv:
        for c in cmds:
            cases += [[c] + paths, [c, "--walk", ""] + paths, [c] + paths + ["--show", "1000"]]
    ok = 0
    with concurrent.futures.ThreadPoolExecutor(max(1, (os.cpu_count() or 2) // 2)) as ex:
        for args, same, py, rs in ex.map(run, cases):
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
