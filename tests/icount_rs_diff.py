#!/usr/bin/env python3
"""Differential test: Python (C2SCOPE_PY=1) against Rust (`c2scope feshape`, `c2scope icount`)
for `tools/feshape.py` and `tools/icount.py` on cl 17.00 x64.

usage: python tests/icount_rs_diff.py [-v]
"""
import difflib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # game\, f4check\, claims\ live here
FE = os.path.join(HERE, "tools", "feshape.py")
IC = os.path.join(HERE, "tools", "icount.py")
LF = os.path.join(HERE, "tools", "lift.py")
RS = os.environ.get("C2SCOPE_RS") or os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
VERBOSE = "-v" in sys.argv


def run(cmd, env):
    t = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=HERE)
    return r.stdout, r.stderr, r.returncode, time.time() - t


def diff_case(name, cmd_py, cmd_rs, env_py, env_rs, json_pair=None):
    py = run(cmd_py, env_py)
    rs = run(cmd_rs, env_rs)
    same = (py[0], py[1], py[2]) == (rs[0], rs[1], rs[2])
    jmsg = ""
    if json_pair:
        jp, jr = json_pair
        try:
            dp = json.load(open(jp))
            dr = json.load(open(jr))
            if dp != dr:
                same = False
                sp = json.dumps(dp, indent=2, sort_keys=True)
                sr = json.dumps(dr, indent=2, sort_keys=True)
                jmsg = "\n".join(list(difflib.unified_diff(
                    sp.splitlines(), sr.splitlines(), "py json", "rs json", lineterm="", n=2))[:40])
        except Exception as e:
            same = False
            jmsg = f"json load error: {e}"
    if VERBOSE or not same:
        print("  %-4s %-66s py %5.2f s  rs %5.2f s" % (
            "ok" if same else "DIFF", name[-66:], py[3], rs[3]), flush=True)
    if not same and VERBOSE:
        for label, a, b in (("stdout", py[0], rs[0]), ("stderr", py[1], rs[1])):
            for ln in list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python " + label, "rust " + label, lineterm="", n=2))[:50]:
                print("      " + ln)
        if jmsg:
            for ln in jmsg.splitlines():
                print("      " + ln)
        print("      rc %d / %d" % (py[2], rs[2]))
    return same, py[3], rs[3]


def main():
    if not os.path.exists(RS):
        sys.exit("tools/c2rs not built: cargo build --release --manifest-path tools/c2rs/Cargo.toml")
    tmp = tempfile.mkdtemp(prefix="icount_rs_")
    env_py = dict(os.environ, C2SCOPE_PY="1", C2_BUILD="17.00")
    env_rs = dict(os.environ, C2_BUILD="17.00")
    env_rs.pop("C2SCOPE_PY", None)

    n = ok = 0
    tpy = trs = 0.0
    try:
        fe_cond = os.path.join(HERE, "tests", "data", "fe", "fe_cond.cpp")
        ic17 = os.path.join(HERE, "tests", "data", "icount17.cpp")
        cases = []

        for st in ("reader", "inlined"):
            cases.append(("feshape fe_cond %s" % st,
                          [sys.executable, FE, fe_cond, "--func", "fe_f", "--stage", st, "--", "-O2"],
                          [sys.executable, FE, fe_cond, "--func", "fe_f", "--stage", st, "--", "-O2"],
                          None))
            cases.append(("feshape fe_cond ASSIGN_IN_COND %s" % st,
                          [sys.executable, FE, fe_cond, "--func", "fe_f", "--stage", st, "--", "-O2", "-DASSIGN_IN_COND"],
                          [sys.executable, FE, fe_cond, "--func", "fe_f", "--stage", st, "--", "-O2", "-DASSIGN_IN_COND"],
                          None))
            cases.append(("feshape icount17 cse_ours %s" % st,
                          [sys.executable, FE, ic17, "--func", "cse_ours", "--stage", st, "--", "-O2"],
                          [sys.executable, FE, ic17, "--func", "cse_ours", "--stage", st, "--", "-O2"],
                          None))

        jp_lf = os.path.join(tmp, "lift_py.json")
        jr_lf = os.path.join(tmp, "lift_rs.json")
        cases.append(("lift icount17 cse_ours",
                      [sys.executable, LF, ic17, "--func", "cse_ours", "--show", "--json", jp_lf, "--", "-O2"],
                      [sys.executable, LF, ic17, "--func", "cse_ours", "--show", "--json", jr_lf, "--", "-O2"],
                      (jp_lf, jr_lf)))

        for pair in ("cse", "dom", "inv", "kill", "pre", "copy"):
            jp = os.path.join(tmp, f"{pair}_py.json")
            jr = os.path.join(tmp, f"{pair}_rs.json")
            base = [sys.executable, IC, ic17, "--func", f"{pair}_ours", "--vs-func", f"{pair}_orig",
                    "--show-il", "--show-passes"]
            cases.append(("icount17 %s" % pair,
                          base + ["--json", jp, "--", "-O2"],
                          base + ["--json", jr, "--", "-O2"],
                          (jp, jr)))

        p17_inc = os.path.join(F4WORK, "f4check", "include")
        for tag, fn in [
            ("0x1417f51f0", "recomputePatchDependencies"),
            ("0x141efbe50", "buildGeometryFromGeomSources"),
        ]:
            pack = os.path.join(F4WORK, "claims", "offline", tag)
            orig_s = os.path.join(pack, "orig.s")
            src = os.path.join(pack, "t1.cpp")
            if os.path.isfile(orig_s) and os.path.isfile(src) and os.path.isdir(p17_inc):
                jp = os.path.join(tmp, f"{tag}_py.json")
                jr = os.path.join(tmp, f"{tag}_rs.json")
                base = [sys.executable, IC, src, "--func", fn, "--asm-vs", orig_s, "--show-passes"]
                cl = ["--", "/O2", "/Oy-", "/GS-", "/I" + p17_inc]
                cases.append(("icount pack %s" % tag,
                              base + ["--json", jp] + cl,
                              base + ["--json", jr] + cl,
                              (jp, jr)))

        for name, cmd_py, cmd_rs, jpair in cases:
            same, tp, tr = diff_case(name, cmd_py, cmd_rs, env_py, env_rs, jpair)
            n += 1
            ok += int(same)
            tpy += tp
            trs += tr

        print("%d/%d cases agree (python %.2f s, rust %.2f s)" % (ok, n, tpy, trs))
        sys.exit(0 if ok == n else 1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
