#!/usr/bin/env python3
"""Differential test: Python (C2SCOPE_PY=1) against Rust (`c2scope sched17` and `c2scope sched want17`)
for `tools/c2sched17.py` and `tools/schedwant.py` on x64 (--c2 17.00).

usage: python tests/schedwant17_rs_diff.py [-v]
"""
import difflib
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # game\, f4check\, claims\ live here
CS17 = os.path.join(HERE, "tools", "c2sched17.py")
SW = os.path.join(HERE, "tools", "schedwant.py")
RS = os.environ.get("C2SCOPE_RS") or os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
VERBOSE = "-v" in sys.argv


def run(cmd, env):
    t = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=HERE)
    return r.stdout, r.stderr, r.returncode, time.time() - t


def diff_case(name, py_cmd, rs_cmd, env_py, env_rs):
    py = run(py_cmd, env_py)
    rs = run(rs_cmd, env_rs)
    same = py[:3] == rs[:3]
    if VERBOSE or not same:
        print("  %-4s %-66s py %5.2f s  rs %5.2f s" % (
            "ok" if same else "DIFF", name[-66:], py[3], rs[3]), flush=True)
    if not same and VERBOSE:
        for label, a, b in (("stdout", py[0], rs[0]), ("stderr", py[1], rs[1])):
            for ln in list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python " + label, "rust " + label, lineterm="", n=2))[:40]:
                print("      " + ln)
        print("      rc %d / %d" % (py[2], rs[2]))
    return same, py[3], rs[3]


def main():
    if not os.path.exists(RS):
        sys.exit("tools/c2rs not built: cargo build --release --manifest-path tools/c2rs/Cargo.toml")
    tmp = tempfile.mkdtemp(prefix="schedwant17_rs_")
    env_py = dict(os.environ, C2SCOPE_PY="1", C2_BUILD="17.00")
    env_rs = dict(os.environ, C2_BUILD="17.00")
    env_rs.pop("C2SCOPE_PY", None)

    n = ok = 0
    tpy = trs = 0.0
    try:
        sw_a = os.path.join(HERE, "tests", "data", "sched17", "schedwant17.c")
        sw_b = os.path.join(HERE, "tests", "data", "sched17", "schedwant17b.c")
        late = os.path.join(HERE, "tests", "data", "ncol_temp", "late.cpp")

        # 1. c2sched17 export + report/check/predict (K8 and Atom)
        sources = [("sw", sw_a, "swmove", ()), ("late", late, "", ())]
        p17_inc = os.path.join(F4WORK, "f4check", "include")
        t1 = os.path.join(F4WORK, "claims", "offline", "0x1419ebf90", "t1.cpp")
        t2 = os.path.join(F4WORK, "claims", "offline", "0x141ac3750", "t2.cpp")
        if os.path.isfile(t1) and os.path.isdir(p17_inc):
            sources.append(("t1", t1, "", ("/I", p17_inc)))
        if os.path.isfile(t2) and os.path.isdir(p17_inc):
            sources.append(("t2", t2, "", ("/I", p17_inc)))

        for tag, src, func, extra_cl in sources:
            exp = os.path.join(tmp, tag + ".json")
            keep = os.path.join(tmp, "keep_" + tag)
            base_cl = ["-O2", "-Ob1", "-EHsc", "-GS-", "-fp:precise", "-arch:SSE2"] + list(extra_cl)
            cmd_exp = [sys.executable, CS17, src, "--func", func, "--il", "--ready",
                       "--export", exp, "--keep", keep, "--"] + base_cl
            r = subprocess.run(cmd_exp, capture_output=True, text=True, env=env_py, cwd=HERE)
            if r.returncode != 0:
                raise RuntimeError("export failed for %s: %s\n%s" % (tag, r.stdout, r.stderr))
            log_p = os.path.join(keep, "c2trace.log")

            checks = [
                ("c2sched17 export check " + tag, [sys.executable, CS17, exp], [RS, "sched17", "check", exp]),
                ("c2sched17 export predict " + tag, [sys.executable, CS17, exp, "--predict"], [RS, "sched17", "predict", exp]),
                ("c2sched17 report wrapper " + tag,
                 [sys.executable, CS17, src, "--func", func, "--"] + base_cl,
                 [sys.executable, CS17, src, "--func", func, "--"] + base_cl),
                ("c2sched17 ready wrapper " + tag,
                 [sys.executable, CS17, src, "--func", func, "--ready", "--"] + base_cl,
                 [sys.executable, CS17, src, "--func", func, "--ready", "--"] + base_cl),
                ("c2sched17 predict wrapper " + tag,
                 [sys.executable, CS17, src, "--func", func, "--predict", "--"] + base_cl,
                 [sys.executable, CS17, src, "--func", func, "--predict", "--"] + base_cl),
            ]
            # Direct Rust log commands against python wrapper
            checks.append(("c2sched17 report log " + tag,
                           [sys.executable, CS17, src, "--func", func, "--"] + base_cl,
                           [RS, "sched17", "report", log_p] + (["--func", func] if func else [])))
            for cname, pcmd, rcmd in checks:
                # For wrapper checks use env_py vs env_rs (with C2SCOPE_PY unset on rcmd)
                e1, e2 = (env_py, env_rs)
                if "wrapper" in cname:
                    rcmd = list(rcmd)
                s, tp, tr = diff_case(cname, pcmd, rcmd, e1, e2)
                n += 1; ok += s; tpy += tp; trs += tr

        # Atom model test on swmove (/favor:ATOM)
        exp_atom = os.path.join(tmp, "sw_atom.json")
        r = subprocess.run([sys.executable, CS17, sw_a, "--func", "swmove", "--il", "--export", exp_atom,
                            "--", "-O2", "-favor:ATOM"], capture_output=True, text=True, env=env_py, cwd=HERE)
        if r.returncode != 0:
            raise RuntimeError("atom export failed: %s\n%s" % (r.stdout, r.stderr))
        for cname, pcmd, rcmd in [
            ("c2sched17 atom check", [sys.executable, CS17, exp_atom], [RS, "sched17", "check", exp_atom]),
            ("c2sched17 atom predict", [sys.executable, CS17, exp_atom, "--predict"], [RS, "sched17", "predict", exp_atom]),
        ]:
            s, tp, tr = diff_case(cname, pcmd, rcmd, env_py, env_rs)
            n += 1; ok += s; tpy += tp; trs += tr

        # 2. schedwant x64 tests: swmove --want-src schedwant17b.c, --want-lex, --edges, --depth 1
        sw_cases = [
            ("schedwant x64 swmove want-src",
             [sys.executable, SW, sw_a, "--func", "swmove", "--want-src", sw_b, "--", "-O2"]),
            ("schedwant x64 swmove want-src --edges --depth 1",
             [sys.executable, SW, sw_a, "--func", "swmove", "--want-src", sw_b, "--edges", "--depth", "1", "--", "-O2"]),
            ("schedwant x64 swmove want-lex",
             [sys.executable, SW, sw_a, "--func", "swmove", "--region", "0", "--want-lex", "1,3,2,4", "--", "-O2"]),
        ]
        # late.cpp `pick` against itself & forced order
        sw_cases.append(("schedwant x64 late pick want-src",
                         [sys.executable, SW, late, "--func", "pick", "--want-src", late, "--region", "0", "--", "-O2", "-Ob1", "-EHsc", "-GS-"]))
        sw_cases.append(("schedwant x64 late pick want-lex",
                         [sys.executable, SW, late, "--func", "pick", "--region", "0", "--want-lex", "2,1", "--", "-O2", "-Ob1", "-EHsc", "-GS-"]))

        # Test from-keep directly if available on t1
        if os.path.isfile(t1) and os.path.isdir(p17_inc):
            keep_sw = os.path.join(tmp, "keep_t1_sw")
            subprocess.run([sys.executable, SW, t1, "--func", "_lexQuotedString", "--want-lex", "1,2",
                            "--keep", keep_sw, "--", "-O2", "-Ob1", "-EHsc", "-GS-", "/I", p17_inc],
                           capture_output=True, text=True, env=env_py, cwd=HERE)
            sw_cases.append(("schedwant x64 t1 from-keep",
                             [sys.executable, SW, t1, "--func", "_lexQuotedString", "--from-keep", keep_sw,
                              "--region", "0", "--want-lex", "2,1", "--", "/I", p17_inc]))

        for cname, cmd in sw_cases:
            s, tp, tr = diff_case(cname, cmd, cmd, env_py, env_rs)
            n += 1; ok += s; tpy += tp; trs += tr

    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("python %.2f s, rust %.2f s" % (tpy, trs))
    print("%d/%d cases agree" % (ok, n))
    return 0 if ok == n else 1


if __name__ == "__main__":
    sys.exit(main())
