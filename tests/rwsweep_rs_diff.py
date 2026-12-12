#!/usr/bin/env python3
"""Differential test: tools/rwsweep.py against `c2scope rwsweep` (crates/judge/src/rwsweep.rs, agent O).

1. --list on every tests/data C++ file: for up to --per functions of each (helpersweep.functions' definitions, as
   `name` or `Class::name`), the default families and all of them (`this` too), plus an unknown family and a missing
   function per file. Python in-process (rwsweep.main), Rust as a process: stdout, and the exit message (SystemExit)
   or the exception's last line, must be equal.
2. Real x64 sweeps under --c2 17.00 (traced cl 17.00, NColor) on tests/data/ncol_levers/levers.cpp, both as
   processes one after the other (they share work/rwsweep/..): stdout equal with the include snapshot's folder masked;
   the variants.jsonl both wrote equal too.
3. CLI errors. Not compared: -h (the Rust prints the usage only), the x86 path (not ported: no traced x86 c2 here).

usage: python tests/rwsweep_rs_diff.py [--bin C2SCOPE] [--per N] [--no-x64] [--no-list] [-v]"""
import contextlib, io, os, re, subprocess, sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
F4WORK = os.environ.get("F4_WORK") or os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # game\, f4check\, claims\ live here
sys.path.insert(0, TOOLS)
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
PER = int(sys.argv[sys.argv.index("--per") + 1]) if "--per" in sys.argv else 3
VERBOSE = "-v" in sys.argv
ENV = dict(os.environ, PYTHONUTF8="1")
ENV.pop("C2_BUILD", None)
if not ENV.get("C2_CL64"):
    ENV["C2_CL64"] = '"%s" "%s"' % (os.path.join(F4WORK, ".venv", "Scripts", "python.exe"), os.path.join(F4WORK, "f4check", "msvc11.py"))
    ENV.setdefault("F4_MSVC_ROOT", os.path.join(F4WORK, "tools", "vs2012"))
if not os.environ.get("C2_CL64") and not os.path.exists(os.path.join(F4WORK, "f4check", "msvc11.py")):
    print("skip: the x64 compile cases (set C2_CL64, or F4_WORK to the folder holding f4check/msvc11.py)")
    sys.argv += ["--no-x64"]


def last_line(s):
    """stderr as compared: a traceback by its last line, else the text"""
    s = s.replace("\r\n", "\n")
    if "Traceback (most recent call last):" in s:
        return [l for l in s.split("\n") if l.strip()][-1]
    return s.strip()


def py_list(rw, args):
    """rwsweep.main() in-process: (stdout, exit text)"""
    out = io.StringIO()
    err = ""
    sys.argv = ["rwsweep.py"] + args
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        try:
            rw.main()
        except SystemExit as e:
            err = "" if e.code in (None, 0) else str(e.code)
        except Exception as e:
            err = "%s: %s" % (type(e).__name__, e)
    return out.getvalue(), err


def rs(args):
    p = subprocess.run([RS, "rwsweep"] + args, capture_output=True, text=True, env=ENV, cwd=HERE, errors="replace")
    return p.stdout.replace("\r\n", "\n"), last_line(p.stderr), p.returncode


def main():
    os.environ["PYTHONUTF8"] = "1"
    os.environ.pop("C2_BUILD", None)
    argv0 = list(sys.argv)
    with contextlib.redirect_stderr(io.StringIO()):
        import rwsweep as rw
        import helpersweep as H
    tus = []
    for d, _, fs in os.walk(os.path.join(HERE, "tests", "data")):
        tus += [os.path.join(d, f) for f in sorted(fs) if f.endswith(".cpp")]
    allf = "this," + ",".join(rw.FAMILIES)
    cases = []
    for tu in sorted(tus):
        try:
            text = open(tu).read()
            fns = H.functions(text)
        except Exception:
            continue
        names = []
        for fn in fns:
            m = re.search(r"(\w+)\s*::\s*$", text[max(0, fn[4] - 60):fn[4] + len(fn[0]) + 2].split(fn[0])[0])
            names.append(("%s::%s" % (m.group(1), fn[0])) if m else fn[0])
        for nm in names[:PER]:
            cases += [[tu, "--func", nm, "--list"], [tu, "--func", nm, "--list", "--families", allf]]
        if names:
            cases += [[tu, "--func", names[0], "--list", "--families", "wrap,bogus"],
                      [tu, "--func", names[0], "--list", "--vars", "p,x", "--limit", "5"]]
        cases.append([tu, "--func", "no_such_function", "--list"])
    n = ok = 0
    for args in ([] if "--no-list" in sys.argv else cases):
        want = py_list(rw, args)
        o, e, _rc = rs(args)
        got = (o, e)
        n += 1
        same = got == want
        ok += same
        if VERBOSE or not same:
            print("  %-4s %s" % ("ok" if same else "DIFF", " ".join(os.path.relpath(a, HERE) if os.path.isabs(a) else a for a in args)), flush=True)
            if not same:
                print("    py %r\n    rs %r" % (want[1] or want[0][-300:], got[1] or got[0][-300:]), flush=True)
    sys.argv = argv0
    print("list: %d/%d equal (%d files)" % (ok, n, len(tus)), flush=True)
    tot, good = n, ok

    # 2. real x64 sweeps (cl 17.00 traced, NColor)
    if "--no-x64" not in sys.argv:
        lev = os.path.join(HERE, "tests", "data", "ncol_levers", "levers.cpp")
        runs = [[lev, "--func", "swap1", "--want", "p>s", "--want-regs", "s=rdi", "--limit", "8", "--verify", "3"],
                [lev, "--func", "swap2", "--want", "p>s", "--want-regs", "s=rbx"],
                [lev, "--func", "swap2", "--families", "swap,wrap", "--all", "--max-combo", "3", "--verify", "4"],
                [lev, "--func", "four", "--families", "swap,split,wrap", "--limit", "5", "--max-combo", "3", "--verify", "2"]]
        for args in runs:
            args = args + ["--c2", "17.00", "--", "/O2"]
            res = []
            for cmd in ([sys.executable, os.path.join(TOOLS, "rwsweep.py")], [RS, "rwsweep"]):
                p = subprocess.run(cmd + args, capture_output=True, text=True, cwd=HERE, env=ENV, errors="replace")
                o = re.sub(r"snapshotted under .*", "snapshotted under <dest>", p.stdout.replace("\r\n", "\n"))
                m = re.search(r"^variants: (.*)/v<id>", o, re.M)
                vj = open(os.path.join(m.group(1), "variants.jsonl")).read() if m and os.path.exists(os.path.join(m.group(1), "variants.jsonl")) else None
                res.append((p.returncode, o, last_line(p.stderr), vj))
            tot += 1
            same = res[0] == res[1]
            good += same
            print("  %-4s x64 %s (%d lines)" % ("ok" if same else "DIFF", " ".join(args[1:]), res[0][1].count("\n")), flush=True)
            if not same or VERBOSE:
                for k, nm in enumerate(("rc", "stdout", "stderr", "variants.jsonl")):
                    if res[0][k] != res[1][k] or VERBOSE:
                        print("    %s\n    py %r\n    rs %r" % (nm, res[0][k], res[1][k]), flush=True)

    # 3. CLI errors (both as processes)
    lc = os.path.join(HERE, "tests", "data", "loadcse.cpp")
    for args in ([], [lc], [lc, "--func", "::refmember", "--list", "--want", "ab"], ["missing.cpp", "--func", "f", "--list"],
                 [lc, "--func", "::refmember", "--list", "--pass", "x"], [lc, "--func", "::refmember", "--list", "--bogus"],
                 [lc, "--func", "::refmember", "--list", "--families", "nope"], [lc, "--func", "::refmember", "--list", "--limit", "-3"]):
        res = []
        for cmd in ([sys.executable, os.path.join(TOOLS, "rwsweep.py")], [RS, "rwsweep"]):
            p = subprocess.run(cmd + args, capture_output=True, text=True, cwd=HERE, env=ENV, errors="replace")
            res.append((p.returncode, p.stdout.replace("\r\n", "\n"), last_line(p.stderr)))
        tot += 1
        same = res[0] == res[1]
        good += same
        if VERBOSE or not same:
            print("  %-4s cli %s\n    py %r\n    rs %r" % ("ok" if same else "DIFF", args, res[0], res[1]), flush=True)
    print("rwsweep: %d/%d equal" % (good, tot), flush=True)
    return 0 if good == tot else 1


if __name__ == "__main__":
    sys.exit(main())
