#!/usr/bin/env python3
"""Differential test: tools/helpersweep.py against `c2scope helpersweep` (crates/sweep/src/helpersweep.rs).

The front on every tests/data C++ file: for up to --per functions of each (the definitions helpersweep.functions
finds, as `name`, `Class::name` and the decorated forms it reads), the line "N helpers used by the target, M rewrite
sites" (Python in-process: the same steps as main; Rust as a process), with and without --include-target, or the
"definition .. not found" exit. Then whole runs as processes: the default build (no traced 14.00 / 15.00 / 13.10
toolchain installed here: the baseline's FileNotFoundError), --want spellings, and the CLI errors; stdout, exit
code and stderr (a traceback by its last line) must be equal. The x64 path (rwsweep.sweep_x64, crates/judge) runs real cl 17.00 traced compiles (--no-x64 skips them).

usage: python tests/helpersweep_rs_diff.py [--bin C2SCOPE] [--per N] [--no-x64] [-v]"""
import contextlib, io, os, re, subprocess, sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
sys.path.insert(0, TOOLS)
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
PER = int(sys.argv[sys.argv.index("--per") + 1]) if "--per" in sys.argv else 3
VERBOSE = "-v" in sys.argv
F4WORK = os.environ.get("F4_WORK") or os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # game\, f4check\, claims\ live here
if not os.environ.get("C2_CL64") and not os.path.exists(os.path.join(F4WORK, "f4check", "msvc11.py")):
    print("skip: the x64 compile cases (set C2_CL64, or F4_WORK to the folder holding f4check/msvc11.py)")
    sys.argv += ["--no-x64"]


def norm(s):
    s = s.replace("\r\n", "\n")
    k = s.find("Traceback (most recent call last):")
    if k < 0:
        return s
    last = [l for l in s[k:].split("\n") if l.strip()][-1]
    return s[:k] + "Traceback (most recent call last):\n" + last


def front(H, c2trace, tu, func, include):
    """main's steps up to the sites line: the line, or ('exit', message)"""
    text = open(tu).read()
    hdr_dir = os.path.dirname(os.path.abspath(tu))
    text = re.sub(r'#include "([^"/][^"]*)"', lambda m: '#include "%s"' % os.path.join(hdr_dir, m.group(1))
                  if os.path.exists(os.path.join(hdr_dir, m.group(1))) else m.group(0), text)
    func = c2trace.func_decl(func)
    fns = H.functions(text)
    try:
        target = H.body_of(text, func)
    except SystemExit as e:
        return ("exit", str(e))
    helpers = H.used_helpers(text, target, fns)
    sites = []
    for fn in helpers + ([target] if include else []):
        for s in H.sites_in(text, fn):
            sites.append((fn[0],) + s)
    sites = sorted(set(sites), key=lambda x: x[1])
    return "%d helpers used by the target, %d rewrite sites" % (len(helpers), len(sites))


def main():
    env = dict(os.environ)
    env.pop("C2_BUILD", None)
    with contextlib.redirect_stderr(io.StringIO()):
        import helpersweep as H
        import c2trace
    tus = []
    for d, _, fs in os.walk(os.path.join(HERE, "tests", "data")):
        tus += [os.path.join(d, f) for f in sorted(fs) if f.endswith(".cpp")]
    n = ok = 0
    cases = []
    for tu in sorted(tus):
        try:
            fns = H.functions(open(tu).read())
        except Exception:
            continue
        names = []
        for fn in fns:
            m = re.search(r"(\w+)\s*::\s*$", open(tu).read()[max(0, fn[4] - 60):fn[4] + len(fn[0]) + 2].split(fn[0])[0])
            names.append(("%s::%s" % (m.group(1), fn[0])) if m else fn[0])
        for nm in names[:PER] + ["no_such_function"]:
            for inc in (False, True):
                cases.append((tu, nm, inc))
    for tu, nm, inc in cases:
        want = front(H, c2trace, tu, nm, inc)
        args = [tu, "--func", nm, "--want", "a>b"] + (["--include-target"] if inc else [])
        p = subprocess.run([RS, "helpersweep"] + args, capture_output=True, text=True, env=env, errors="replace")
        got = ("exit", p.stderr.strip()) if p.returncode == 1 and not p.stdout else p.stdout.replace("\r\n", "\n").split("\n")[0]
        n += 1
        same = got == want
        ok += same
        if VERBOSE or not same:
            print("  %-4s front %s %s%s: py %r rs %r" % ("ok" if same else "DIFF", os.path.relpath(tu, HERE), nm,
                                                      " +target" if inc else "", want, got), flush=True)
    print("front: %d/%d equal (%d files)" % (ok, n, len(tus)), flush=True)
    m = mo = 0
    ehs = os.path.join(HERE, "tests", "data", "eh_helpers.cpp")
    for args in ([ehs, "--func", "f", "--want", "a>b"], [ehs, "--func", "f", "--want", "a>b", "--c2", "15.00"],
                 [ehs, "--func", "f", "--want", "a>b", "--c2", "13.10", "--jobs", "0"],
                 [ehs, "--func", "nosuch", "--want", "a>b"], [ehs, "--func", "f", "--want", "ab"],
                 [ehs, "--func", "f", "--want", "a>b>c"], ["missing.cpp", "--func", "f", "--want", "a>b"],
                 [], ["-h"], [ehs], [ehs, "--func", "f"], [ehs, "--func", "f", "--want", "a>b", "--pass", "x"],
                 [ehs, "--func", "f", "--want", "a>b", "--bogus"]):
        res = []
        for cmd in ([sys.executable, os.path.join(TOOLS, "helpersweep.py")], [RS, "helpersweep"]):
            p = subprocess.run(cmd + args, capture_output=True, text=True, cwd=HERE, env=env, errors="replace")
            res.append((p.returncode, p.stdout.replace("\r\n", "\n"), norm(p.stderr)))
        m += 1
        same = res[0] == res[1]
        mo += same
        if VERBOSE or not same:
            print("  %-4s run %s" % ("ok" if same else "DIFF", " ".join(args)[-140:]), flush=True)
            if not same:
                for i, k in enumerate(("exit", "stdout", "stderr")):
                    if res[0][i] != res[1][i]:
                        print("    %s:\n      py %r\n      rs %r" % (k, str(res[0][i])[-600:], str(res[1][i])[-600:]))
    print("runs: %d/%d equal" % (mo, m))
    # the cl 17.00 x64 path (rwsweep.sweep_x64, crates/judge through the X64 hook): real traced compiles (agent O)
    if "--no-x64" not in sys.argv:
        x = dict(env, PYTHONUTF8="1")
        if not x.get("C2_CL64"):
            x["C2_CL64"] = '"%s" "%s"' % (os.path.join(F4WORK, ".venv", "Scripts", "python.exe"), os.path.join(F4WORK, "f4check", "msvc11.py"))
            x.setdefault("F4_MSVC_ROOT", os.path.join(F4WORK, "tools", "vs2012"))
        lev = os.path.join(HERE, "tests", "data", "ncol_levers", "levers.cpp")
        for args in ([lev, "--func", "hsw", "--want", "s>n", "--want-regs", "n=rbx"],
                     [lev, "--func", "hsw", "--want", "n>s", "--include-target", "--max-combo", "2", "--verify", "2"],
                     [ehs, "--func", "f", "--want", "a>b"]):
            args = args + ["--c2", "17.00", "--", "/O2"]
            res = []
            for cmd in ([sys.executable, os.path.join(TOOLS, "helpersweep.py")], [RS, "helpersweep"]):
                p = subprocess.run(cmd + args, capture_output=True, text=True, cwd=HERE, env=x, errors="replace")
                res.append((p.returncode, p.stdout.replace("\r\n", "\n"), norm(p.stderr)))
            m += 1
            same = res[0] == res[1]
            mo += same
            print("  %-4s x64 %s (%d lines)" % ("ok" if same else "DIFF", " ".join(args[1:])[-140:], res[0][1].count("\n")), flush=True)
            if VERBOSE or not same:
                for i, k in enumerate(("exit", "stdout", "stderr")):
                    if res[0][i] != res[1][i] or VERBOSE:
                        print("    %s:\n      py %r\n      rs %r" % (k, str(res[0][i])[-900:], str(res[1][i])[-900:]))
        print("x64 runs included: %d/%d equal so far" % (mo, m))
    print("helpersweep parity: %d/%d" % (ok + mo, n + m))
    return 0 if ok + mo == n + m else 1


if __name__ == "__main__":
    sys.exit(main())
