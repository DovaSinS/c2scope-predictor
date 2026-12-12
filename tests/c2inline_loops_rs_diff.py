#!/usr/bin/env python3
"""Differential test: the command lines of tools/c2inline.py and tools/c2loops.py (`c2trace.py loopheads`) against
`c2scope c2inline` and `c2scope c2trace loopheads` (crates/trace/src/c2inline.rs, crates/sweep/src/c2loops.rs).

Both tools trace x86 compiles (c2inline: cl 13.10; loopheads: 13.10 / 14.00 / 15.00), which this machine cannot run:
those paths are not ported (the Rust side stops with "not ported: x86 path"). What is compared: -h, the argparse
errors, and the stop on a build without the tool's sites (17.00 x64, and c2inline on 14.00 / 15.00); loopheads
--search also makes its (empty) variants directory first. stdout, exit code and stderr's last line must be equal.

usage: python tests/c2inline_loops_rs_diff.py [--bin C2SCOPE] [-v]"""
import os, shutil, subprocess, sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
VERBOSE = "-v" in sys.argv
SRC = os.path.join(HERE, "tests", "data", "loopheads.cpp")
OK = [0, 0]


def last(s):
    s = s.replace("\r\n", "\n").strip()
    return s.splitlines()[-1] if s else ""


def run(name, py, rs, args, build=None, check_dir=None):
    res = []
    for cmd in (py, rs):
        env = dict(os.environ)
        env.pop("C2_BUILD", None)
        if build:
            env["C2_BUILD"] = build
        if check_dir:
            shutil.rmtree(check_dir, ignore_errors=True)
        p = subprocess.run(cmd + args, capture_output=True, text=True, cwd=HERE, env=env, errors="replace")
        got = [p.returncode, p.stdout.replace("\r\n", "\n"), last(p.stderr)]
        if check_dir:
            got.append(os.path.isdir(check_dir) and os.listdir(check_dir))
        res.append(got)
    ok = res[0] == res[1]
    OK[0 if ok else 1] += 1
    print("%s %s" % ("ok  " if ok else "DIFF", name))
    if not ok or VERBOSE:
        for x, y in zip(*res):
            if x != y:
                print("   py %r\n   rs %r" % (str(x)[:800], str(y)[:800]))


def main():
    pi, ri = [sys.executable, os.path.join(TOOLS, "c2inline.py")], [RS, "c2inline"]
    for name, args, b in [
        ("c2inline no args", [], None),
        ("c2inline -h", ["-h"], None),
        ("c2inline --c2 is unknown", ["--c2", "13.10", SRC], None),
        ("c2inline unknown option", [SRC, "--nope", "--func", "f"], None),
        ("c2inline two sources", [SRC, SRC], None),
        ("c2inline --func without value", [SRC, "--func"], None),
        ("c2inline 14.00", [SRC, "--func", "f", "--order", "--", "/TP"], None),
        ("c2inline 17.00", [SRC, "--with=a.cpp", "--export", "x"], "17.00"),
        ("c2inline 15.00", [SRC], "15.00"),
    ]:
        run(name, pi, ri, args, b)
    pl, rl = [sys.executable, os.path.join(TOOLS, "c2trace.py"), "loopheads"], [RS, "c2trace", "loopheads"]
    kd = os.path.join(HERE, "work", "keep", "lh_rs_diff")
    for name, args, b, d in [
        ("loopheads -h", ["-h"], None, None),
        ("loopheads no src", ["--func", "f"], None, None),
        ("loopheads --line x", [SRC, "--line", "x"], None, None),
        ("loopheads --jobs=1.5", [SRC, "--jobs=1.5"], None, None),
        ("loopheads unknown", [SRC, "--nope", "extra"], None, None),
        ("loopheads --label without value", [SRC, "--label"], None, None),
        ("loopheads 17.00", ["--c2", "17.00", SRC, "--func", "f", "--orig", "x.s"], None, None),
        ("loopheads 17.00 C2_BUILD --all", [SRC, "--all", "--keep", kd], "17.00", None),
        ("loopheads 17.00 --search --keep", [SRC, "--func", "f", "--search", "--keep", kd, "--", "/TP"], "17.00", kd),
    ]:
        run(name, pl, rl, args, b, d)
    shutil.rmtree(kd, ignore_errors=True)
    print("c2inline + loopheads CLI: %d/%d equal" % (OK[0], OK[0] + OK[1]))
    return 1 if OK[1] else 0


if __name__ == "__main__":
    sys.exit(main())
