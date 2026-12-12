#!/usr/bin/env python3
"""Differential test: tools/tidycheck64.py against `c2scope tidycheck64` (stdout with secs masked, exit code, last
stderr line, and every file written in the pack / out folders).

usage: python tests/tidycheck64_rs_diff.py [--quick] [--bin C2SCOPE] [-v]

Setup (Python's lift2il64, Fallout4.exe, C2_CL64 as x64check_rs_diff.py sets it): `lift2il64 check` packs for a few
functions and a small `lift2il64 bench --json` run. Cases: `one` on each pack (first matching candidate, or NO with
the last x64check result), --flags, a text tidy64 refuses, `bench` over the bench's matches (--jobs, --limit; the
reverse / greedy searches run for rungs without inline), and the error paths (no binary, bad command, missing args)."""
import os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
EXE = os.path.join(F4WORK, "game", "Fallout4.exe")
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
PY = [sys.executable, os.path.join(HERE, "tools", "tidycheck64.py")]
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
N = [0, 0]
ENV = dict(os.environ, LIFT64_BINARY=EXE)
ENV.pop("C2_BUILD", None)
if not ENV.get("C2_CL64"):
    ENV["C2_CL64"] = '"%s" "%s"' % (os.path.join(F4WORK, ".venv", "Scripts", "python.exe"), os.path.join(F4WORK, "f4check", "msvc11.py"))
    ENV.setdefault("F4_MSVC_ROOT", os.path.join(F4WORK, "tools", "vs2012"))
SETUP = tempfile.mkdtemp(prefix="tidycheckrs_setup_")


def report(name, same, a="", b=""):
    N[0] += 1
    N[1] += same
    print("  %-6s %s" % ("ok" if same else "DIFF", name[:110]), flush=True)
    if not same and VERBOSE:
        import difflib
        print("\n".join(list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=1))[:40]))


def last(s):
    s = s.strip()
    return s.split("\n")[-1] if s else ""


def mask(s, w):
    s = s.replace("\r\n", "\n")
    for x in (w, w.replace("\\", "/"), w.replace("\\", "\\\\")):
        s = s.replace(x, "WORK")
    s = re.sub(r"x64check[\w-]+", "x64checkTMP", s)     # x64check's temporary folder (named per process / per call)
    return re.sub(r'"secs": [0-9.]+', '"secs": X', s)


def tree(d):
    out = {}
    for root, _, fs in os.walk(d):
        for f in fs:
            p = os.path.join(root, f)
            out[os.path.relpath(p, d)] = open(p, "rb").read().replace(b"\r\n", b"\n").decode("utf-8", "replace")
    return out


def case(name, args, seed=None, env=None):
    """Both tools on args; `W` in args is a fresh folder per side holding a copy of `seed` (compared after)."""
    res = []
    for cmd in (PY, [RS, "tidycheck64"]):
        w = tempfile.mkdtemp(prefix="tidycheckrs_")
        if seed:
            shutil.copytree(seed, w, dirs_exist_ok=True)
        before = tree(w)
        a = [x.replace("W", w) if x.startswith("W") else x for x in args]
        r = subprocess.run(cmd + a, capture_output=True, text=True, env=env or ENV, cwd=HERE)
        files = {k: mask(v, w) for k, v in tree(w).items() if before.get(k) != v or k not in before}
        res.append((mask(r.stdout, w), r.returncode, mask(last(r.stderr), w) if r.returncode else "", files))
        shutil.rmtree(w, ignore_errors=True)
    same = res[0] == res[1]
    extra = "" if same or res[0][3] == res[1][3] else "\nfiles differ: " + " ".join(
        sorted(k for k in set(res[0][3]) | set(res[1][3]) if res[0][3].get(k) != res[1][3].get(k)))
    report("%s (%d lines, rc %d%s)" % (name, res[0][0].count("\n"), res[0][1], ", " + res[0][2][:50] if res[0][2] else ""),
           same, "%s\n%s\n%s" % res[0][:3], "%s\n%s\n%s" % res[1][:3] + extra)


def lift(args):
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "lift2il64.py")] + args, capture_output=True,
                       text=True, env=ENV, cwd=HERE)
    return r


def main():
    # a fresh clone has no game image / order_test folder (they sit outside the repo): skip, don't fail
    for need in (EXE,):
        if not os.path.exists(need):
            print("skip: %s not found (outside the repo, not shipped with it)" % need)
            return 0
    packs = os.path.join(SETUP, "packs")
    vas = ["14175bc90", "14121be80", "1407b8950", "1417e1560"] + ([] if QUICK else ["14035c3f0", "1418dbef0", "14193b2f0"])
    print("setup: lift2il64 check packs (%d), a small bench" % len(vas))
    for va in vas:
        lift(["check", va, "--work", packs])
    bench = os.path.join(SETUP, "bench")
    # seed 9 / 60..400 bytes: 106 matches, among them rungs without inline whose reverse search matches (block, reverse)
    lift(["bench", "--sample", "10" if QUICK else "300", "--seed", "5" if QUICK else "9", "--min-size", "8" if QUICK else "60",
          "--max-size", "120" if QUICK else "400", "--jobs", "8", "--work", bench, "--json", os.path.join(bench, "rows.json")])
    print("one")
    for va in vas:
        case("one %s" % va, ["one", "W/%s/lifted.cpp" % va, "W/%s" % va], seed=packs)
    case("one --flags", ["one", "W/%s/lifted.cpp" % vas[0], "W/%s" % vas[0], "--flags", "/O1,/GS-"], seed=packs)
    open(os.path.join(packs, "refused.cpp"), "w").write("int x;\n")
    case("one: tidy refuses", ["one", "W/refused.cpp", "W/%s" % vas[0]], seed=packs)
    print("bench")
    case("bench", ["bench", "W/rows.json", "W", "W/out", "--jobs", "8"], seed=bench)
    case("bench --limit 2", ["bench", "W/rows.json", "W", "W/out", "--limit", "2"], seed=bench)
    print("errors")
    env = dict(ENV)
    env.pop("LIFT64_BINARY", None)
    case("no binary", ["one", "W/%s/lifted.cpp" % vas[0], "W/%s" % vas[0]], seed=packs, env=env)
    case("--binary", ["one", "W/%s/lifted.cpp" % vas[1], "W/%s" % vas[1], "--binary", EXE], seed=packs, env=env)
    case("bad command", ["two", "a", "b"])
    case("missing args", ["one", "a"])
    case("missing file", ["one", "W/none.cpp", "W"])
    shutil.rmtree(SETUP, ignore_errors=True)
    print("%d/%d cases agree" % (N[1], N[0]))
    return 0 if N[0] == N[1] else 1


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        shutil.rmtree(SETUP, ignore_errors=True)
    sys.exit(rc)
