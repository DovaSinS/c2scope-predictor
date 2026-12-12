#!/usr/bin/env python3
"""Differential test: tools/regfix64.py against `c2scope regfix64` (stdout, exit code, the last stderr line, and the
files written under --work; the work folder's path masked as WORK).

usage: python tests/regfix64_rs_diff.py [--quick] [--bin C2SCOPE] [-v]

Cases (Fallout4.exe, C2_CL64 as x64check_rs_diff.py sets it; c2ncol / realize / c2trace run through `uv` on both
sides): already matching, c2ncol giving nothing (a lift that does not build; a c2ncol crash), registers to move
(realize), nothing to move (the frame report), --src with --flags, --size, and the error paths (no size, --laptop on
both routes, a funclet, a bad VA, no VA).

Intended deviations (agent H, item 4), listed by name in DEV and printed as `dev`: 4a, the Rust index reads a function
with its chained .pdata parts (Python's stops at the first part), checked against Python given those whole-function
sizes (LIFT64_INDEX = lift2il64_rs_diff.whole_index()); 4d, c2ncol runs as `c2scope c2ncol` (its crash message is the
port's, not a Python traceback). A listed case must differ from Python as is; every other case must be identical."""
import json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
EXE = os.path.join(F4WORK, "game", "Fallout4.exe")
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
PY = [sys.executable, os.path.join(HERE, "tools", "regfix64.py")]
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
N = [0, 0]
NDEV = [0]
WHOLE = os.path.join(tempfile.gettempdir(), "regfix64rs_whole_index.json")
# name -> (why, compare with Python given whole-function sizes)
DEV = {"does not build -> c2ncol nothing 1416de9c0": ("4a: whole function, it builds now; c2ncol and the frame report run", True),
       "c2ncol crash 1418eef60": ("4a: whole function (8 of 428 bytes before)", True),
       "--src (flag_sets)": ("4d: c2ncol's crash message is c2scope c2ncol's", False)}
ENV = dict(os.environ, LIFT64_BINARY=EXE)
ENV.pop("C2_BUILD", None)
if not ENV.get("C2_CL64"):
    ENV["C2_CL64"] = '"%s" "%s"' % (os.path.join(F4WORK, ".venv", "Scripts", "python.exe"), os.path.join(F4WORK, "f4check", "msvc11.py"))
    ENV.setdefault("F4_MSVC_ROOT", os.path.join(F4WORK, "tools", "vs2012"))


def report(name, same, a="", b="", dev=None):
    N[0] += 1
    N[1] += same
    NDEV[0] += bool(same and dev)
    print("  %-6s %s" % (("dev" if dev else "ok") if same else "DIFF", name[:110] + ("  [%s]" % dev if dev else "")),
          flush=True)
    if not same and VERBOSE:
        import difflib
        print("\n".join(list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=1))[:40]))


def last(s):
    s = s.strip()
    return s.split("\n")[-1] if s else ""


def mask(s, w):
    s = s.replace("\r\n", "\n")
    for x in (w, w.replace("\\", "/"), w.replace("/", "\\")):
        s = s.replace(x, "WORK")
    return re.sub(r"\b\d+(\.\d+)?s\b", "Ns", s)        # realize's timings


def tree(d):
    out = {}
    for root, _, fs in os.walk(d):
        for f in fs:
            p = os.path.join(root, f)
            out[os.path.relpath(p, d)] = open(p, "rb").read().replace(b"\r\n", b"\n")
    return out


def case(name, args, env=None, work=True):
    """Both tools on args with --work a fresh folder per side (compared after, its files' paths masked)."""
    dev, whole = DEV.get(name, (None, False))
    env = env or ENV
    res = []
    runs = [(PY, env)] + ([(PY, dict(env, LIFT64_INDEX=WHOLE))] if whole else []) + [([RS, "regfix64"], env)]
    for cmd, e in runs:
        w = tempfile.mkdtemp(prefix="regfix64rs_")
        r = subprocess.run(cmd + args + ["--work", w], capture_output=True, text=True, env=e, cwd=HERE)
        got = (mask(r.stdout, w), r.returncode, mask(last(r.stderr), w) if r.returncode else "",
               {k: mask(v.decode("utf-8", "replace"), w) for k, v in tree(w).items()} if work else None)
        shutil.rmtree(w, ignore_errors=True)
        res.append(got)
    stale = bool(dev) and res[0] == res[-1]
    if whole:
        res = res[1:]
    same = (res[0] == res[1]) if whole or not dev else not stale
    if stale:
        dev += "; STALE: Python as is gives the same"
    detail = ""
    if not same and res[0][3] != res[1][3]:
        detail = "files: " + " ".join(sorted(k for k in set(res[0][3]) | set(res[1][3]) if res[0][3].get(k) != res[1][3].get(k)))[:300]
    report("%s (%d lines, rc %d%s)" % (name, res[0][0].count("\n"), res[0][1], ", " + res[0][2][:50] if res[0][2] else ""),
           same, "%s\n%s\n%s" % res[0][:3], "%s\n%s\n%s\n%s" % (res[1][:3] + (detail,)), dev)


def main():
    # a fresh clone has no game image / order_test folder (they sit outside the repo): skip, don't fail
    for need in (EXE,):
        if not os.path.exists(need):
            print("skip: %s not found (outside the repo, not shipped with it)" % need)
            return 0
    sys.path.insert(0, os.path.join(HERE, "tests"))
    from lift2il64_rs_diff import whole_index, L
    json.dump(whole_index(L.Image()), open(WHOLE, "w"))
    print("routes")
    case("already matches 14121be80", ["14121be80"])
    case("does not build -> c2ncol nothing 1416de9c0", ["1416de9c0"])
    case("realize (a1 rbx->rsi) 14175bc90", ["14175bc90"])
    case("frame report 1417dbb30", ["1417dbb30"])
    if not QUICK:
        case("already matches 14035c3f0", ["14035c3f0"])
        case("c2ncol crash 1418eef60", ["1418eef60"])
        case("realize (two moves) 14193b2f0", ["14193b2f0"])
        case("frame report, no packing 1407b8950", ["1407b8950"])
        case("frame report 1418dbef0", ["1418dbef0"])
        case("--max-compiles 3", ["14193b2f0", "--max-compiles", "3"])
    print("options")
    src = os.path.join(tempfile.gettempdir(), "regfix64rs_src.cpp")
    open(src, "w").write(subprocess.run([sys.executable, os.path.join(HERE, "tools", "lift2il64.py"), "unit", "1407b8950"],
                                        capture_output=True, text=True, env=ENV).stdout)
    case("--src --flags", ["1407b8950", "--src", src, "--flags", "/O2,/GS-"])
    case("--src (flag_sets)", ["14121be80", "--src", src])
    case("--size", ["14121be80", "--size", "50"])
    case("--binary", ["14121be80", "--binary", EXE], env={k: v for k, v in ENV.items() if k != "LIFT64_BINARY"})
    print("errors")
    case("no size", ["140001001"])
    case("--laptop (lift route)", ["14121be80", "--laptop"])
    case("--laptop --src", ["14121be80", "--laptop", "--src", src])
    case("funclet (Unsupported)", ["14298e0c0"])
    case("bad va", ["xyz"])
    case("no va", [], work=False)
    case("--src missing", ["14121be80", "--src", os.path.join(tempfile.gettempdir(), "regfix64rs_none.cpp")])
    case("no binary", ["14121be80"], env={k: v for k, v in ENV.items() if k != "LIFT64_BINARY"})
    print("%d/%d cases agree (%d of them intended deviations)" % (N[1], N[0], NDEV[0]))
    return 0 if N[0] == N[1] else 1


if __name__ == "__main__":
    sys.exit(main())
