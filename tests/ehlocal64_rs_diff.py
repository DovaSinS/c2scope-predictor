#!/usr/bin/env python3
"""Differential test: tools/ehlocal64.py against `c2scope ehlocal64` (stdout, exit code, the last stderr line, and
the v*.cpp files both write to work/ehlocal/<va>/ (read back after each side's run).

usage: python tests/ehlocal64_rs_diff.py [--quick] [--bin C2SCOPE] [-v]

Cases (Fallout4.exe): functions whose EH states destroy one frame local (found by scanning .pdata with
ehlocal64.frame_local), functions that are not that shape (rc 1, nothing written), --size, --laptop with variants
(laptop64 is absent: ModuleNotFoundError) and the error paths (no .pdata entry, a bad VA, no VA, no binary).

Intended deviations (agent H, item 4c), listed by VA in DEV_C and printed as `dev`: the destructor's lifted unit has
no header line before its signature, where Python's dtor_helper raises ValueError (rindex: substring not found); the
Rust side must give variants there (rc 0). Every other case must be identical."""
import os, random, subprocess, sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
sys.path.insert(0, os.path.join(HERE, "tools"))
EXE = os.path.join(F4WORK, "game", "Fallout4.exe")
os.environ["LIFT64_BINARY"] = EXE
import lift2il64 as L  # noqa: E402
import ehinfo64 as E  # noqa: E402
import ehlocal64 as H  # noqa: E402

RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
PY = [sys.executable, os.path.join(HERE, "tools", "ehlocal64.py")]
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
N = [0, 0]
NDEV = [0]
DEV_C = {0x142653090, 0x1426c0370, 0x1426bb2c0, 0x142b45a60, 0x1425d5bc0, 0x142651470, 0x1425dd700, 0x1425c0270,
         0x1426533f0, 0x1426bfbf0, 0x142596df0, 0x142595920, 0x1426cf9c0, 0x14264af60, 0x1414a3130, 0x14149a6d0}
ENV = dict(os.environ)
ENV.pop("C2_BUILD", None)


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


def case(name, args, env=None):
    res = []
    for cmd in (PY, [RS, "ehlocal64"]):
        r = subprocess.run(cmd + args, capture_output=True, text=True, env=env or ENV, cwd=HERE)
        files = ""
        n = sum(1 for ln in r.stdout.splitlines() if ln.startswith("v"))
        if n and args:
            d = os.path.join(HERE, "work", "ehlocal", args[0].lower().replace("0x", ""))
            files = "".join("--- v%d\n%s" % (k, open(os.path.join(d, "v%d.cpp" % k), "rb").read().decode().replace("\r\n", "\n"))
                            for k in range(n))
        res.append((r.stdout, r.returncode, last(r.stderr) if r.returncode else "", files))
    dev = None
    if len(args) == 1 and name == args[0] and int(args[0], 16) in DEV_C:
        n = res[1][0].count("\n")
        dev = "4c: the destructor's unit has no header line; Rust: %s" % ("%d variants" % n if n else "none (no lframe region)")
        same = res[0][2] == "ValueError: substring not found" and res[1][2] == "" and res[1][1] == (0 if n else 1)
    else:
        same = res[0] == res[1]
    report("%s (%d variants, rc %d%s)" % (name, res[0][0].count("\n"), res[0][1], ", " + res[0][2][:50] if res[0][2] else ""),
           same, "\n".join(map(str, res[0])), "\n".join(map(str, res[1])), dev)
    return res[0]


def main():
    # a fresh clone has no game image / order_test folder (they sit outside the repo): skip, don't fail
    for need in (EXE,):
        if not os.path.exists(need):
            print("skip: %s not found (outside the repo, not shipped with it)" % need)
            return 0
    img = L.Image()
    pd = E.pdata(img)
    vas = sorted(pd)
    random.Random(3).shuffle(vas)
    hits = []
    for va in vas:
        try:
            if H.frame_local(img, va):
                hits.append(va)
        except Exception:
            pass
        if len(hits) >= (6 if QUICK else 30):
            break
    print("frame-local functions")
    good = [va for va in hits if case("%x" % va, ["%x" % va])[1] == 0]
    print("  (%d of %d gave variants in Python; the rest: no lframe region, or ValueError from dtor_helper when the"
          " destructor's lifting has no header line before its signature, fixed in Rust: dev)" % (len(good), len(hits)))
    print("other shapes")
    for va in vas[:3 if QUICK else 10]:
        case("not frame-local %x" % va, ["%x" % va])
    print("options and errors")
    g = (good or hits)[0]
    case("--size", ["%x" % g, "--size", "%d" % (pd[g][0] - g - 4)])
    case("--laptop", ["%x" % g, "--laptop"])
    case("no .pdata entry", ["140001001"])
    case("bad va", ["xyz"])
    case("no va", [])
    env = dict(ENV)
    env.pop("LIFT64_BINARY", None)
    case("no binary", ["%x" % hits[0]], env=env)
    print("%d/%d cases agree (%d of them intended deviations)" % (N[1], N[0], NDEV[0]))
    return 0 if N[0] == N[1] else 1


if __name__ == "__main__":
    sys.exit(main())
