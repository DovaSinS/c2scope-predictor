#!/usr/bin/env python3
"""Differential test: tools/ehobj64.py against `c2scope ehobj64` (the CLI: stdout, exit code, last stderr line; and
every text of ctor_texts: `c2scope ehobj64 _all VA`, the parity driver, against ehobj64.ctor_texts in-process).

usage: python tests/ehobj64_rs_diff.py [--quick] [--bin C2SCOPE] [-v]

Inputs (Fallout4.exe): functions whose EH states each destroy one `this+off` member (ehinfo64 "home 0"), found by
scanning .pdata; functions of other shapes ("not constructor-shaped"); several VAs in one call; the error paths (no
.pdata entry, a bad VA, a funclet, no binary)."""
import os, random, subprocess, sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
sys.path.insert(0, os.path.join(HERE, "tools"))
EXE = os.path.join(F4WORK, "game", "Fallout4.exe")
os.environ["LIFT64_BINARY"] = EXE
os.environ.pop("C2_BUILD", None)
import lift2il64 as L  # noqa: E402
import ehinfo64 as E  # noqa: E402
import ehobj64 as O  # noqa: E402

RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
PY = [sys.executable, os.path.join(HERE, "tools", "ehobj64.py")]
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
N = [0, 0]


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


def exc(e):
    n = type(e).__name__
    if type(e).__module__ not in ("builtins", "__main__"):
        n = type(e).__module__ + "." + n
    return ("%s: %s" % (n, e)) if str(e) else n


def all_case(img, pd, va):
    try:
        py = "".join("=== %d\n%s\n" % (n, t) for n, t in enumerate(O.ctor_texts(img, va, pd[va][0] - va))) or \
            "0x%x: not constructor-shaped\n" % va
        pye = ""
    except Exception as e:
        py, pye = "", exc(e)
    r = subprocess.run([RS, "ehobj64", "_all", "%x" % va], capture_output=True, text=True)
    rse = last(r.stderr) if r.returncode else ""
    report("_all %x (%d texts%s)" % (va, py.count("=== "), ", " + pye[:60] if pye else ""), (py, pye) == (r.stdout, rse),
           py + pye, r.stdout + rse)


def cli_case(name, args, env=None):
    res = []
    for cmd in (PY, [RS, "ehobj64"]):
        r = subprocess.run(cmd + args, capture_output=True, text=True, env=env or dict(os.environ))
        res.append((r.stdout.replace("\r\n", "\n"), r.returncode, last(r.stderr) if r.returncode else ""))
    report("cli %s (rc %d%s)" % (name, res[0][1], ", " + res[0][2][:60] if res[0][2] else ""), res[0] == res[1],
           "%s\n%s\n%s" % res[0], "%s\n%s\n%s" % res[1])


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
            info = E.eh_info(img, va)
        except Exception:
            continue
        if info and not info["tries"] and info["states"] and all(
                s.get("cleanup") and len(s["cleanup"]["calls"]) == 1 and s["cleanup"]["calls"][0]["rcx"] and
                s["cleanup"]["calls"][0]["rcx"][:2] == ("home", 0) for s in info["states"]):
            hits.append(va)
        if len(hits) >= (8 if QUICK else 200):
            break
    print("constructor-shaped EH tables: %d" % len(hits))
    for va in hits:
        all_case(img, pd, va)
    print("other shapes")
    for va in vas[:3 if QUICK else 10]:
        all_case(img, pd, va)
    print("cli")
    for va in hits[:3 if QUICK else 10]:
        cli_case("%x" % va, ["%x" % va])
    cli_case("several", ["%x" % v for v in hits[:3] + vas[:2]])
    cli_case("no .pdata entry", ["140001001"])
    cli_case("bad va", ["xyz"])
    cli_case("funclet", ["14298e0c0"])
    cli_case("none", [])
    env = dict(os.environ)
    env.pop("LIFT64_BINARY", None)
    cli_case("no binary", ["%x" % hits[0]], env=env)
    print("%d/%d cases agree" % (N[1], N[0]))
    return 0 if N[0] == N[1] else 1


if __name__ == "__main__":
    sys.exit(main())
