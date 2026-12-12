#!/usr/bin/env python3
"""Differential test: tools/tidy64.py against `c2scope tidy64` (every candidate of tidy(): `c2scope tidy64 _all FILE`,
the parity driver, against tidy64.tidy in-process; and the CLI itself: stdout, exit code, last stderr line).

usage: python tests/tidy64_rs_diff.py [--quick] [--bin C2SCOPE] [-v]

Inputs (Fallout4.exe): lift2il64 units of the golden functions and a random .pdata sample, every lift2il64 variant
of some (EH-wrapped bodies, frame objects, callsigs ...), ehlocal64 texts (inline ehdtor_ helpers, LFrame classes),
and broken inputs (no function, no body, a goto to a named label, an empty file, a missing file, no argument)."""
import os, random, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
sys.path.insert(0, os.path.join(HERE, "tools"))
EXE = os.path.join(F4WORK, "game", "Fallout4.exe")
os.environ["LIFT64_BINARY"] = EXE
os.environ.pop("C2_BUILD", None)
import lift2il64 as L  # noqa: E402
import ehlocal64 as H  # noqa: E402
import tidy64 as T  # noqa: E402

RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
N = [0, 0]
GOLDEN = [0x1416de9c0, 0x14175b2b0, 0x14175bc90, 0x141769c40, 0x1417dbb30, 0x1417e1560, 0x1418dbef0, 0x1418eef60,
          0x14193b2f0, 0x14198a4c0, 0x14121be80, 0x1407b8950, 0x14035c3f0]
EHLOCAL = [0x1425fb360, 0x142627990, 0x1425adc40, 0x141d347d0, 0x1426bb4b0]
TMP = tempfile.mkdtemp(prefix="tidy64rs_")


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


def py_all(text):
    try:
        return "".join("=== %r\n%s" % (o, t) for o, t in T.tidy(text)), ""
    except Exception as e:
        return "", ("%s: %s" % (type(e).__name__, e)) if str(e) else type(e).__name__


def text_case(name, text):
    p = os.path.join(TMP, "in.cpp")
    open(p, "w").write(text)
    py, pye = py_all(text)
    r = subprocess.run([RS, "tidy64", "_all", p], capture_output=True, text=True)
    rse = last(r.stderr) if r.returncode else ""
    report("%s (%d candidates%s)" % (name, py.count("\n=== ") + bool(py), ", " + pye[:60] if pye else ""),
           (py, pye) == (r.stdout, rse), py + pye, r.stdout + rse)


def cli_case(name, args):
    res = []
    for cmd in ([sys.executable, os.path.join(HERE, "tools", "tidy64.py")], [RS, "tidy64"]):
        r = subprocess.run(cmd + args, capture_output=True, text=True)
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
    idx = L.index(img)
    pool = sorted(v for v, f in idx.items() if 8 <= f["size"] <= 600)
    random.Random(64).shuffle(pool)
    sample = pool[:15 if QUICK else 150]
    print("units: golden + %d random" % len(sample))
    first = None
    for va in GOLDEN + sample:
        try:
            text = L.unit(img, va, idx[va]["size"])[0] + "\n"
        except Exception:
            continue
        first = first or text
        text_case("unit %x" % va, text)
    print("variants")
    for va in GOLDEN[:4 if QUICK else 13] + sample[:3 if QUICK else 30]:
        try:
            vs = L.variants(img, va, idx[va]["size"])
        except Exception:
            continue
        for k, (o, t) in enumerate(vs):
            text_case("variant %x #%d %s" % (va, k, ",".join(o)[:40]), t + "\n")
    print("ehlocal64 texts")
    for va in EHLOCAL[:2 if QUICK else 5]:
        for k, (o, t) in enumerate(H.variants(img, va, idx[va]["size"])):
            text_case("ehlocal %x v%d %s/%s" % (va, k, o.get("ehlocal"), o.get("qwords")), t + "\n")
    print("broken inputs")
    text_case("no function", "int x;\n")
    text_case("no body", "void FUN_140001000(void)\n")
    text_case("named goto", "void FUN_140001000(void)\n{\n    goto out;\nout:\n    return;\n}\n")
    text_case("frame object", "void FUN_140001000(void)\n{\n    int v1;\n    v1 = 0;\n    struct { int a; } x;\n}\n")
    text_case("lex error", "void FUN_140001000(void)\n{\n    x = 1 @ 2;\n}\n")
    text_case("trailing", "void FUN_140001000(void)\n{\n    x = (1) 2;\n}\n")
    text_case("empty", "")
    print("cli")
    p = os.path.join(TMP, "cli.cpp")
    open(p, "w").write(first)
    cli_case("unit", [p])
    q = os.path.join(TMP, "bad.cpp")
    open(q, "w").write("int x;\n")
    cli_case("refused", [q])
    cli_case("missing file", [os.path.join(TMP, "none.cpp")])
    cli_case("no argument", [])
    print("%d/%d cases agree" % (N[1], N[0]))
    return 0 if N[0] == N[1] else 1


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    sys.exit(rc)
