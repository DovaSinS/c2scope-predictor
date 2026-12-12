#!/usr/bin/env python3
"""Differential test: tools/lift2il64.py against `c2scope lift2il64` (stdout, exit code, the last stderr line, and the
files `check` / `bench` write under --work).

usage: python tests/lift2il64_rs_diff.py [--quick] [--bin C2SCOPE] [-v]

Cases (Fallout4.exe): il / unit / every variant (`c2scope lift2il64 _variants VA`, the parity driver for
lift2il64.variants; Python side in-process) on the golden functions of ../../../tmp/golden and a random .pdata sample;
0x14175b320, whose Python lifting has a goto to a label it never writes; check on a few (C2_CL64 as
x64check_rs_diff.py sets it); a small bench with --json (secs masked); the error paths (no binary, no size, --laptop,
a funclet, a bad command).

Intended deviations (agent H, item 4a): the Rust index reads a function with its chained .pdata parts
(UNW_FLAG_CHAININFO, cl's shrink-wrapped later parts), where lift2il64.index stops at the first part. The cases of
the functions in CHAINED and the cases in DEV are listed as `dev`: there the Rust output must differ from Python's
and equal Python's given those whole-function sizes (LIFT64_INDEX = whole_index()); every other case must be
identical."""
import json, os, random, re, shutil, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
sys.path.insert(0, os.path.join(HERE, "tools"))
EXE = os.path.join(F4WORK, "game", "Fallout4.exe")
os.environ["LIFT64_BINARY"] = EXE
os.environ.pop("C2_BUILD", None)
import lift2il64 as L  # noqa: E402

RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
PY = [sys.executable, os.path.join(HERE, "tools", "lift2il64.py")]
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
N = [0, 0]
ENV = dict(os.environ)
if not ENV.get("C2_CL64"):
    ENV["C2_CL64"] = '"%s" "%s"' % (os.path.join(F4WORK, ".venv", "Scripts", "python.exe"), os.path.join(F4WORK, "f4check", "msvc11.py"))
    ENV.setdefault("F4_MSVC_ROOT", os.path.join(F4WORK, "tools", "vs2012"))
GOLDEN = [0x1416de9c0, 0x14175b2b0, 0x14175bc90, 0x141769c40, 0x1417dbb30, 0x1417e1560, 0x1418dbef0, 0x1418eef60,
          0x14193b2f0, 0x14198a4c0]
BUG = 0x14175b320
DEV_A = "4a: whole function (chained .pdata parts)"
# the functions among the cases with chained .pdata parts (Python lifts their first part only)
CHAINED = {0x1416de9c0, 0x14175b2b0, 0x14175b320, 0x141769c40, 0x1418eef60, 0x14198a4c0, 0x14051cbe0, 0x1406c0af0,
           0x140f0e060, 0x140b9dbc0, 0x1404ec590, 0x140da5e20, 0x1419b7150, 0x1401c6b80, 0x1418bbc50}
# cases naming no such function whose output still changes: their samples or --vas lists hold one
DEV = {"bench sample 8 seed 5 --json": DEV_A + " (the sample is drawn from the whole-function index)",
       "bench sample 12 seed 2 --jobs 2": DEV_A + " (the sample is drawn from the whole-function index)",
       "bench --vas (a funclet: UNSUPPORTED)": DEV_A + " (14175b2b0, 1416de9c0)"}
SAME = {"no binary", "bad command"}                # name a CHAINED function but stop before reading .pdata
NDEV = [0]


def whole_index(img):
    """The index c2scope reads from .pdata (fix 4a, eh64::pdata_rows): a function's size runs over its chained parts
    (a row whose unwind info has UNW_FLAG_CHAININFO continues the function its unwind info names, when it starts
    where that function ends so far)."""
    pe, base = img.pe, img.base
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    raw = pe.get_data(dd.VirtualAddress, dd.Size) if dd.Size else b""
    rows = []
    for k in range(0, len(raw) - 11, 12):
        b, e, u = struct.unpack_from("<III", raw, k)
        if b:
            try:
                fl = pe.get_data(u, 1)[0] >> 3
            except Exception:
                fl = None
            rows.append([b, e, u, fl])
    owner = {}
    for r in sorted(rows, key=lambda r: r[0]):
        o = r
        if r[3] is not None and r[3] & 4:
            n = pe.get_data(r[2] + 2, 1)[0]
            p = owner.get(struct.unpack("<I", pe.get_data(r[2] + 4 + ((n + 1) & ~1) * 2, 4))[0])
            if p and p[1] == r[0]:
                p[1], o = r[1], p
        owner[r[0]] = o
    return {"functions": [{"address": "0x%x" % (base + b), "size": e - b} for b, e, u, fl in rows if fl is not None and not fl & 4]}


WHOLE = os.path.join(tempfile.gettempdir(), "lift64rs_whole_index.json")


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


def mask(s):
    return re.sub(r'"secs": [0-9.]+', '"secs": X', s.replace("\r\n", "\n"))


def tree(d):
    out = {}
    for root, _, fs in os.walk(d):
        for f in fs:
            p = os.path.join(root, f)
            out[os.path.relpath(p, d)] = open(p, "rb").read().replace(b"\r\n", b"\n")
    return out


def case(name, args, env=None, work=False, files=()):
    """Both tools on args; `WORK` in args becomes a fresh folder per side (compared after), `JSON` a file in it.
    A deviation (DEV, or a CHAINED function in args): Python runs twice, as is (must differ) and with the
    whole-function index (must equal)."""
    dev = DEV.get(name) or (DEV_A if name not in SAME and any(re.fullmatch(r"[0-9a-f]+", x) and int(x, 16) in CHAINED
                                                           for x in args) else None)
    env = env or ENV
    res = []
    runs = ([(PY, env), (PY, dict(env, LIFT64_INDEX=WHOLE))] if dev else [(PY, env)]) + [([RS, "lift2il64"], env)]
    for cmd, e in runs:
        w = tempfile.mkdtemp(prefix="lift64rs_")
        a = [x.replace("WORK", w).replace("JSON", os.path.join(w, "rows.json")) for x in args]
        r = subprocess.run(cmd + a, capture_output=True, text=True, env=e, cwd=HERE)
        got = (mask(r.stdout), r.returncode, last(r.stderr) if r.returncode else "",
               {k: mask(v.decode("utf-8", "replace")) for k, v in tree(w).items()} if work else None)
        shutil.rmtree(w, ignore_errors=True)
        res.append(got)
    if dev:
        stale = res[0] == res[2]
        res = res[1:]
        if stale:
            dev += "; STALE: Python as is gives the same"
    report("%s (%d lines, rc %d%s)" % (name, res[0][0].count("\n"), res[0][1], ", " + res[0][2][:50] if res[0][2] else ""),
           res[0] == res[1] and not (dev and stale), "%s\n%s\n%s" % res[0][:3], "%s\n%s\n%s" % res[1][:3], dev)
    return res[1]


def variants_case(va):
    img = L.Image()
    size = L.index(img)[va]["size"]
    if va in CHAINED:                               # Python given the whole function's size (4a)
        size = {int(f["address"], 16): f["size"] for f in json.load(open(WHOLE))["functions"]}[va]
    try:
        py = "".join("=== %r\n%s\n" % (o, t) for o, t in L.variants(img, va, size))
        pye = ""
    except Exception as e:
        py, pye = "", "%s: %s" % (type(e).__name__ if type(e).__module__ == "lift2il64" else
                                  type(e).__module__ + "." + type(e).__name__ if type(e).__name__ == "Unsupported" else
                                  type(e).__name__, e)
    r = subprocess.run([RS, "lift2il64", "_variants", "%x" % va], capture_output=True, text=True, env=ENV)
    rse = last(r.stderr) if r.returncode else ""
    report("_variants %x (%d variants)" % (va, py.count("\n=== ") + (1 if py else 0)), (py, pye) == (r.stdout, rse),
           py + pye, r.stdout + rse, DEV_A + " (Python given the whole size)" if va in CHAINED else None)


def main():
    # a fresh clone has no game image / order_test folder (they sit outside the repo): skip, don't fail
    for need in (EXE,):
        if not os.path.exists(need):
            print("skip: %s not found (outside the repo, not shipped with it)" % need)
            return 0
    img = L.Image()
    idx = L.index(img)
    json.dump(whole_index(img), open(WHOLE, "w"))
    pool = sorted(v for v, f in idx.items() if 8 <= f["size"] <= 600)
    random.Random(17).shuffle(pool)
    sample = pool[:6 if QUICK else 40]
    print("il / unit: golden + %d random" % len(sample))
    for va in GOLDEN + sample:
        case("il %x" % va, ["il", "%x" % va])
        case("unit %x" % va, ["unit", "%x" % va])
    print("0x%x: Python's goto to a label it never writes (first part only); Rust lifts the whole function" % BUG)
    out = case("unit %x" % BUG, ["unit", "%x" % BUG])[0]
    report("  fixed: every goto has its label", all(g + ":" in out for g in re.findall(r"goto (L[0-9a-f]+);", out)))
    print("variants")
    for va in GOLDEN[:4 if QUICK else 10] + sample[:4 if QUICK else 25]:
        variants_case(va)
    print("check (cl via C2_CL64)")
    for va in (0x1416de9c0, 0x14175bc90, 0x14121be80) + (() if QUICK else (0x1407b8950, 0x14035c3f0)):
        case("check %x" % va, ["check", "%x" % va, "--work", "WORK"], work=True)
    case("check --flags", ["check", "14175bc90", "--work", "WORK", "--flags", "/O1,/GS-;/O2,/GS-"], work=True)
    case("check --size", ["check", "14121be80", "--size", "50", "--work", "WORK"], work=True)
    print("bench")
    case("bench sample 8 seed 5 --json", ["bench", "--sample", "8", "--seed", "5", "--max-size", "100", "--work", "WORK",
                                         "--json", "JSON"], work=True)
    if not QUICK:
        case("bench sample 12 seed 2 --jobs 2", ["bench", "--sample", "12", "--seed", "2", "--min-size", "40",
                                                 "--max-size", "160", "--jobs", "2", "--work", "WORK"], work=True)
    vf = os.path.join(tempfile.gettempdir(), "lift64rs_vas.txt")
    open(vf, "w").write("14175b2b0\n14298e0c0 funclet\n\n1416de9c0\n")
    case("bench --vas (a funclet: UNSUPPORTED)", ["bench", "--vas", vf, "--work", "WORK"], work=True)
    print("errors")
    case("--laptop", ["bench", "--laptop", "--sample", "2", "--work", "WORK"])
    case("funclet (Unsupported)", ["il", "14298e0c0"])
    case("no size", ["unit", "140001001"])
    case("bad command", ["lift", "1416de9c0"])
    env = dict(ENV)
    env.pop("LIFT64_BINARY", None)
    case("no binary", ["il", "1416de9c0"], env=env)
    case("--binary", ["il", "1416de9c0", "--binary", EXE], env=env)
    print("%d/%d cases agree (%d of them intended deviations, checked against Python given whole-function sizes)"
          % (N[1], N[0], NDEV[0]))
    return 0 if N[0] == N[1] else 1


if __name__ == "__main__":
    sys.exit(main())
