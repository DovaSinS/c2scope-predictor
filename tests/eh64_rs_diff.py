#!/usr/bin/env python3
"""Differential test: tools/ehinfo64.py and tools/frameinfo64.py against `c2scope ehinfo64 | frameinfo64`
(tools/c2rs/crates/eh64) on a real x64 executable: the EH functions of an eh_functions.json list and a sample of the
.pdata functions, in chunks of 40 VAs (ehinfo64 with and without LIFT64_SYMBOLS; frameinfo64 with .pdata sizes and
with an --index file); stdout, stderr and exit code must be equal. A Python traceback counts as agreement when the
Rust side also fails with the same stdout.

Intended deviation (agent H, item 4a), printed as `dev`: eh64 reads a function with its chained .pdata parts (Python's
index and ehinfo64.pdata stop at the first part), so every frameinfo64 case (the function's size, and the callee
bodies returns_arg reads) is checked against Python given those whole functions (WHOLE_PY: LIFT64_INDEX and
ehinfo64.pdata from lift2il64_rs_diff.whole_index()) and must differ from Python as is.

usage: uv run python tests/eh64_rs_diff.py --binary EXE [--eh EH_FUNCTIONS.json] [--symbols SYMS.json]
                                           [--index INDEX.json] [--n N] [-v]      (C2SCOPE_RS=PATH: another binary)"""
import difflib, json, os, random, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RS = os.path.abspath(os.environ["C2SCOPE_RS"]) if os.environ.get("C2SCOPE_RS") else \
    os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")


DEV_A = "4a: whole functions (chained .pdata parts)"
WHOLE = os.path.join(tempfile.gettempdir(), "eh64rs_whole_index.json")
# frameinfo64.py with ehinfo64.pdata's ends taken from the whole-function index: argv TOOLS INDEX SCRIPT ARGS..
WHOLE_PY = r"""
import json, runpy, sys
sys.path.insert(0, sys.argv.pop(1))
import ehinfo64 as E
whole = {int(f["address"], 16): f["size"] for f in json.load(open(sys.argv.pop(1)))["functions"]}
first, got = E.pdata, {}
def pdata(img):
    if not got:
        got.update({b: (b + whole[b] if b in whole else e, u) for b, (e, u) in first(img).items()})
    return got
E.pdata = pdata
sys.argv.pop(0)
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def opt(k, d=None):
    return sys.argv[sys.argv.index(k) + 1] if k in sys.argv else d


def pdata_vas(path):
    import pefile
    pe = pefile.PE(path, fast_load=True)
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    raw = pe.get_data(d.VirtualAddress, d.Size)
    out = []
    for k in range(0, len(raw) - 11, 12):
        b, e, u = struct.unpack_from("<III", raw, k)
        if b and not pe.get_data(u, 1)[0] >> 3 & 4:          # primaries only (frameinfo64 needs a size)
            out.append(pe.OPTIONAL_HEADER.ImageBase + b)
    return out


def main():
    exe = opt("--binary") or sys.exit(__doc__)
    n = int(opt("--n", "400"))
    rnd = random.Random(1)
    eh = json.load(open(opt("--eh")))["functions"] if opt("--eh") else []
    allv = pdata_vas(exe)
    eh = rnd.sample(eh, min(n, len(eh)))
    some = ["0x%x" % v for v in rnd.sample(allv, min(n, len(allv)))]
    cases = []
    for k in range(0, len(eh), 40):
        cases.append(("ehinfo64", eh[k:k + 40], {}))
        if opt("--symbols"):
            cases.append(("ehinfo64", eh[k:k + 40], {"LIFT64_SYMBOLS": opt("--symbols")}))
    for k in range(0, len(some), 40):
        cases.append(("ehinfo64", some[k:k + 40], {}))
        cases.append(("frameinfo64", some[k:k + 40], {}))
        if k < 80 and eh:
            cases.append(("frameinfo64", eh[k:k + 40], {}))
        if opt("--index") and k < 120:
            cases.append(("frameinfo64", ["--index", opt("--index")] + some[k:k + 40], {}))
    cases.append(("ehinfo64", ["0x1"], {}))
    sys.path.insert(0, os.path.join(HERE, "tests"))
    from lift2il64_rs_diff import whole_index, L
    json.dump(whole_index(L.Image(exe)), open(WHOLE, "w"))
    ok = ndev = 0
    for tool, args, extra in cases:
        env = dict(os.environ, LIFT64_BINARY=exe, **extra)
        env.pop("LIFT64_INDEX", None)
        if not extra:
            env.pop("LIFT64_SYMBOLS", None)
        py = subprocess.run([sys.executable, os.path.join(HERE, "tools", tool + ".py")] + args, capture_output=True,
                            text=True, env=env)
        rs = subprocess.run([RS, tool] + args, capture_output=True, text=True, env=env)
        dev = DEV_A if tool == "frameinfo64" else None
        if dev:
            stale = (py.stdout, py.stderr, py.returncode) == (rs.stdout, rs.stderr, rs.returncode)
            py = subprocess.run([sys.executable, "-c", WHOLE_PY, os.path.join(HERE, "tools"), WHOLE,
                                 os.path.join(HERE, "tools", tool + ".py")] + args, capture_output=True, text=True,
                                env=dict(env, LIFT64_INDEX=WHOLE))
            if stale:
                dev += "; STALE: Python as is gives the same"
        if "Traceback" in py.stderr:
            same = py.stdout == rs.stdout and rs.returncode != 0
        else:
            same = (py.stdout, py.stderr, py.returncode) == (rs.stdout, rs.stderr, rs.returncode)
        same = same and not (dev and stale)
        ok += same
        ndev += bool(same and dev)
        print("  %-4s %s %s%s%s" % (("dev" if dev else "ok") if same else "DIFF", tool, " ".join(args[:3]),
                                    " (symbols)" if extra else "", "  [%s]" % dev if dev else ""))
        if not same and "-v" in sys.argv:
            for a, b in ((py.stdout, rs.stdout), (py.stderr, rs.stderr)):
                for ln in list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=1))[:20]:
                    print("      " + ln)
    print("%d/%d cases agree (%d of them intended deviations)" % (ok, len(cases), ndev))
    return 0 if ok == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
