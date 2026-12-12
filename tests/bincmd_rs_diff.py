#!/usr/bin/env python3
"""Differential test: tools/disasm.py, xdata.py, pdbindex.py and msvc.py against `c2scope disasm|xdata|pdbindex|msvc`.

disasm: c2.dll (C2_BUILD=17.00: the table's index) by symbol, by VA, with a length. xdata: an x64 PE with .pdata (a
copy of a c2scope.exe; no game exe here): counts, --va fragments, --icf N (Python's random.sample(seed 7)), --band.
pdbindex: the error paths only (llvm-pdbutil is not installed here). msvc: cl compiles (ok and failing) and dumpbin.

usage: python tests/bincmd_rs_diff.py [-v]      (C2SCOPE_RS=path: the c2scope binary to test)
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
DATA = os.path.join(HERE, "tests", "data")
EXE = ".exe" if os.name == "nt" else ""
RS = os.environ.get("C2SCOPE_RS") or next((p for p in (os.path.join(TOOLS, "c2rs", t, "release", "c2scope" + EXE)
                                                       for t in ("target-a", "target")) if os.path.isfile(p)), "")
VERBOSE = "-v" in sys.argv


def run(cmd):
    env = dict(os.environ, C2_BUILD="17.00", PYTHONIOENCODING="utf-8")
    p = subprocess.run(cmd, capture_output=True, env=env, cwd=HERE)
    n = lambda b: b.decode("utf-8", "replace").replace("\r\n", "\n")
    return p.returncode, n(p.stdout), n(p.stderr)


def pdata_begins(path):
    import pefile
    pe = pefile.PE(path, fast_load=True)
    pd = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".pdata").get_data()
    return pe.OPTIONAL_HEADER.ImageBase, [struct.unpack_from("<I", pd, k)[0] for k in range(0, len(pd) - 11, 12)]


def main():
    if not RS:
        sys.exit("no c2scope binary")
    ok = bad = 0

    def check(name, good, why=""):
        nonlocal ok, bad
        ok, bad = ok + good, bad + (not good)
        if not good or VERBOSE:
            print("%s %s  %s" % ("ok  " if good else "DIFF", name, "" if good else why[:1500]))

    def same(name, tool, args, stderr=True, mask=()):
        p = run([sys.executable, os.path.join(TOOLS, tool + ".py")] + args)
        r = run([RS, tool] + args)
        if not stderr:
            p, r = p[:2], r[:2]
        for a, b in mask:
            p = tuple(x.replace(a, "<M>") if isinstance(x, str) else x for x in p)
            r = tuple(x.replace(b, "<M>") if isinstance(x, str) else x for x in r)
        check(name, p == r, "py %r\nrs %r" % (p, r))

    for args in (["c2", "@NColor@4"], ["c2", "@EncEmitFunc@4", "64"], ["c2", "10b14e1a", "0x40"], ["c2.dll", "@Globregs@4"],
                 ["c2", "nosuchsym"]):
        same("disasm " + " ".join(args), "disasm", args, stderr=args[1] == "nosuchsym")

    work = tempfile.mkdtemp(prefix="bincmd_rs_diff_")
    img = os.path.join(work, "x64img.exe")
    shutil.copy(os.path.join(TOOLS, "c2rs", "target", "release", "c2scope.exe") if os.path.isfile(
        os.path.join(TOOLS, "c2rs", "target", "release", "c2scope.exe")) else RS, img)
    base, begins = pdata_begins(img)
    va = base + begins[len(begins) // 2]
    for args in ([], ["--va", hex(va)], ["--va", hex(base + begins[0]), "--icf"], ["--icf", "500"],
                 ["--icf", "300", "--sample", "5"], ["--band", hex(base + 0x1000), "--icf", "100"],
                 ["--va", hex(va + 1)], ["--band", "0"]):
        same("xdata " + " ".join(args), "xdata", ["--image", img] + args)
    same("xdata missing image", "xdata", ["--image", os.path.join(work, "none.exe")])

    same("pdbindex no PDB", "pdbindex", [img, "--pdb", os.path.join(work, "none.pdb")], stderr=True)

    src = os.path.join(DATA, "icount17.cpp")
    badc = os.path.join(work, "bad.cpp")
    open(badc, "w").write("int f( { return }\n")
    for k, (name, args) in enumerate((("msvc cl ok", ["cl", "/nologo", "/c", "/O2", "/GS-"]),
                                      ("msvc --tool cl ok", ["--tool", "cl", "/nologo", "/c", "/O1"]))):
        same(name, "msvc", args + ["/Fo" + os.path.join(work, "a%d.obj" % k), src])
    same("msvc cl error", "msvc", ["cl", "/nologo", "/c", "/Fo" + os.path.join(work, "b.obj"), badc])
    same("msvc dumpbin", "msvc", ["dumpbin", "/nologo", "/symbols", os.path.join(work, "a0.obj")])

    # coff.parse_coff (a library: `c2scope trace coff` prints it as JSON), on cl objects with and without /Z7
    z7 = os.path.join(work, "z7.obj")
    run([sys.executable, os.path.join(TOOLS, "msvc.py"), "cl", "/nologo", "/c", "/O2", "/Z7", "/Fo" + z7,
         os.path.join(DATA, "absent17.cpp")])
    code = ("import sys, json, hashlib; sys.path.insert(0, %r); import coff; s, y, ix = coff.parse_coff(sys.argv[1], "
            "len(sys.argv) > 2); print(json.dumps([[dict(name=x['name'], data=hashlib.sha256(x['data']).hexdigest(), "
            "relocs=[list(r) for r in x['relocs']], code=x['code']) for x in s], [[k] + list(v) for k, v in y.items()], "
            "[[k, v] for k, v in sorted(ix.items())]]))" % TOOLS)
    for obj in (os.path.join(work, "a0.obj"), z7):
        for extra in ([], ["--sizes"]):
            p = run([sys.executable, "-c", code, obj] + extra)
            r = run([RS, "trace", "coff", obj] + extra)
            pj = json.loads(p[1]) if p[0] == 0 else p
            rj = json.loads(r[1]) if r[0] == 0 else r
            check("coff %s %s" % (os.path.basename(obj), " ".join(extra)), pj == rj and p[0] == 0,
                  "py %s\nrs %s" % (str(pj)[:500], str(rj)[:500]))
    print("bincmd_rs_diff: %d ok, %d differ" % (ok, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
