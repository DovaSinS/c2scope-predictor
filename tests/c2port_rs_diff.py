#!/usr/bin/env python3
"""Differential test: tools/c2port.py (Python) against `c2scope c2port` (tools/c2rs/crates/il2c/src/c2port.rs).

usage: python tests/c2port_rs_diff.py [--bin C2SCOPE] [--quick] [-v]

Real inputs: the staged c2.dll builds (work/toolchain 17.00 x86_amd64 with its PDB in work/pdb, VS2012 x86 and VS2010
x86 under tools/vs2012 / tools/vs2010).
  names   llvm-pdbutil is not installed here: a stand-in .bat prints a publics dump (llvm-pdbutil's S_PUB32 layout)
          made from work/index/17.00.61030-x64/c2.dll.csv; the PDB itself is read for real (MSF directory, DBI
          stream, section headers, OMAP). Also: no pdbutil at all, a file that is no PDB.
  match   the 17.00 c2.dll with those names against each target c2.dll (--quick: the VS2012 one only)
  table   each match.csv into a copy of tools/c2builds/17.00.61030-x64.json, with --index
  usage   wrong argument counts (the docstring, exit 1)
Compared: stdout, exit code, the stderr lines, every written file byte for byte (temp paths masked)."""
import csv, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope.exe"))
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
REF = os.path.join(HERE, "work", "toolchain", "c2-17.00.61030-x64", "VC", "Bin", "c2.dll")
PDB = os.path.join(HERE, "work", "pdb", "17.00.61030-x64", "c2.x86_amd64.pdb")
INDEX = os.path.join(HERE, "work", "index", "17.00.61030-x64", "c2.dll.csv")
TARGETS = [os.path.join(HERE, "work", "toolchain", "c2-17.00.61030-x64-trace", "VC", "Bin", "c2.dll"),
           os.path.join(F4WORK, "tools", "vs2012", "Program Files", "Microsoft Visual Studio 11.0", "VC", "bin", "c2.dll"),
           os.path.join(F4WORK, "tools", "vs2010", "Program Files", "Microsoft Visual Studio 10.0", "VC", "bin", "c2.dll")]
if QUICK:
    TARGETS = TARGETS[:2]
TABLE = os.path.join(TOOLS, "c2builds", "17.00.61030-x64.json")


def fake_pdbutil(tmp):
    """A .bat that prints S_PUB32 records for the index's symbols (section:offset from the image's sections)."""
    import pefile
    pe = pefile.PE(REF, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    secs = [(s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData)) for s in pe.sections]
    out = []
    for k, r in enumerate(csv.DictReader(open(INDEX))):
        rva = int(r["va"], 16) - base
        sec = next((i + 1 for i, (a, n) in enumerate(secs) if a <= rva < a + n), 0)
        if k % 97 == 3:
            sec = 99                                         # outside the section table: skipped
        flags = "function" if r["flags"] == "function" else "none"
        out.append("  %6d | S_PUB32 [size = %d] `%s`\n           flags = %s, addr = %04d:%d\n"
                   % (k * 20, 12 + len(r["symbol"]), r["symbol"], flags, sec, rva - secs[sec - 1][0] if 0 < sec <= len(secs) else rva))
    txt = os.path.join(tmp, "publics.txt")
    open(txt, "w").write("                       Public Symbols\n============================================================\n"
                         + "".join(out))
    bat = os.path.join(tmp, "llvm-pdbutil.bat")
    open(bat, "w").write('@type "%s"\n' % txt)
    return bat


def run(args, rust, env, cwd):
    cmd = [RS, "c2port"] + args if rust else [sys.executable, os.path.join(TOOLS, "c2port.py")] + args
    r = subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, **env), cwd=cwd)
    err = [l for l in r.stderr.strip().splitlines() if l.strip()]
    if err and err[0].startswith("Traceback"):
        err = err[-1:]                                       # a Python traceback: its last line
    return r.returncode, r.stdout, err


def main():
    tmp = tempfile.mkdtemp(prefix="c2port_rs_")
    bat = fake_pdbutil(tmp)
    env = {"LLVM_PDBUTIL": bat}
    cases = [(["names", REF, PDB, "{O}/names.csv"], env),
             (["names", REF, PDB, "{O}/n2.csv"], {"LLVM_PDBUTIL": "", "PATH": os.environ.get("SystemRoot", "C:\\Windows")}),
             (["names", REF, REF, "{O}/n3.csv"], env)]
    for k, t in enumerate(TARGETS):
        cases.append((["match", REF, "{O}/names.csv", t, "{O}/match%d.csv" % k], {}))
        shutil.copy(TABLE, os.path.join(tmp, "table%d.json" % k))
    for k, t in enumerate(TARGETS):
        cases.append((["table", t, "{O}/match%d.csv" % k, "{O}/table%d.json" % k, "--index", "{O}/idx%d/c2.dll.csv" % k], {}))
    cases.append((["table", TARGETS[0], "{O}/match0.csv", "{O}/table0.json"], {}))     # again: the kept entries
    cases += [([], {}), (["names", REF], {}), (["match", "a", "b"], {}), (["table", "a", "b", "c", "--x", "d"], {})]
    ok = bad = 0
    for args, e in cases:
        res = {}
        for side in ("py", "rs"):
            o = os.path.join(tmp, side)
            if not os.path.exists(o):
                os.makedirs(o)
                for k in range(len(TARGETS)):
                    shutil.copy(os.path.join(tmp, "table%d.json" % k), o)
            a = [x.replace("{O}", o) for x in args]
            rc, so, se = run(a, side == "rs", e, o)
            m = lambda t: t.replace(o, "<O>")
            res[side] = (rc, m(so), [m(x) for x in se])
        files = {}
        for side in ("py", "rs"):
            for d, _, fs in os.walk(os.path.join(tmp, side)):
                for f in fs:
                    p = os.path.join(d, f)
                    files.setdefault(os.path.relpath(p, os.path.join(tmp, side)), {})[side] = open(p, "rb").read()
        fdiff = [k for k, v in files.items() if v.get("py") != v.get("rs")]
        same = res["py"] == res["rs"] and not fdiff
        ok += same
        bad += not same
        if not same or VERBOSE:
            print("%s c2port %s" % ("ok  " if same else "DIFF", " ".join(os.path.basename(x) for x in args)))
            if VERBOSE:
                print("   " + res["py"][1].strip()[:300])
        if not same:
            for side in ("py", "rs"):
                print("   %s: rc %s, err %r\n%s" % (side, res[side][0], res[side][2][-6:], res[side][1][:1500]))
            for k in fdiff:
                print("   file differs: %s" % k)
    print("c2port: %d/%d equal" % (ok, ok + bad))
    if "--keep" in sys.argv:
        print("kept", tmp)
    else:
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
