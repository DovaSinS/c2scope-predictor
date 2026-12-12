#!/usr/bin/env python3
"""Differential test: tools/lbench.py and tools/lbench64.py against `c2scope lbench` / `c2scope lbench64`
(crates/il2c/src/lbench.rs, lbench64.rs; the scorer in w8.rs).

lbench: a temporary corpus of C:\\Windows\\SysWOW64\\msvcrt.dll functions (lift2il_rs_diff's starts; statuses matched
and residual, corpus.Image's mask and fixups), compiled by VS2012's x86 cl (VS8_ROOT). Python's lift timeout is
signal.SIGALRM, which Windows lacks: the Python side runs with a sitecustomize that makes signal.alarm a no-op (the
Rust's timeout is its own). `run` --task lift / lift2il / src, --vas, --same-as, then show / compare and the CLI
errors: stdout, exit code, the last stderr line (timings blanked), results.jsonl, summary.json (but `when`), the
part files and the written units must be equal.

lbench64: Fallout4.exe (LIFT64_BINARY) with C2_CL64 as tests/lift2il64_rs_diff.py sets it; make --from, run, show,
compare on work/lbench64/rsdiff_*.json (removed after).

usage: python tests/lbench_rs_diff.py [--quick] [--bin C2SCOPE] [-v] [--no64]"""
import json, os, random, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
sys.path.insert(0, os.path.join(HERE, "tests"))
sys.path.insert(0, TOOLS)
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
VS = os.path.join(F4WORK, "tools", "vs2012", "Program Files", "Microsoft Visual Studio 11.0")
ENV = dict(os.environ, VS8_ROOT=VS, PYTHONHASHSEED="0")
ENV.pop("C2_BUILD", None)
OK = [0, 0]
SHIM = "import signal\nif not hasattr(signal, 'SIGALRM'):\n    signal.SIGALRM = 14\n    _s = signal.signal\n" \
       "    signal.signal = lambda n, h: None if n == 14 else _s(n, h)\n    signal.alarm = lambda n: 0\n"


def blank(s):
    s = s.replace("\r\n", "\n")
    s = re.sub(r"in \d+ s\b", "in N s", s)
    s = re.sub(r"\(\d+s\)", "(Ns)", s)
    return s


def last(s):
    s = re.sub(r"Command '\[.*\]' returned", "Command [..] returned", blank(s).strip())
    return s.splitlines()[-1] if "Traceback" in s else s


def proc(cmd, env, cwd=HERE):
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=cwd, errors="replace")
    return p.returncode, blank(p.stdout), last(p.stderr)


def report(name, a, b):
    OK[1] += 1
    if a == b:
        OK[0] += 1
        if VERBOSE:
            print("  ok   %s" % name, flush=True)
        return
    print("  DIFF %s" % name, flush=True)
    import difflib
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            print("    part %d:" % i)
            print("\n".join(list(difflib.unified_diff(str(x).splitlines(), str(y).splitlines(), "python", "rust",
                                                      lineterm="", n=1))[:40]))


def tree(d, skip_when=True):
    """The files of a run directory: name -> text (summary.json without `when`)."""
    out = {}
    if not os.path.isdir(d):
        return out
    for base, _ds, fs in os.walk(d):
        for f in fs:
            p = os.path.join(base, f)
            t = open(p, "rb").read().decode("latin-1")
            if f == "summary.json" and skip_when:
                t = re.sub(r'\n "when": "[^"]*"', "", t)
            out[os.path.relpath(p, d)] = t
    return out


def lbench_cases(tmp):
    import lift2il_rs_diff as L
    from corpus import Image as CImage, pack
    from w8_emit import Image
    import w8_emit
    p = r"C:\Windows\SysWOW64\msvcrt.dll"
    st = L.starts(Image(p))
    ci = CImage(p)
    cands = [(a, min(500, b - a)) for a, b in zip(st, st[1:]) if 12 <= b - a]
    rows = random.Random(11).sample(cands, 16 if QUICK else 40)
    corp = os.path.join(tmp, "lbt.jsonl")
    srcd = os.path.join(tmp, "srcs")
    os.makedirs(srcd)
    w8_emit.MASKS = {}
    with open(corp, "w") as f:
        f.write(json.dumps({"corpus": "lbt", "image": p, "c2": "15.00", "flags": "/O2 /Oy- /GS-"}) + "\n")
        for k, (a, n) in enumerate(rows):
            m = pack(ci.mask(a, n))
            r = {"va": "%08x" % a, "size": n, "mask": m, "fixups": ci.fixups(a, n), "status": "matched" if k % 3 else "residual"}
            if k % 4 == 0:                                 # a source of its own (--task src): w8_emit's unit
                w8_emit.MASKS[a] = {s + j for s, c in m for j in range(c)}
                try:
                    text, _ = w8_emit.emit_one(Image(p), a, n)
                    sp = os.path.join(srcd, "%08x.cpp" % a)
                    open(sp, "w").write(text)
                    r["src"] = sp
                    if k % 8 == 0:
                        r["sym"] = "FUN_%08x" % a
                except Exception:
                    pass
            if k == 2:
                r["flags"] = "/O1 /GS-"
            f.write(json.dumps(r) + "\n")
    bad = os.path.join(tmp, "lbt_bad.jsonl")              # a source that is missing: ccache.key's FileNotFoundError
    open(bad, "w").write(open(corp).read() + json.dumps({"va": "10000000", "size": 16, "mask": [], "status": "matched",
                                                          "src": os.path.join(srcd, "missing.cpp"), "sym": "x"}) + "\n")
    shim = os.path.join(tmp, "shim")
    os.makedirs(shim)
    open(os.path.join(shim, "sitecustomize.py"), "w").write(SHIM)
    pyenv = dict(ENV, PYTHONPATH=shim)
    vas = os.path.join(tmp, "vas.txt")
    open(vas, "w").write("\n".join("0x" + "%x" % a for a, _ in rows[::2]) + "\n")

    def run(name, args, outs=()):
        res = []
        for side, cmd, env in (("py", [sys.executable, os.path.join(TOOLS, "lbench.py")], pyenv), ("rs", [RS, "lbench"], ENV)):
            a = [x.replace("OUT", os.path.join(tmp, side)) for x in args]
            r = proc(cmd + a, env)
            r = tuple(x.replace(os.path.join(tmp, side), "OUT") if isinstance(x, str) else x for x in r)
            res.append(r + tuple(tree(o.replace("OUT", os.path.join(tmp, side))) for o in outs))
        report(name, res[0], res[1])

    run("run lift --sample 3", ["run", corp, "--sample", "3", "--seed", "3", "--tag", "t", "--out", "OUT1", "--jobs", "3"], ["OUT1"])
    run("run lift2il --bands --max-size 300", ["run", corp, "--task", "lift2il", "--sample", "2", "--bands", "--max-size", "300",
                                                "--tag", "b", "--out", "OUT2"], ["OUT2"])
    run("run src", ["run", corp, "--task", "src", "--sample", "0", "--tag", "s", "--out", "OUT3"], ["OUT3"])
    run("run src, a source missing", ["run", bad, "--task", "src", "--sample", "0", "--tag", "s", "--out", "OUT7"], ["OUT7"])
    run("run --vas --status --flag --sample", ["run", corp, "--vas", vas, "--status", "matched", "--flag", "/O2", "--sample", "4",
                                               "--seed", "9", "--tag", "v", "--out", "OUT4"], ["OUT4"])
    run("run --same-as --min-size", ["run", corp, "--same-as", "OUT1", "--min-size", "40", "--tag", "q", "--out", "OUT5"], ["OUT5"])
    if not QUICK:
        run("run lift --sample 0 --emit-timeout 0", ["run", corp, "--sample", "0", "--emit-timeout", "0", "--tag", "all", "--out", "OUT6"], ["OUT6"])
    run("show", ["show", "OUT1"])
    run("compare (same functions)", ["compare", "OUT1", "OUT5"])
    run("compare (lift vs lift2il)", ["compare", "OUT1", "OUT2"])
    for name, args in (("no args", []), ("-h", ["-h"]), ("bad command", ["xx"]), ("run -h", ["run", "-h"]), ("show -h", ["show", "-h"]),
                       ("run, no corpus", ["run"]), ("no such corpus", ["run", "nope_corpus"]),
                       ("bad task", ["run", corp, "--task", "zz"]), ("show missing", ["show", os.path.join(tmp, "nodir")]),
                       ("compare one arg", ["compare", "OUT1"])):
        run("cli " + name, args)


def lbench64_cases(tmp):
    os.environ["LIFT64_BINARY"] = os.path.join(F4WORK, "game", "Fallout4.exe")
    import lift2il64 as L
    env = dict(ENV, LIFT64_BINARY=os.environ["LIFT64_BINARY"])
    if not env.get("C2_CL64"):
        env["C2_CL64"] = '"%s" "%s"' % (os.path.join(F4WORK, ".venv", "Scripts", "python.exe"), os.path.join(F4WORK, "f4check", "msvc11.py"))
        env.setdefault("F4_MSVC_ROOT", os.path.join(F4WORK, "tools", "vs2012"))
    import lift2il64_rs_diff as T
    idx = L.index(L.Image())
    pool = sorted(("0x%x" % v, e["size"]) for v, e in idx.items() if 40 <= e["size"] <= 260 and v not in T.CHAINED)
    lst = os.path.join(tmp, "from64.json")
    json.dump(random.Random(4).sample(pool, 40), open(lst, "w"))
    work = os.path.join(HERE, "work", "lbench64")
    made = []

    def run(name, args, files=()):
        res = []
        for cmd in ([sys.executable, os.path.join(TOOLS, "lbench64.py")], [RS, "lbench64"]):
            r = proc(cmd + args, env)
            fs = []
            for f in files:
                pth = os.path.join(work, f)
                made.append(pth)
                fs.append(open(pth, "rb").read() if os.path.exists(pth) else None)
            res.append(r + tuple(fs))
        report(name, res[0], res[1])

    n = "3" if QUICK else "8"
    run("lbench64 make --from", ["make", "rsdiff_a", "--from", lst, "--min", "50", "--max", "200", "--count", n, "--seed", "5"], ["rsdiff_a.json"])
    run("lbench64 run --vs 1", ["run", "rsdiff_a", "--tag", "t1", "--vs", "1", "--jobs", "3"], ["rsdiff_a.t1.json"])
    run("lbench64 run --set RETVAR=1 --vs 2", ["run", "rsdiff_a", "--tag", "t2", "--vs", "2", "--set", "RETVAR=1"], ["rsdiff_a.t2.json"])
    run("lbench64 show", ["show", "rsdiff_a", "--tag", "t1"])
    run("lbench64 compare", ["compare", "rsdiff_a", "t2", "--tag", "t1"])
    for name, args in (("no args", []), ("-h", ["-h"]), ("bad cmd", ["zz", "a"]), ("show missing", ["show", "rsdiff_none"]),
                       ("--set without =", ["show", "rsdiff_a", "--tag", "t1", "--set", "X"])):
        run("lbench64 cli " + name, args)
    for pth in set(made):
        if os.path.exists(pth):
            os.remove(pth)
    shutil.rmtree(os.path.join(work, "rsdiff_a.t1"), ignore_errors=True)
    shutil.rmtree(os.path.join(work, "rsdiff_a.t2"), ignore_errors=True)
    if os.path.isdir(work) and not os.listdir(work):
        os.rmdir(work)


def main():
    tmp = tempfile.mkdtemp(prefix="lbench_rs_diff_")
    if "--only64" in sys.argv:
        pass
    elif not os.path.isdir(VS):
        print("skip: lbench x86 (needs VS2012's cl under F4_WORK/tools/vs2012)")
    else:
        lbench_cases(tmp)
    print("lbench: %d/%d" % tuple(OK), flush=True)
    if "--no64" in sys.argv:
        pass
    elif not os.path.exists(os.path.join(F4WORK, "game", "Fallout4.exe")) or not (
            os.environ.get("C2_CL64") or os.path.exists(os.path.join(F4WORK, "f4check", "msvc11.py"))):
        print("skip: lbench64 (needs F4_WORK/game/Fallout4.exe and C2_CL64 or F4_WORK/f4check/msvc11.py)")
    else:
        lbench64_cases(tmp)
    print("lbench parity: %d/%d" % tuple(OK))
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if OK[0] == OK[1] else 1


if __name__ == "__main__":
    sys.exit(main())
