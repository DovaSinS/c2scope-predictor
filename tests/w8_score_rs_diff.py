#!/usr/bin/env python3
"""Differential test: tools/w8_score.py, w8_diff.py, il2c_lift.py `check` and l2c_search.py's search (the compile and
score of crates/il2c/src/w8.rs) against `c2scope w8_score | w8_diff | il2c_lift check | l2c_search`.

Real compiles: VS2012's x86 cl (VS8_ROOT = tools/vs2012/...; msvc.py and c2core both take it), on functions of a few
C:\\Windows\\SysWOW64 DLLs (lift2il_rs_diff's starts). w8_score / w8_diff run on a temporary tree (Python: the
modules' ROOT / IMAGE patched; Rust: C2SCOPE_W8_ROOT / C2SCOPE_W8_IMAGE): w8_emit's units of the functions as the
sources, a fingerprints file of their sizes (one missing: Python's TypeError), a broken unit (CL-ERROR). The compile
cache is shared (Python runs first: the Rust gets its hits when the keys agree); a second Rust run with CCACHE=0
compiles itself. check and l2c_search run on a temporary corpus (they write work/scratch/l2c_* in the repository, as
the Python does). stdout, exit code, the last line of stderr and the written files must be equal.

usage: python tests/w8_score_rs_diff.py [--quick] [-n PER_DLL] [--bin C2SCOPE] [-v]"""
import json, os, random, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
sys.path.insert(0, os.path.join(HERE, "tests"))
sys.path.insert(0, TOOLS)
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
PER = int(sys.argv[sys.argv.index("-n") + 1]) if "-n" in sys.argv else (2 if QUICK else 6)
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
VS = os.path.join(F4WORK, "tools", "vs2012", "Program Files", "Microsoft Visual Studio 11.0")
ENV = dict(os.environ, VS8_ROOT=VS, PYTHONHASHSEED="0")
ENV.pop("C2_BUILD", None)
OK = [0, 0]


def last(s):
    s = s.replace("\r\n", "\n").strip()
    return s.splitlines()[-1] if "Traceback" in s and s else s


def report(name, a, b):
    OK[1] += 1
    if a == b:
        OK[0] += 1
        if VERBOSE:
            print("  ok   %s" % name)
        return
    print("  DIFF %s" % name)
    import difflib
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            print("    part %d:" % i)
            print("\n".join(list(difflib.unified_diff(str(x).splitlines(), str(y).splitlines(), "python", "rust",
                                                      lineterm="", n=1))[:40]))


def proc(cmd, env, cwd=HERE):
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=cwd, errors="replace")
    return p.returncode, p.stdout.replace("\r\n", "\n"), last(p.stderr)


def read(p):
    return open(p, "rb").read() if os.path.exists(p) else None


def w8_cases(tmp, funcs, img):
    """w8_score and w8_diff on a temporary ROOT."""
    import w8_emit
    root = os.path.join(tmp, "root")
    src = os.path.join(root, "work", "scratch", "w8_emit")
    os.makedirs(src)
    ci = os.path.join(tmp, "spore-decomp", "tools", "ci")
    os.makedirs(ci)
    w8_emit.MASKS = {}
    vas = []
    with open(os.path.join(ci, "fingerprints.jsonl"), "w") as f:
        for k, (va, size, mask) in enumerate(funcs):
            w8_emit.MASKS[va] = {s + j for s, n in mask for j in range(n)}
            try:
                text, _ = w8_emit.emit_one(w8_emit.Image(img), va, size)
            except Exception:
                continue
            open(os.path.join(src, "%08x.cpp" % va), "w").write(text)
            vas.append("%08x" % va)
            if k != 1:                                     # the second has no fingerprint (score's TypeError)
                f.write(json.dumps({"va": "%08x" % va, "size": size, "mask": mask, "fixups": []}) + "\n")
    open(os.path.join(src, "0badf00d.cpp"), "w").write("int FUN_0badf00d( { return 1 }\n")
    fl = os.path.join(src, "list.txt")
    open(fl, "w").write("not a source\n")
    pyenv = dict(ENV)
    rsenv = dict(ENV, C2SCOPE_W8_ROOT=root, C2SCOPE_W8_IMAGE=img)

    def py(mod, args):
        code = ("import sys; sys.path.insert(0, %r); import w8_score as W; W.ROOT = %r; W.IMAGE = %r; "
                "W.OUTDIR = %r; import %s as M; M.ROOT = %r; sys.argv = [%r] + %r; M.main()"
                % (TOOLS, root, img, src, mod, root, mod + ".py", args))
        return proc([sys.executable, "-c", code], pyenv)

    def both(name, mod, args, files=(), between=None):
        a = py(mod, args)
        fa = [read(f) for f in files]
        if between:
            between()
        b = proc([RS, mod] + args, rsenv)
        fb = [read(f) for f in files]
        report(name, a + tuple(fa), b + tuple(fb))

    js = os.path.join(root, "work", "scratch", "w8_results.jsonl")
    without_bad = [v for v in vas if v != vas[1]] if len(vas) > 1 else vas
    both("w8_score (every source but the unfingerprinted)", "w8_score", without_bad + ["0badf00d"], [js])
    both("w8_score --flags --json", "w8_score", vas[:1] + ["--flags", "/O2 /Oy- /GS-", "--json", os.path.join(tmp, "j.jsonl"),
                                                     "--jobs", "2"], [os.path.join(tmp, "j.jsonl")])
    both("w8_score --start 1", "w8_score", without_bad + ["--start", "1"], [js])
    both("w8_score all (TypeError at the unfingerprinted)", "w8_score", [], [js])
    rsenv0 = dict(rsenv, CCACHE="0")
    a = py("w8_score", without_bad)
    report("w8_score, Rust compiling itself (CCACHE=0)", a + (read(js),), proc([RS, "w8_score"] + without_bad, rsenv0) + (read(js),))
    both("w8_score --dir missing", "w8_score", ["--dir", os.path.join(tmp, "nope")])
    both("w8_score -h", "w8_score", ["-h"])
    both("w8_score --bogus", "w8_score", ["--bogus"])
    dobj = os.path.join(root, "work", "scratch", "w8_diff")

    def clean():
        shutil.rmtree(dobj, ignore_errors=True)
    for v in without_bad:
        clean()
        both("w8_diff %s" % v, "w8_diff", [v], between=clean)
    clean()
    both("w8_diff no fingerprint", "w8_diff", [vas[1]] if len(vas) > 1 else ["00000001"])
    both("w8_diff no argument", "w8_diff", [])
    open(os.path.join(src, "%s.cpp" % without_bad[0]), "w").write("int other_name(int a) { return a + 1; }\n")
    clean()
    both("w8_diff symbol not found", "w8_diff", [without_bad[0]], between=clean)
    open(os.path.join(src, "%s.cpp" % without_bad[0]), "w").write("int f( {\n")
    clean()
    both("w8_diff cl fails (AssertionError)", "w8_diff", [without_bad[0]], between=clean)


def corpus_cases(tmp, corp):
    """il2c_lift check and l2c_search on a temporary corpus (matched rows: check's pick)."""
    env = dict(ENV, C2_BUILD="15.00")
    for name, args, files in (
            ("il2c_lift check", ["check", corp, "--sample", "40", "--json", os.path.join(tmp, "chk.jsonl")], [os.path.join(tmp, "chk.jsonl")]),
            ("il2c_lift check --max-size 120", ["check", corp, "--sample", "5", "--max-size", "120"], [])):
        a = proc([sys.executable, os.path.join(TOOLS, "il2c_lift.py")] + args, env) + tuple(read(f) for f in files)
        b = proc([RS, "il2c_lift"] + args, env) + tuple(read(f) for f in files)
        report(name, a, b)
    rows = [json.loads(l) for l in open(corp).read().splitlines()[1:]]
    for k, (fam, rounds) in enumerate((("alias,swap,cmp,decl", "2"), ("swap", "1"))):
        vas = [r["va"] for r in rows[k::3]][:3 if QUICK else 6]
        jp = os.path.join(tmp, "s%d.jsonl" % k)
        args = [corp] + vas + ["--rounds", rounds, "--budget", "12", "--families", fam, "--json", jp, "--jobs", "1"]
        a = proc([sys.executable, os.path.join(TOOLS, "l2c_search.py")] + args, env) + (read(jp),)
        b = proc([RS, "l2c_search"] + args, env) + (read(jp),)
        report("l2c_search %s rounds %s" % (fam, rounds), a, b)


def main():
    import lift2il_rs_diff as L
    from corpus import Image as CImage, pack
    tmp = tempfile.mkdtemp(prefix="w8_score_rs_diff_")
    rnd = random.Random(5)
    funcs_by_img = []
    for dll in L.DLLS[:3 if QUICK else 6]:
        p = dll if os.path.isabs(dll) else os.path.join(r"C:\Windows\SysWOW64", dll)
        if not os.path.exists(p):
            continue
        from w8_emit import Image
        st = L.starts(Image(p))
        cands = [(a, min(600, b - a)) for a, b in zip(st, st[1:]) if 12 <= b - a]
        ci = CImage(p)
        funcs_by_img.append((p, [(a, n, pack(ci.mask(a, n)), ci.fixups(a, n)) for a, n in rnd.sample(cands, min(PER, len(cands)))]))
    print("w8_score parity: %d images, %d functions (VS2012 x86 cl)" % (len(funcs_by_img), sum(len(f) for _, f in funcs_by_img)), flush=True)
    p0, f0 = funcs_by_img[0]
    w8_cases(tmp, [(a, n, m) for a, n, m, _fx in f0], p0)
    print("w8_score / w8_diff: %d/%d" % tuple(OK), flush=True)
    corp = os.path.join(tmp, "corp.jsonl")
    with open(corp, "w") as f:
        f.write(json.dumps({"corpus": "w8t", "image": p0, "c2": "15.00", "flags": "/O2 /Oy- /GS-"}) + "\n")
        for p, fs in funcs_by_img[:1]:
            for a, n, m, fx in fs:
                f.write(json.dumps({"va": "%08x" % a, "size": n, "mask": m, "fixups": fx, "status": "matched"}) + "\n")
    corpus_cases(tmp, corp)
    print("w8_score parity: %d/%d" % tuple(OK))
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if OK[0] == OK[1] else 1


if __name__ == "__main__":
    sys.exit(main())
