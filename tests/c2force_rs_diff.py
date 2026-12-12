#!/usr/bin/env python3
"""Differential test: tools/c2force.py against `c2scope c2force` (tools/c2rs/crates/c2force, agent N), cl 17.00 x64.
Every case runs both sides on the same real inputs (tests/data/c2force/*64*, the probes' cases in tests/probes/c2force64.py
and c2force_pairs.py; with --game also Fallout4.exe functions from tmp/order_test with --image), each side with its own
--keep, --json and --write-directives files. stdout, the exit code, stderr (progress lines dropped), the written
directive files and the --json record (seconds / compile counts dropped) must be equal once the keep paths are masked.
The compile cache is shared, so the Rust side's compiles are mostly cached. "Originals" (--asm-vs listings) are the
Python side's forced objects, as the probes make them.

usage: uv run python tests/c2force_rs_diff.py [--game] [-k SUBSTR] [-v]      (C2SCOPE_RS=PATH: another c2scope binary)"""
import difflib, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RS = os.path.abspath(os.environ["C2SCOPE_RS"]) if os.environ.get("C2SCOPE_RS") else \
    os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
D = os.path.join(HERE, "tests", "data", "c2force")
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
sys.path.insert(0, os.path.join(HERE, "tools"))


def orig64(obj, fn, path):
    """An object's function as an `--asm-vs` listing (the probes' _orig64)."""
    import x64check
    co = x64check.Coff(obj)
    f = next(x for x in co.functions() if x["name"] == fn)
    sec = co.sections[f["section"]]["data"]
    nxt = [x["value"] for x in co.functions() if x["section"] == f["section"] and x["value"] > f["value"]]
    with open(path, "w") as fo:
        fo.writelines("  %s  %s\n" % r for r in x64check.listing(sec[f["value"]:min(nxt) if nxt else len(sec)], 0))
    return path


def S(*p):
    return os.path.join(D, *p)


# (label, args, orig: None or (producer label, object stem, function)); {K} keep, {W} --write-directives, {J} --json,
# {O} the orig listing, {T} the shared tmp dir, {W:label} the Python side's written file of an earlier case
F64, SL64, K64 = S("force64.cpp"), S("slots64.cpp"), S("colours64.cpp")
CASES = [
    ("sum64 regs", [F64, "--func", "sum64", "--force", "reg:s=rbx", "--force", "reg:t=rcx", "--force", "reg:n=rsp", "--force",
                    "reg:k=xmm0", "--force", "reg:zz=rbx", "--keep", "{K}", "--json", "{J}", "--write-directives", "{W}", "--", "/EHsc"], None),
    ("sum64 --run", [F64, "--func", "sum64", "--force", "reg:s=rbx", "--run", S("driver64.cpp"), "--keep", "{K}", "--json", "{J}", "--", "/EHsc"], None),
    ("sum64 derive", [F64, "--func", "sum64", "--asm-vs", "{O}", "--keep", "{K}", "--json", "{J}", "--write-directives", "{W}", "--", "/EHsc"],
     ("sum64 regs", "forced/force64.obj", "sum64")),
    ("sum64 replay", [F64, "--func", "sum64", "--directives", "{W:sum64 derive}", "--asm-vs", "{O}", "--keep", "{K}", "--", "/EHsc"],
     ("sum64 regs", "forced/force64.obj", "sum64")),
    ("across64", [F64, "--func", "across64", "--force", "reg:x=r10", "--force", "reg:y=rbx", "--keep", "{K}", "--", "/EHsc"], None),
    ("frame64", [F64, "--func", "frame64", "--force", "reg:p=rbp", "--keep", "{K}", "--", "/EHsc"], None),
    ("keep64", [F64, "--func", "keep64", "--force", "reg:v=r12", "--keep", "{K}", "--", "/EHsc"], None),
    ("apart64", [SL64, "--func", "apart64", "--force", "slot:b$=p3", "--force", "slot:x$=p1", "--force", "slot:zz=4", "--keep", "{K}",
                 "--write-directives", "{W}", "--", "/GS-"], None),
    ("many64", [SL64, "--func", "many64", "--force", "slot:e$=4", "--force", "slot:a$=0", "--force", "slot:q$=p1", "--force", "slot:f$=8",
                "--keep", "{K}", "--json", "{J}", "--", "/GS-"], None),
    ("many64 b", [SL64, "--func", "many64", "--force", "slot:e$=4", "--force", "slot:e$=2", "--force", "slot:b$=16", "--force", "slot:c$=p3",
                  "--keep", "{K}", "--", "/GS-"], None),
    ("many64 c", [SL64, "--func", "many64", "--force", "slot:e$=2", "--keep", "{K}", "--", "/GS-"], None),
    ("keepn64", [SL64, "--func", "keepn64", "--force", "slot:x$=p0", "--force", "slot:n$=p1", "--keep", "{K}", "--", "/GS-"], None),
    ("dyn64", [SL64, "--func", "dyn64", "--force", "slot:x$=p1", "--keep", "{K}", "--", "/GS-"], None),
    ("gsbuf64", [SL64, "--func", "gsbuf64", "--force", "slot:x$=p1", "--keep", "{K}", "--", "/GS"], None),
    ("frame64b", [SL64, "--func", "frame64b", "--force", "slot:x$=4", "--keep", "{K}", "--", "/GS-"], None),
    ("saves64", [SL64, "--func", "saves64", "--force", "slot:x$=p2", "--force", "slot:y$=p3", "--keep", "{K}", "--", "/GS-"], None),
    ("many64 derive", [SL64, "--func", "many64", "--asm-vs", "{O}", "--write-directives", "{W}", "--keep", "{K}", "--json", "{J}", "--", "/GS-"],
     ("many64", "forced/slots64.obj", "many64")),
    ("many64 replay", [SL64, "--func", "many64", "--directives", "{W:many64 derive}", "--asm-vs", "{O}", "--keep", "{K}", "--", "/GS-"],
     ("many64", "forced/slots64.obj", "many64")),
    ("three64", [K64, "--func", "three64", "--force", "corder:x$<z$<y$", "--force", "corder:n<x$", "--force", "corder:zz<x$", "--keep", "{K}",
                 "--", "/GS-"], None),
    ("mixed64", [K64, "--func", "mixed64", "--force", "corder:y$<x$", "--keep", "{K}", "--", "/GS-"], None),
    ("twoin64", [K64, "--func", "twoin64", "--force", "corder:x$<y$", "--force", "corder:z$<x$", "--keep", "{K}", "--", "/GS-"], None),
    ("onechar64", [K64, "--func", "onechar64", "--force", "cwidth:c1$=4", "--force", "cwidth:i$=2", "--force", "cwidth:c2$=3", "--force",
                   "cwidth:c2$=32", "--keep", "{K}", "--write-directives", "{W}", "--", "/GS-"], None),
    ("onechar64 16", [K64, "--func", "onechar64", "--force", "cwidth:c1$=16", "--keep", "{K}", "--", "/GS-"], None),
    ("inhome64", [K64, "--func", "inhome64", "--force", "corder:h$<w$", "--force", "cwidth:h$=8", "--keep", "{K}", "--", "/GS-"], None),
    ("gsbufc64", [K64, "--func", "gsbufc64", "--force", "cwidth:x$=16", "--keep", "{K}", "--", "/GS"], None),
    ("mixed64 derive", [K64, "--func", "mixed64", "--asm-vs", "{O}", "--write-directives", "{W}", "--keep", "{K}", "--json", "{J}", "--", "/GS-"],
     ("mixed64", "forced/colours64.obj", "mixed64")),
    ("mixed64 replay", [K64, "--func", "mixed64", "--directives", "{W:mixed64 derive}", "--asm-vs", "{O}", "--keep", "{K}", "--", "/GS-"],
     ("mixed64", "forced/colours64.obj", "mixed64")),
    ("pick_r", [S("retval.c"), "--func", "pick_r", "--force", "reg:b$1=r8", "--keep", "{K}"], None),
    ("pick REVIEW", [S("retval.c"), "--func", "pick", "--asm-vs", "{O}", "--force", "reg:t131=rdx", "--force", "reg:a$1=rax", "--force",
                     "reg:b$1=r8", "--force", "reg:t132=rcx", "--keep", "{K}", "--json", "{J}"], ("pick_r", "base/retval.obj", "pick_r")),
    ("pick_r self", [S("retval.c"), "--func", "pick_r", "--asm-vs", "{O}", "--force", "reg:b$1=r8", "--keep", "{K}"], ("pick_r", "base/retval.obj", "pick_r")),
    ("pc2 partial", [S("partial64.cpp"), "--func", "pc2", "--force", "reg:p#1=rdx", "--force", "reg:c=rcx", "--keep", "{K}"], None),
    ("walk_r", [S("regarg.c"), "--func", "walk_r", "--force", "reg:s$1=rdx", "--keep", "{K}"], None),
    ("walk derive", [S("regarg.c"), "--func", "walk", "--asm-vs", "{O}", "--keep", "{K}", "--json", "{J}"], ("walk_r", "base/regarg.obj", "walk_r")),
    ("nest inline", [S("inline64.c"), "--func", "nest", "--directives", "{T}/all.c2force", "--keep", "{K}", "--write-directives", "{W}", "--json", "{J}"], None),
    ("two inline o", [S("inline64.c"), "--func", "two", "--force", "inline:add1#2=no", "--force", "inline:callbig,big=yes", "--keep", "{K}"], None),
    ("two inline derive", [S("inline64.c"), "--func", "two", "--asm-vs", "{O}", "--write-directives", "{W}", "--json", "{J}", "--keep", "{K}"],
     ("two inline o", "forced/inline64.obj", "two")),
    ("callbig inline derive", [S("inline64.c"), "--func", "callbig", "--asm-vs", "{O}", "--write-directives", "{W}", "--json", "{J}", "--keep", "{K}"],
     ("two inline o", "forced/inline64.obj", "callbig")),
    ("trade64 o", [S("pairs64.cpp"), "--func", "trade64", "--force", "reg:c$1=rbp", "--force", "reg:z$1=rsi", "--keep", "{K}", "--", "/GS-"], None),
    ("trade64 pairs 0", [S("pairs64.cpp"), "--func", "trade64", "--asm-vs", "{O}", "--pairs", "0", "--json", "{J}", "--keep", "{K}", "--", "/GS-"],
     ("trade64 o", "forced/pairs64.obj", "trade64")),
    ("trade64 pairs 6", [S("pairs64.cpp"), "--func", "trade64", "--asm-vs", "{O}", "--pairs", "6", "--json", "{J}", "--keep", "{K}", "--", "/GS-"],
     ("trade64 o", "forced/pairs64.obj", "trade64")),
    ("no --func", [F64, "--json", "{J}"], None),
    ("bad reg", [F64, "--func", "sum64", "--force", "reg:s=ebx", "--keep", "{K}", "--json", "{J}"], None),
    ("image no va", [F64, "--func", "sum64", "--image", F64, "--keep", "{K}", "--json", "{J}"], None),
    ("nothing", [F64, "--func", "sum64", "--keep", "{K}", "--json", "{J}", "--", "/EHsc"], None),
    ("help", ["-h"], None),
]
INLINE_LINES = ["inline two add1#2 no", "inline callbig big yes", "inline callal al yes", "inline deep inner yes",
                "inline callva va yes", "inline callfi fi no", "inline nest inner#2/add1 no", "inline even odd yes"]
GAME = [("0x1419cbae0", "addGlobal", 126), ("0x141f2f5b0", "computeMaxDepth", 134), ("0x1419bf4f0", "rebuildFreelist", 154)]


def run(cmd, env):
    r = subprocess.run(cmd, capture_output=True, cwd=HERE, env=env)
    dec = lambda b: b.decode("utf-8", "replace").replace("\r\n", "\n")
    return r.returncode, dec(r.stdout), dec(r.stderr)


def mask(s, keeps):
    for k, tag in keeps:
        for v in {k, k.replace("\\", "/"), k.replace("/", "\\")}:
            s = s.replace(v, tag)
    return s


def err_lines(s):
    return "\n".join(x for x in s.splitlines() if not x.startswith("c2force: [") and "events are not ported" not in x)


def jnorm(j):
    if isinstance(j, dict):
        return {k: jnorm(v) for k, v in j.items() if k not in ("seconds", "compiles", "cached")}
    if isinstance(j, list):
        return [jnorm(x) for x in j]
    return j


def main():
    verbose, game = "-v" in sys.argv, "--game" in sys.argv
    pick = sys.argv[sys.argv.index("-k") + 1] if "-k" in sys.argv else None
    tmp = tempfile.mkdtemp(prefix="c2force_rs_")
    with open(os.path.join(tmp, "all.c2force"), "w") as f:
        f.writelines(x + "\n" for x in INLINE_LINES)
    env = dict(os.environ, C2_BUILD="17.00", PYTHONIOENCODING="utf-8")
    for k in ("C2FORCE", "C2FORCE_MORE", "C2TRACE_FUNC", "C2FORCE_SLIM"):
        env.pop(k, None)
    cases = list(CASES)
    if game:
        inc = os.path.join(F4WORK, "f4check", "include")
        for va, fn, size in GAME:
            src = os.path.join(F4WORK, "tmp", "order_test", va, "src.cpp")
            cases.append(("game %s" % fn, [src, "--func", fn, "--image", os.path.join(F4WORK, "game", "Fallout4.exe"), "--va", va, "--size",
                                           str(size), "--keep", "{K}", "--json", "{J}", "--write-directives", "{W}", "--",
                                           "/GS-", "/MD", "/GR", "/I" + inc], None))
    bad = 0
    pyk = {}
    for label, args, org in cases:
        if pick and pick not in label:
            continue
        slug = re.sub(r"\W+", "_", label)
        side = {}
        opath = None
        if org:
            opath = os.path.join(tmp, slug + ".orig.txt")
            obj = os.path.join(pyk.get(org[0], ""), *org[1].split("/"))
            if not os.path.exists(obj):
                print("SKIP %s: no %s from %r" % (label, org[1], org[0]))
                continue
            orig64(obj, org[2], opath)
        for nm in ("py", "rs"):
            k = os.path.join(tmp, nm, slug)
            files = dict(K=k, W=os.path.join(tmp, nm, slug + ".c2force"), J=os.path.join(tmp, nm, slug + ".json"))
            a = []
            for x in args:
                m = re.fullmatch(r"\{W:(.+)\}", x)
                if m:
                    x = os.path.join(tmp, "py", re.sub(r"\W+", "_", m.group(1)) + ".c2force")
                x = x.replace("{T}", tmp).replace("{O}", opath or "")
                for c, v in files.items():
                    x = x.replace("{%s}" % c, v)
                a.append(x)
            os.makedirs(os.path.join(tmp, nm), exist_ok=True)
            cmd = ([sys.executable, os.path.join(HERE, "tools", "c2force.py")] if nm == "py" else [RS, "c2force"]) + ["--c2", "17.00"] + a
            rc, out, err = run(cmd, env)
            keeps = [(k, "<K>"), (tmp, "<T>")]
            rd = lambda p: mask(open(p, encoding="utf-8", errors="replace").read(), keeps) if os.path.exists(p) else None
            js = None
            if os.path.exists(files["J"]):
                js = jnorm(json.loads(rd(files["J"])))
            side[nm] = dict(rc=rc, out=mask(out, keeps), err=mask(err_lines(err), keeps), wd=rd(files["W"]), json=js)
            if nm == "py":
                pyk[label] = k
        diffs = [f for f in ("rc", "out", "err", "wd", "json") if side["py"][f] != side["rs"][f]]
        print("%-4s %s (rc %s)" % ("ok" if not diffs else "DIFF", label, side["py"]["rc"]) + (": " + " ".join(diffs) if diffs else ""))
        if diffs:
            bad += 1
            for f in diffs:
                a_, b_ = side["py"][f], side["rs"][f]
                if f == "json":
                    a_, b_ = json.dumps(a_, indent=1, sort_keys=True), json.dumps(b_, indent=1, sort_keys=True)
                a_, b_ = str(a_).splitlines(), str(b_).splitlines()
                d = list(difflib.unified_diff(a_, b_, "python", "rust", lineterm="", n=1))
                print("\n".join("    " + x for x in (d if verbose else d[:30])))
    print("%d case(s) differ; work dir %s" % (bad, tmp))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
