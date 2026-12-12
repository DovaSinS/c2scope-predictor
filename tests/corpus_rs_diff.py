#!/usr/bin/env python3
"""Differential test: tools/corpus.py (Python) against `c2scope corpus` (tools/c2rs/crates/il2c/src/corpus.rs).

usage: python tests/corpus_rs_diff.py [--bin C2SCOPE] [--quick] [-v]

No sister checkout is on this machine, so the test builds fixture ones in a temporary folder: fnv_decomp / f3_decomp
(build/units.json over exports of C:\\Windows\\SysWOW64 DLLs, image = that DLL), mountandblade-decomp (the image a
copied DLL, functions.csv, not_functions.txt, sidecars, legacy and slice manifests, include folders) and spore-decomp
(fingerprints.jsonl from Image.mask, manifests, clones, synth, equivalent / nonmatching / partial lists, modules.json;
a fake spore_resolve.py for `markers`, and the real missing-script failure). Then stats / export / maskcheck (-v on a
corpus with damaged masks) and argparse cases. Python runs corpus.main() in-process with PROJ / MB_ROOT / HERE / OUTDIR
pointed at the fixtures; Rust gets the same through C2SCOPE_CORPUS_PROJ / C2SCOPE_CORPUS_HERE / C2SCOPE_W8_ROOT.
Compared: stdout, exit code, the last stderr line, and every written file byte for byte (temp paths masked)."""
import json, os, random, shutil, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
sys.path.insert(0, TOOLS)
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope.exe"))
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
SYS = r"C:\Windows\SysWOW64"


def exports(dll, n):
    """[(va, size)]: the first n exported functions (size = to the next export, at most 300 bytes)."""
    import pefile
    pe = pefile.PE(dll, fast_load=True)
    pe.parse_data_directories(directories=[0])
    base = pe.OPTIONAL_HEADER.ImageBase
    rvas = sorted({s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.address})
    text = pe.sections[0]
    rvas = [r for r in rvas if text.VirtualAddress <= r < text.VirtualAddress + text.Misc_VirtualSize]
    out = []
    for a, b in zip(rvas, rvas[1:]):
        if 0 < b - a:
            out.append((base + a, min(b - a, 300)))
    random.Random(7).shuffle(out)
    return sorted(out[:n])


def wr(p, text):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", newline="\n") as f:
        f.write(text)


def make_fixtures(proj):
    n = 25 if QUICK else 120
    # Fallout units (fnv: three compilers + an unknown one; f3: vs2005 + none)
    for repo, comps in (("fnv_decomp", ["sp1", "rtm", "vc8", "vc9x"]), ("f3_decomp", ["vs2005", None])):
        fns = exports(os.path.join(SYS, "msvcrt.dll"), n)
        units = []
        for k in range(0, len(fns), 7):
            u = {"source": "src/u%d.cpp" % k, "functions": [{"address": "%x" % v, "size": s, "symbol": "?f%x@@YAXXZ" % v}
                                                         for v, s in fns[k:k + 7]]}
            c = comps[(k // 7) % len(comps)]
            if c:
                u["compiler"] = c
            if k % 3 == 0:
                u["flags"] = ["/O2", "/Ifoo", "/vc71", "/GS"]
            units.append(u)
        units[-1]["functions"].append(dict(units[0]["functions"][0]))      # a repeated address: kept once
        wr(os.path.join(proj, repo, "build", "units.json"), json.dumps({"units": units}))
    # Mount & Blade
    md = os.path.join(proj, "mountandblade-decomp")
    os.makedirs(os.path.join(md, "work"), exist_ok=True)
    shutil.copy(os.path.join(SYS, "msvcrt.dll"), os.path.join(md, "work", "mb.analysis.bin"))
    fns = exports(os.path.join(SYS, "msvcrt.dll"), 3 * n)
    rows = ["address,name,block"] + ["%x,f%d,%s" % (v, i, ".data" if i % 17 == 5 else ".text") for i, (v, _s) in enumerate(fns)]
    rows.append("%x,huge,.text" % (fns[-1][0] + 0x50000))
    wr(os.path.join(md, "work", "index", "functions.csv"), "\n".join(rows) + "\n")
    wr(os.path.join(md, "symbols", "not_functions.txt"), "# not functions\n%x  # a data blob\n\n" % fns[3][0])
    vas = [v for v, _ in fns]
    man = "".join("../src/game/a.cpp  ?g%d@@YAXXZ  %08x %s\n" % (i, vas[i], "/O1 /Iinc" if i % 4 == 0 else "") for i in range(10, 20))
    man += "# a comment\n../src/game/a.cpp ?bad@@YAXXZ 1234\n"
    wr(os.path.join(md, "match", "manifests", "game", "a.manifest.txt"), man)
    wr(os.path.join(md, "match", "manifests", "game", "a.nonmatching.txt"),
       "".join("%08x  91%%  close\n" % vas[i] for i in range(15, 25)) + "1825 vs 1868 = 43 bytes\n")
    wr(os.path.join(md, "match", "manifests", "game", "b.nonmatching.txt"), "0x%08x 50%%\n" % vas[30])
    wr(os.path.join(md, "match", "manifests", "game", "a.partial.txt"), "".join("%08x\n" % vas[i] for i in range(22, 28)))
    wr(os.path.join(md, "match", "manifests", "z.partial.txt"), "%08x\n" % vas[40])
    wr(os.path.join(md, "match", "manifest.txt"), "../src/old.cpp ?o@@YAXXZ %08x /Od\n../src/old.cpp ?o2@@YAXXZ %08x\n"
       % (vas[12], vas[41]))
    wr(os.path.join(md, "match", "slices", "s1", "manifest.txt"), "../src/sl.cpp ?s@@YAXXZ %08x\n%08x\n" % (vas[42], vas[43]))
    wr(os.path.join(md, "match", "slices", "s0", "manifest.txt"), "../src/sl.cpp ?s0@@YAXXZ 0x10\n")
    wr(os.path.join(md, "src", "game", "a.cpp"), "int a;\n")
    os.makedirs(os.path.join(md, "match", "inc"), exist_ok=True)
    os.makedirs(os.path.join(md, "match", "include"), exist_ok=True)
    os.makedirs(os.path.join(md, "work", "toolchain", "sal"), exist_ok=True)
    # Spore
    sp = os.path.join(proj, "spore-decomp")
    import corpus
    img = corpus.Image(os.path.join(SYS, "kernelbase.dll"))
    fns = exports(os.path.join(SYS, "kernelbase.dll"), 2 * n)
    fps = []
    for v, s in fns:
        fps.append({"va": "%08x" % v, "size": s, "mask": corpus.pack(img.mask(v, s)), **({"fixups": img.fixups(v, s)} if v % 3 else {})})
    fps.append(dict(fps[0], size=fps[0]["size"] + 1))     # a repeated va: the last line wins
    wr(os.path.join(sp, "tools", "ci", "fingerprints.jsonl"), "".join(json.dumps(f) + "\n" for f in fps))
    v = [f["va"] for f in fps]
    wr(os.path.join(sp, "match", "manifest.txt"), "a.cpp ?a@@YAXXZ %s\n" % v[0])
    wr(os.path.join(sp, "match", "Sub", "manifest.txt"), "".join("sub/b.cpp ?b%d@@YAXXZ 0x%s /O1 /Iinc /vc71\n" % (i, v[i]) for i in range(1, 6)))
    wr(os.path.join(sp, "match", ".hidden", "manifest.txt"), "h.cpp ?h@@YAXXZ %s\n" % v[7])
    wr(os.path.join(sp, "src", "game", "g", "manifest.txt"), "../src/game/g/c.cpp ?c@@YAXXZ %s\n" % v[8])
    wr(os.path.join(sp, "match", "clones.txt"), "cl.cpp ?cl@@YAXXZ %s\n" % v[9])
    wr(os.path.join(sp, "match", "synth", "x.manifest"), "sy.cpp ?sy@@YAXXZ %s\n" % v[10])
    wr(os.path.join(sp, "match", "synth", "y.MANIFEST"), "sy.cpp ?sy2@@YAXXZ %s\n" % v[11])
    wr(os.path.join(sp, "match", "e", "equivalent.txt"), "".join("e.cpp ?e@@YAXXZ %s\n" % v[i] for i in (2, 12, 13, 14)))
    wr(os.path.join(sp, "match", "e", "nonmatching.txt"), "".join("%s 80%%\n" % v[i] for i in (15, 16, 17, 3)) + "xyz\n0x\n")
    wr(os.path.join(sp, "src", "game", "partial.txt"), "".join("%s\n" % v[i] for i in (18, 19, 20)))
    os.makedirs(os.path.join(sp, "work", "match", "inc"), exist_ok=True)
    os.makedirs(os.path.join(sp, "inc2"), exist_ok=True)
    wr(os.path.join(sp, "tools", "site", "modules.json"), json.dumps(
        {"modules": ["Game", "zlib (open-source)", "Other"], "runs": [[v[0], 0], [v[25], 1], [v[28], 2]]}))
    here = os.path.join(os.path.dirname(proj), "here")
    markers = {v[i]: ["m%d.cpp" % i, "Ident%d" % i, ["/O1", "/Iinc2"] if i % 2 else None] for i in (12, 13, 15, 18, 19, 30)}
    wr(os.path.join(here, "spore_resolve.py"), "import json, sys\nprint(json.dumps(%r))\n" % markers)
    return here


PYDRV = ("import sys, os; sys.path.insert(0, %r); import corpus; corpus.PROJ = os.environ['CP_PROJ']; "
         "corpus.MB_ROOT = os.path.join(corpus.PROJ, 'mountandblade-decomp'); corpus.HERE = os.environ.get('CP_HERE', corpus.HERE); "
         "corpus.OUTDIR = os.environ['CP_OUT']; sys.argv = ['corpus.py'] + sys.argv[1:]; corpus.main()" % TOOLS)


def run(args, env, rust, cwd):
    e = dict(os.environ, **env)
    if rust:
        e.update(C2SCOPE_CORPUS_PROJ=env["CP_PROJ"], C2SCOPE_W8_ROOT=env["CP_ROOT"])
        if "CP_HERE" in env:
            e["C2SCOPE_CORPUS_HERE"] = env["CP_HERE"]
        cmd = [RS, "corpus"] + args
    else:
        cmd = [sys.executable, "-c", PYDRV] + args
    r = subprocess.run(cmd, capture_output=True, text=True, env=e, cwd=cwd)
    err = [l for l in r.stderr.strip().splitlines() if l.strip()]
    return r.returncode, r.stdout, err[-1] if err else ""


def main():
    tmp = tempfile.mkdtemp(prefix="corpus_rs_")
    proj = os.path.join(tmp, "proj")
    here = make_fixtures(proj)
    cases = []
    for side in ("py", "rs"):
        os.makedirs(os.path.join(tmp, side, "root", "work", "corpus"), exist_ok=True)
    O = lambda side, name: os.path.join(tmp, side, name)
    cases += [["fnv", "--image", os.path.join(SYS, "msvcrt.dll"), "--out", "{OUT}/fnv.jsonl"],
              ["f3", "--image", os.path.join(SYS, "msvcrt.dll")],                       # default out: OUTDIR/f3.jsonl
              ["fnv", "--out", "{OUT}/x.jsonl"],                                          # no --image
              ["f3", "--image", os.path.join(SYS, "nonexist.dll"), "--out", "{OUT}/y.jsonl"],
              ["mb", "--out", "{OUT}/mb.jsonl"],
              ["mb", "--root", os.path.join(proj, "mountandblade-decomp"), "--out", "{OUT}/sub/mb2.jsonl"],
              ["mb", "--root", os.path.join(tmp, "nope"), "--out", "{OUT}/mb3.jsonl"],
              ["spore", "--out", "{OUT}/spore.jsonl", "@here"],
              ["spore", "--out", "{OUT}/spore_fail.jsonl"],                               # the real HERE: no spore_resolve.py
              ["fnv", "--image", os.path.join(SYS, "msvcrt.dll"), "--out", "rel.jsonl"],  # makedirs('') bug
              ]
    for f in ("fnv.jsonl", "mb.jsonl", "spore.jsonl", "{ROOT}/work/corpus/f3.jsonl"):
        p = f if f.startswith("{") else "{OUT}/" + f
        cases += [["stats", p], ["export", p, "--out", "{OUT}/e1.json"], ["export", p, "--status", "matched,partial", "--out", "{OUT}/e2.json"],
                  ["maskcheck", p, "--n", "40"]]
    cases += [["export", "{OUT}/mb.jsonl"], ["stats", "f3"], ["maskcheck", "{OUT}/bad.jsonl", "-v", "--n", "30"],
              ["maskcheck", "{OUT}/bad.jsonl", "--n", "0"], ["stats"], ["maskcheck"], ["export", "nofile.jsonl"],
              [], ["-h"], ["bogus"], ["stats", "a", "b"], ["maskcheck", "x", "--n", "z"], ["--status"]]
    ok = bad = 0
    for args in cases:
        res = {}
        for side in ("py", "rs"):
            out, root = os.path.join(tmp, side, "out"), os.path.join(tmp, side, "root")
            os.makedirs(out, exist_ok=True)
            if args[:1] == ["maskcheck"] and "{OUT}/bad.jsonl" in args and not os.path.exists(os.path.join(out, "bad.jsonl")):
                lines = open(os.path.join(out, "fnv.jsonl")).read().splitlines()
                for k in range(1, len(lines), 3):
                    r = json.loads(lines[k])
                    r["mask"] = r["mask"][1:] + [[0, 2]]
                    if k % 2:
                        r["fixups"] = r["fixups"] + [1]
                    lines[k] = json.dumps(r)
                open(os.path.join(out, "bad.jsonl"), "w").write("\n".join(lines) + "\n")
            env = {"CP_PROJ": proj, "CP_OUT": os.path.join(root, "work", "corpus"), "CP_ROOT": root}
            a = [x.replace("{OUT}", out).replace("{ROOT}", root) for x in args if x != "@here"]
            if "@here" in args:
                env["CP_HERE"] = here
            rc, so, se = run(a, env, side == "rs", os.path.join(tmp, side))
            m = lambda t: t.replace(out, "<OUT>").replace(root, "<ROOT>")
            res[side] = (rc, m(so), m(se))
        files = {}
        for side in ("py", "rs"):
            for d, _, fs in os.walk(os.path.join(tmp, side)):
                for f in fs:
                    p = os.path.join(d, f)
                    files.setdefault(os.path.relpath(p, os.path.join(tmp, side)), {})[side] = \
                        open(p, "rb").read().replace(os.path.join(tmp, side).encode(), b"<T>")
        fdiff = [k for k, v in files.items() if v.get("py") != v.get("rs")]
        same = res["py"] == res["rs"] and not fdiff
        ok += same
        bad += not same
        if not same or VERBOSE:
            print("%s corpus %s" % ("ok  " if same else "DIFF", " ".join(args)))
        if not same:
            for side in ("py", "rs"):
                print("   %s: rc %s, err %r\n%s" % (side, res[side][0], res[side][2], res[side][1][:1500]))
            for k in fdiff:
                print("   file differs: %s" % k)
    print("corpus: %d/%d equal" % (ok, ok + bad))
    if "--keep" not in sys.argv:
        shutil.rmtree(tmp, ignore_errors=True)
    else:
        print("kept", tmp)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
