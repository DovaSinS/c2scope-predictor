#!/usr/bin/env python3
"""Differential test of tools/opsites.py (through `symkeys.py sites|levers --asm-vs ORIG.s --asm-ours BUNDLE`, pure
Python: C2SCOPE_PY=1) against `c2scope symkeys sites|levers --asm-vs ... --asm-ours ...` (crates/symkeys/src/
opsites.rs): stdout, stderr's last line and the exit code equal. Cases: the saved bundles of tests/data/opsites (the
run_tests.py opsites17 cases, 17.00 and 14.00), every function of the chain17 / writeback17 / addr17 bundles against
its variant's listing (written as ORIG.s by opsites.write_orig), --asm-save, and with a compiler `opsites.py orig`
against `c2scope opsites orig` (the ORIG.s files equal). The .json.gz fixtures are unpacked to a temporary directory
first (the Rust port reads plain JSON).

usage: python tests/opsites_rs_diff.py [--quick] [--no-compile] [--bin C2SCOPE] [-v]"""
import gzip, json, os, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
VERBOSE = "-v" in sys.argv
O = os.path.join(HERE, "tests", "data", "opsites")
SK = os.path.join(HERE, "tools", "symkeys.py")
TIME = re.compile(r" in \d+\.\d s")       # levers' timings


def run(cmd, build):
    r = subprocess.run(cmd, capture_output=True, cwd=HERE, env=dict(os.environ, C2_BUILD=build, C2SCOPE_PY="1"))
    out = TIME.sub(" in T s", r.stdout.decode("utf-8", "replace").replace("\r\n", "\n"))
    err = r.stderr.decode("utf-8", "replace").replace("\r\n", "\n").strip().splitlines()
    return out, r.returncode, err[-1] if err else ""


def compare(name, py, rs):
    # stderr only on a failure (the pure-Python import warns that 17.00 has no 'scratch' events)
    same = py[:2] == rs[:2] and (py[1] == 0 or py[2] == rs[2])
    if not same and VERBOSE:
        import difflib
        print("\n".join(list(difflib.unified_diff(py[0].splitlines(), rs[0].splitlines(), "python", "rust", lineterm="", n=1))[:30]))
        print("    rc %s / %s\n    py err: %s\n    rs err: %s" % (py[1], rs[1], py[2][-300:], rs[2][-300:]))
    return name, same, py[0].count("\n"), py[1]


def unpack(tmp, name):
    dst = os.path.join(tmp, name[:-3])
    if not os.path.exists(dst):
        with gzip.open(os.path.join(O, name), "rb") as a, open(dst, "wb") as b:
            b.write(a.read())
    return dst


def main():
    quick = "--quick" in sys.argv
    sys.path.insert(0, os.path.join(HERE, "tools"))
    tmp = tempfile.mkdtemp(prefix="opsites_rs_diff")
    jobs = []      # (name, build, args after `symkeys`)
    for cmd in ("sites", "levers"):
        jobs.append(("intrin17 %s" % cmd, "17.00", [cmd, "--asm-ours", unpack(tmp, "intrin17.bundle.json.gz"), "--func",
                     "sse_sort_probe", "--asm-vs", os.path.join(O, "intrin17_flip.s"), "--top", "6"]))
    for build, tag in (("17.00", "probe17"), ("14.00", "probe14")):
        for fn in ("acc2", "acc3", "iacc"):
            for cmd in ("sites", "levers"):
                jobs.append(("%s %s %s" % (tag, fn, cmd), build, [cmd, "--asm-ours", unpack(tmp, tag + ".bundle.json.gz"), "--func", fn,
                             "--asm-vs", os.path.join(O, "%s_%s.s" % (tag, fn)), "--top", "3"]))
    jobs.append(("inffast17 levers --asm-keep", "17.00", ["levers", "--asm-ours", unpack(tmp, "inffast17.bundle.json.gz"), "--func",
                 "inflate_fast", "--asm-vs", os.path.join(O, "inffast17_dmask.s"), "--asm-keep", "--top", "3"]))
    jobs.append(("inffast17 levers --asm-all", "17.00", ["levers", "--asm-ours", unpack(tmp, "inffast17.bundle.json.gz"), "--func",
                 "inflate_fast", "--asm-vs", os.path.join(O, "inffast17_dmask.s"), "--asm-all", "--top", "2"]))
    jobs.append(("bytefield17 sites", "17.00", ["sites", "--asm-ours", unpack(tmp, "bytefield17.bundle.json.gz"), "--func", "bytefield",
                 "--asm-vs", os.path.join(O, "bytefield17.s")]))
    # errors: no such function, --from with --asm-vs
    jobs.append(("no function", "17.00", ["sites", "--asm-ours", unpack(tmp, "intrin17.bundle.json.gz"), "--func", "nosuch",
                 "--asm-vs", os.path.join(O, "intrin17_flip.s")]))
    # every function of a bundle against its variant's listing
    import opsites
    for name in ("chain17", "writeback17", "addr17")[:1 if quick else 3]:
        b = json.load(open(unpack(tmp, name + ".bundle.json.gz")))
        v = json.load(open(unpack(tmp, name + "_var.json.gz")))
        stem = lambda n: n.split("@")[0]
        ls = {stem(n): l for n, l in v["listings"].items()}
        for f in b["export"]:
            fn = f.get("name")
            if not fn or not (b["funcs"].get(fn) or {}).get("listing") or stem(fn) not in ls:
                continue
            s = os.path.join(tmp, "%s_%d.s" % (name, len(jobs)))
            opsites.write_orig(ls[stem(fn)], s, fn)
            jobs.append(("%s %s" % (name, stem(fn)[:40]), "17.00", ["sites", "--asm-ours", os.path.join(tmp, name + ".bundle.json"),
                         "--func", fn, "--asm-vs", s]))

    def one(j):
        name, build, args = j
        return compare(name, run([sys.executable, SK] + args, build), run([RS, "symkeys"] + args, build))
    n = ok = 0
    with ThreadPoolExecutor(8) as ex:
        for name, same, nl, rc in ex.map(one, jobs):
            n += 1
            ok += same
            print("  %-6s %-70s (%d lines, rc %d)" % ("ok" if same else "DIFF", name, nl, rc), flush=True)
    # --asm-save: the bundle written back
    sp, sr = os.path.join(tmp, "save_py.json"), os.path.join(tmp, "save_rs.json")
    base = ["sites", "--asm-ours", os.path.join(tmp, "bytefield17.bundle.json"), "--func", "bytefield", "--asm-vs",
            os.path.join(O, "bytefield17.s"), "--asm-save"]
    py, rs = run([sys.executable, SK] + base + [sp], "17.00"), run([RS, "symkeys"] + base + [sr], "17.00")
    same = py[0].replace(sp, "F") == rs[0].replace(sr, "F") and open(sp, "rb").read() == open(sr, "rb").read()
    n, ok = n + 1, ok + same
    print("  %-6s %-70s" % ("ok" if same else "DIFF", "--asm-save"))
    # opsites.py orig (a compile)
    if "--no-compile" not in sys.argv:
        for src, fn in ((os.path.join(O, "opsites_probe.cpp"), "acc2"), (os.path.join(O, "writeback17.cpp"), "")):
            if not fn:
                fn = "l_add_ps" if not quick else None
            if not fn:
                continue
            a, b = os.path.join(tmp, "orig_py.s"), os.path.join(tmp, "orig_rs.s")
            cl = ["--", "/O2", "/GS-"]
            py = run([sys.executable, os.path.join(HERE, "tools", "opsites.py"), "orig", src, "--func", fn, "--out", a] + cl, "17.00")
            rs = run([RS, "opsites", "orig", src, "--func", fn, "--out", b] + cl, "17.00")
            fa = open(a, "rb").read() if os.path.exists(a) else None
            fb = open(b, "rb").read() if os.path.exists(b) else None
            same = py[:2] == (rs[0].replace(b, a), rs[1]) and fa == fb and fa is not None
            if not same and VERBOSE:
                print("    py %r %r\n    rs %r %r" % (py, (fa or b"")[:300], rs, (fb or b"")[:300]))
            n, ok = n + 1, ok + same
            print("  %-6s %-70s (%d bytes)" % ("ok" if same else "DIFF", "orig %s %s" % (os.path.basename(src), fn), len(fa or b"")))
            for x in (a, b):
                if os.path.exists(x):
                    os.unlink(x)
    shutil.rmtree(tmp, ignore_errors=True)
    print("%d/%d cases agree" % (ok, n))
    return 0 if ok == n else 1


if __name__ == "__main__":
    sys.exit(main())
