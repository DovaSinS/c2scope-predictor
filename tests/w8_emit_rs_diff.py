#!/usr/bin/env python3
"""Differential test: tools/w8_emit.py against `c2scope w8_emit` (crates/il2c/src/w8_emit.rs).

usage: python tests/w8_emit_rs_diff.py [--quick] [--bin C2SCOPE] [-n PER_DLL] [-v]

Functions: x86 code of a few C:\\Windows\\SysWOW64 DLLs and the staged VS2010 / VS2012 binaries, starting at a
`8b ff 55 8b ec` prologue or a call target, size to the next start (cap 1000), mask = corpus.Image.mask (the spore
fingerprint rule). Each is emitted by w8_emit.emit_one (Python in-process, w8_emit.MASKS set) and by the hidden
`c2scope w8_emit _emit IMAGE VA SIZE MASK` (the text and the summary fields of main's line). Python's restore_state
walks a set of register names (hash order): Rust gives CPython's order under PYTHONHASHSEED=0; a function whose
Python text differs between seeds counts as agreeing when Rust gives any of them (seed 0 first, the count of rows
that needed another seed is printed). The CLI (main: --list, --max-calls, --limit, a
missing fingerprint, --out) runs on a temporary fingerprints file through C2SCOPE_W8_IMAGE / C2SCOPE_W8_SPORE
(Python: the module's paths patched)."""
import json, os, random, subprocess, sys, tempfile, traceback
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
DLLS = ["kernelbase.dll", "msvcrt.dll", "user32.dll", "gdi32full.dll", "combase.dll", "shlwapi.dll", "advapi32.dll",
        "ole32.dll", "d3dx9_43.dll", "msvcr120.dll", "mfc140u.dll"]
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
VC10 = os.path.join(F4WORK, "tools", "vs2010", "Program Files", "Microsoft Visual Studio 10.0", "VC", "bin")
VC11 = os.path.join(F4WORK, "tools", "vs2012", "Program Files", "Microsoft Visual Studio 11.0", "VC", "bin")
DLLS += [os.path.join(VC10, f) for f in ("c2.dll", "c1xx.dll", "msvcr100.dll")] + [os.path.join(VC11, "c2.dll")]


def last_line(e):
    return traceback.format_exception_only(type(e), e)[-1].rstrip("\n")


def worker(jobs_path, out_path):
    sys.path.insert(0, TOOLS)
    import w8_emit
    imgs, res = {}, []
    w8_emit.MASKS = {}
    for path, va, size, mask in json.load(open(jobs_path)):
        img = imgs.get(path) or imgs.setdefault(path, w8_emit.Image(path))
        w8_emit.MASKS[va] = {s + k for s, n in mask for k in range(n)}
        try:
            t, fn = w8_emit.emit_one(img, va, size)
            res.append("%s\n## %d %d %d %d %s\n" % (t, len(fn.out), len(fn.slots), len(fn.callees), len(fn.globals),
                                                    dict(fn.skipped) if fn.skipped else "-"))
        except Exception as e:
            res.append("EXC " + last_line(e))
    json.dump(res, open(out_path, "w"))


def starts(img):
    out = set()
    for s in img.pe.sections:
        if not s.Characteristics & 0x20000000:
            continue
        b, raw = s.VirtualAddress + img.base, s.get_data()
        i = raw.find(b"\x8b\xff\x55\x8b\xec")
        while i >= 0:
            out.add(b + i)
            i = raw.find(b"\x8b\xff\x55\x8b\xec", i + 1)
        for i in range(len(raw) - 5):
            if raw[i] == 0xE8:
                t = b + i + 5 + int.from_bytes(raw[i + 1:i + 5], "little", signed=True)
                if b <= t < b + len(raw):
                    out.add(t)
    return sorted(out)


def make_jobs(per):
    sys.path.insert(0, TOOLS)
    import corpus
    rnd, jobs = random.Random(23), []
    for dll in DLLS:
        p = dll if os.path.isabs(dll) else os.path.join(r"C:\Windows\SysWOW64", dll)
        if not os.path.exists(p):
            continue
        img = corpus.Image(p)
        st = starts(img)
        rows = [(a, min(1000, b - a)) for a, b in zip(st, st[1:]) if b - a >= 4]
        for a, n in rnd.sample(rows, min(per, len(rows))):
            jobs.append((p, a, n, corpus.pack(img.mask(a, n))))
    return jobs


def rs(args, env=None):
    p = subprocess.run([RS, "w8_emit"] + args, capture_output=True, text=True, env=env)
    return p.returncode, p.stdout, p.stderr


def py_cli(args, image, spore, cwd, seed="0"):
    """w8_emit.main() with its paths patched (a child process, as the CLI runs)."""
    code = ("import sys; sys.path.insert(0, %r); import w8_emit as W, os; W.Image.__init__.__defaults__ = (%r,); "
            "W.SPORE = %r; W.FINGERPRINTS = os.path.join(W.SPORE, 'tools', 'ci', 'fingerprints.jsonl'); "
            "sys.argv = ['w8_emit.py'] + %r; W.main()" % (TOOLS, image, spore, args))
    p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=cwd,
                       env=dict(os.environ, PYTHONHASHSEED=seed))
    err = p.stderr.strip().splitlines()
    return p.returncode, p.stdout, err[-1] if err else ""


def main():
    quick = "--quick" in sys.argv
    verbose = "-v" in sys.argv
    per = int(sys.argv[sys.argv.index("-n") + 1]) if "-n" in sys.argv else (10 if quick else 60)
    ok = bad = hashdep = not0 = 0
    with tempfile.TemporaryDirectory() as tmp:
        jobs = make_jobs(per)
        jp = os.path.join(tmp, "jobs.json")
        json.dump(jobs, open(jp, "w"))
        want = []
        for seed in ("0", "1"):
            op = os.path.join(tmp, "py%s.json" % seed)
            subprocess.run([sys.executable, os.path.abspath(__file__), "--worker", jp, op], check=True,
                           env=dict(os.environ, PYTHONHASHSEED=seed))
            want.append(json.load(open(op)))
        print("%d functions" % len(jobs))

        def one(j):
            p, va, n, mask = j
            rc, out, err = rs(["_emit", p, "%x" % va, str(n), json.dumps(mask)])
            return out if rc == 0 else "EXC " + (err.strip().splitlines() or [""])[-1]
        with ThreadPoolExecutor(8) as ex:
            got = list(ex.map(one, jobs))
        for j, a, b, g in zip(jobs, want[0], want[1], got):
            seen = {a, b}
            if g not in seen:                    # more hash seeds for this function
                jq = os.path.join(tmp, "one.json")
                json.dump([j], open(jq, "w"))
                for seed in range(2, 40):
                    op = os.path.join(tmp, "one_out.json")
                    subprocess.run([sys.executable, os.path.abspath(__file__), "--worker", jq, op], check=True,
                                   env=dict(os.environ, PYTHONHASHSEED=str(seed)))
                    seen.add(json.load(open(op))[0])
                    if g in seen:
                        break
            if len(seen) > 1:
                hashdep += 1
            if g != a:
                not0 += 1
            if g in seen:
                ok += 1
            else:
                bad += 1
                print("DIFF %s %x size %d" % (os.path.basename(j[0]), j[1], j[2]))
                if verbose:
                    import difflib
                    print("".join(difflib.unified_diff(a.splitlines(True), g.splitlines(True), "py", "rs", n=2))[:3000])

        # the CLI on a temporary fingerprints file (the first DLL's sampled functions)
        p0 = jobs[0][0]
        rows = [j for j in jobs if j[0] == p0]
        spore = os.path.join(tmp, "spore")
        os.makedirs(os.path.join(spore, "tools", "ci"))
        with open(os.path.join(spore, "tools", "ci", "fingerprints.jsonl"), "w") as f:
            for _p, va, n, mask in rows:
                f.write(json.dumps({"va": "%08x" % va, "size": n, "mask": mask}) + "\n")
        lst = os.path.join(tmp, "list.json")
        json.dump(["%08x" % r[1] for r in rows[:6]] + ["00000010"], open(lst, "w"))
        cases = [["%08x" % rows[0][1], "%08x" % rows[1][1]], ["--list", lst], ["--list", lst, "--limit", "3"],
                 ["--list", lst, "--max-calls", "2"], ["--list", lst, "--max-calls", "5", "--min-calls", "1"],
                 ["--list", lst, "--limit", "-2"], ["00000010"], ["--bogus"], ["-h"]]
        env = dict(os.environ, C2SCOPE_W8_IMAGE=p0, C2SCOPE_W8_SPORE=spore)
        for k, c in enumerate(cases):
            for side in ("py", "rs"):
                d = os.path.join(tmp, "out_%s_%d" % (side, k))
                os.makedirs(d)
            rc, out, err = rs(c + ["--out", os.path.join(tmp, "out_rs_%d" % k)], env)
            rb = (rc, out, (err.strip().splitlines() or [""])[-1])
            for seed in range(12):               # the files are hash-seed dependent where the texts above were
                import shutil
                shutil.rmtree(os.path.join(tmp, "out_py_%d" % k))
                os.makedirs(os.path.join(tmp, "out_py_%d" % k))
                pa = py_cli(c + ["--out", os.path.join(tmp, "out_py_%d" % k)], p0, spore, tmp, str(seed))
                files = [sorted(os.listdir(os.path.join(tmp, "out_%s_%d" % (s, k)))) for s in ("py", "rs")]
                same_files = files[0] == files[1] and all(
                    open(os.path.join(tmp, "out_py_%d" % k, f), "rb").read() ==
                    open(os.path.join(tmp, "out_rs_%d" % k, f), "rb").read() for f in files[0])
                if same_files:
                    break
            if (pa[0], pa[1].replace("out_py", "out_XX"), pa[2]) == (rb[0], rb[1].replace("out_rs", "out_XX"), rb[2]) and same_files:
                ok += 1
            else:
                bad += 1
                print("CLI DIFF %s" % c)
                if verbose:
                    print(" py", pa, files[0])
                    print(" rs", rb, files[1])
    print("w8_emit: %d agree, %d differ (%d hash-seed dependent on the Python side; Rust = PYTHONHASHSEED=0 on all but %d)"
          % (ok, bad, hashdep, not0))
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        worker(sys.argv[2], sys.argv[3])
        sys.exit(0)
    sys.exit(main())
