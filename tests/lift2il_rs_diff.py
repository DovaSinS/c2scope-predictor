#!/usr/bin/env python3
"""Differential test: tools/lift2il.py against `c2scope lift2il` (stdout, exit code, the last stderr line of a traceback,
the whole stderr of an argparse error).

usage: python tests/lift2il_rs_diff.py [--quick] [--bin C2SCOPE] [-n PER_DLL] [-v]

Functions: x86 code of a few C:\\Windows\\SysWOW64 DLLs, starting at a `8b ff 55 8b ec` prologue or a call target, size
to the next start (cap 1000), written as temp corpora. Each is lifted under C2_BUILD 15.00 and 13.10 (the float types and
the fistp rule differ) four ways: `lift2il il` (Python in-process; Rust through the CLI) and the hidden
`c2scope lift2il _lift CORPUS VA PARTIAL MASK` (Lifter(.., mask, partial).run(), what il2c_lift drives) as partial,
and with the row's (empty) mask. A few `il` cases and the argparse error paths also go through lift2il.py itself.
`check` needs x86 compiles (none staged): not covered."""
import json, os, random, subprocess, sys, tempfile, traceback
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
PYCLI = [sys.executable, os.path.join(TOOLS, "lift2il.py")]
DLLS = ["kernelbase.dll", "msvcrt.dll", "user32.dll", "gdi32full.dll", "combase.dll", "shlwapi.dll", "advapi32.dll",
        "ole32.dll"]
# older MSVC builds (closer to the retail code lift2il is for): the staged VS2010 / VS2012 toolchains
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
VC10 = os.path.join(F4WORK, "tools", "vs2010", "Program Files", "Microsoft Visual Studio 10.0", "VC", "bin")
VC11 = os.path.join(F4WORK, "tools", "vs2012", "Program Files", "Microsoft Visual Studio 11.0", "VC", "bin")
DLLS += [os.path.join(VC10, f) for f in ("c2.dll", "c1xx.dll", "msvcr100.dll", "mspft80.dll")] + [os.path.join(VC11, "c2.dll")]
BUILDS = ["15.00", "13.10"]
MODES = [("il", None, None), ("partial", "1", "0"), ("mask", "0", "1")]


def last_line(e):
    s = traceback.format_exception_only(type(e), e)[-1].rstrip("\n")
    return s[len("lift2il."):] if s.startswith("lift2il.") else s


def worker(build, jobs_path, out_path):
    """In-process Python side, one C2_BUILD per process (lift2il reads it at import)."""
    os.environ["C2_BUILD"] = build
    sys.path.insert(0, TOOLS)
    import lift2il as L
    from w8_emit import Image
    imgs, res = {}, []
    for corpus, va, mode in json.load(open(jobs_path)):
        head, *rows = [json.loads(l) for l in open(corpus)]
        r = next(x for x in rows if x["va"] == va)
        img = imgs.get(head["image"]) or imgs.setdefault(head["image"], Image(head["image"]))
        try:
            if mode == "il":
                out = L.lift(img, int(va, 16), r["size"])
            else:
                import corpus as C
                out = L.Lifter(img, int(va, 16), r["size"], C.unpack(r["mask"]) if mode == "mask" else None,
                               partial=mode == "partial").run()
            res.append(["ok", "".join(l + "\n" for l in out)])
        except Exception as e:
            res.append(["exc", last_line(e)])
    json.dump(res, open(out_path, "w"))


def starts(img):
    """Function starts: prologues and call targets in the code sections."""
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


def make_corpora(tmp, per):
    sys.path.insert(0, TOOLS)
    from w8_emit import Image
    rnd, jobs = random.Random(17), []
    for dll in DLLS:
        p = dll if os.path.isabs(dll) else os.path.join(r"C:\Windows\SysWOW64", dll)
        if not os.path.exists(p):
            continue
        img = Image(p)
        st = starts(img)
        rows = [{"va": "%08x" % a, "size": min(1000, b - a), "mask": [], "status": "matched"}
                for a, b in zip(st, st[1:]) if b - a >= 4]
        rows = rnd.sample(rows, min(per, len(rows)))
        cp = os.path.join(tmp, "%d_%s.jsonl" % (len(jobs), os.path.basename(dll)))
        with open(cp, "w") as f:
            f.write(json.dumps({"corpus": "sw", "image": p, "c2": "15.00", "flags": "/O2 /Oy- /GS-"}) + "\n")
            for r in rows:
                f.write(json.dumps(r) + "\n")
        jobs += [(cp, r["va"]) for r in rows]
    return jobs


def rs(args, build):
    env = dict(os.environ, C2_BUILD=build)
    p = subprocess.run([RS, "lift2il"] + args, capture_output=True, text=True, env=env)
    return p.returncode, p.stdout, p.stderr


def main():
    quick = "--quick" in sys.argv
    verbose = "-v" in sys.argv
    per = int(sys.argv[sys.argv.index("-n") + 1]) if "-n" in sys.argv else (8 if quick else 45)
    n = [0, 0]
    with tempfile.TemporaryDirectory() as tmp:
        jobs = make_corpora(tmp, per)
        print("%d functions from %d DLLs" % (len(jobs), len(DLLS)))
        work = [(c, va, m) for c, va in jobs for m, _, _ in MODES]
        jp = os.path.join(tmp, "jobs.json")
        json.dump(work, open(jp, "w"))
        for build in BUILDS:
            op = os.path.join(tmp, "py_%s.json" % build)
            env = dict(os.environ, C2_BUILD=build)
            subprocess.run([sys.executable, os.path.abspath(__file__), "--worker", build, jp, op], check=True, env=env)
            want = json.load(open(op))
            if build == "15.00":
                raised = [(c, va) for (c, va, m), w in zip(work, want) if m == "mask" and w[0] == "exc"]

            def one(i):
                c, va, m = work[i]
                part, mask = next((p, k) for mm, p, k in MODES if mm == m)
                return rs(["il", c, va] if m == "il" else ["_lift", c, va, part, mask], build)

            with ThreadPoolExecutor(8) as ex:
                got = list(ex.map(one, range(len(work))))
            kinds = {}
            for (c, va, m), (wk, wv), (rc, out, err) in zip(work, want, got):
                if wk == "ok":
                    good = rc == 0 and out == wv and err == ""
                else:
                    good = rc == 1 and out == "" and err.rstrip("\n").split("\n")[-1] == wv
                    kinds[wv[:60]] = kinds.get(wv[:60], 0) + 1
                n[good] += 1
                if not good and (verbose or n[0] <= 10):
                    print("FAIL %s %s %s %s: py %s %r | rs rc=%d err=%r" % (build, os.path.basename(c), va, m, wk,
                          wv[-300:], rc, err[-300:]))
                    if wk == "ok" and rc == 0:
                        a, b = wv.split("\n"), out.split("\n")
                        k = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
                        print("   line %d\n   py %r\n   rs %r" % (k, a[k] if k < len(a) else None, b[k] if k < len(b) else None))
            print("C2_BUILD %s: %d/%d so far; %d lifted, %d raised; top: %s" % (build, n[1], sum(n),
                  sum(w[0] == "ok" for w in want), sum(kinds.values()), sorted(kinds.items(), key=lambda x: -x[1])[:6]))
            print("   not Unsupported: %s; partial-mode OPUNSUP lines: %d" % (
                  {k: v for k, v in kinds.items() if not k.startswith("Unsupported")},
                  sum(w[1].count(" OPUNSUP ") for w in want if w[0] == "ok")))

        # check on functions whose lifting raises (so il2c.trace_il, which needs x86 compiles, is never reached):
        # the pool filters, the sample step, the status lines, --json; a lifted one would go on to trace_il
        ck = os.path.join(tmp, "check.jsonl")
        with open(ck, "w") as f:
            f.write(json.dumps({"corpus": "sw", "image": json.loads(open(raised[0][0]).readline())["image"],
                                "c2": "15.00", "flags": "/O2"}) + "\n")
            img0 = json.loads(open(raised[0][0]).readline())["image"]
            for i, (c, va) in enumerate(x for x in raised if json.loads(open(x[0]).readline())["image"] == img0):
                r = next(json.loads(l) for l in list(open(c))[1:] if json.loads(l)["va"] == va)
                r.update(src="x.cpp", sym="f")
                if i % 7 == 3:
                    r["status"] = "unmatched"
                if i % 11 == 5:
                    del r["src"]
                f.write(json.dumps(r) + "\n")
        for args in (["check", ck, "--max-size", "600", "--sample", "9", "--jobs", "2", "--json", "J"],
                     ["check", ck, "--sample", "4"], ["check", ck, "--max-size", "1000", "--json", "J"],
                     ["check", ck, "--sample", "0"]):
            outs = []
            for cmd in (PYCLI + args, [RS, "lift2il"] + args):
                jp_ = os.path.join(tmp, "J")
                cmd = [jp_ if x == "J" else x for x in cmd]
                p = subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, C2_BUILD="15.00"))
                js = open(jp_).read() if os.path.exists(jp_) else None
                if js is not None:
                    os.remove(jp_)
                err = p.stderr.rstrip("\n").split("\n")[-1] if p.stderr.startswith("Traceback") else p.stderr
                outs.append((p.returncode, p.stdout, err, js))
            good = outs[0] == outs[1]
            n[good] += 1
            if not good or verbose:
                print("%s check %s:\n  py %r\n  rs %r" % ("ok" if good else "FAIL", args[2:], outs[0], outs[1]))

        # lift2il.py itself: a few il cases, the error paths, argparse
        c0, va0 = jobs[0]
        cli = [["il", c0, va0], ["il", c0, "0x" + va0.upper()], ["il", c0, va0.lstrip("0")], ["il", c0, "12345678"],
               ["il", c0], ["il", os.path.join(tmp, "nope.jsonl"), va0], [], ["il"], ["x", c0], ["il", c0, va0, "w"],
               ["il", c0, "--sample", "x"], ["il", c0, "--jobs"], ["--j", "1", "il", c0], ["-h"], ["il", "-h"],
               ["il", c0, va0, "--max", "3"], ["il", c0, "--", va0], ["--json=o", "il", c0, va0], ["il", c0, "-5"],
               ["il", "--bogus", c0, va0], ["il", c0, va0, "--sample=-3"], ["check"], ["il", c0, "--max-size", "-1", va0],
               ["-hX"], ["-h=x"], ["-h="], ["--help=x"], ["--he"], ["--=x", "il"], ["-hh-"], ["-hhh"], ["-x", "il", c0, va0],
               ["-s3", "il", c0], ["il", c0, "--", "--"], ["--", "il", c0, "--"], ["il", c0, va0, "--sample"],
               ["--sam=5", "il", c0, va0], ["il", c0, ""], ["il", "", va0], ["il", c0, va0, "--json", "-1"],
               ["il", c0, "--jobs", "-x"], ["il", "--", c0, va0], ["x", "--j"], ["il", c0, va0, "--sample", " 7"],
               ["il", c0, va0, "--sample", "1_0"], ["il", c0, va0, "--sample", "+3"], ["il", c0, va0, "--sample", "0x3"],
               ["il", c0, va0, "-1", "-2"], ["il", c0, "a b"], ["il", c0, va0, "--max-size"]]
        cli += [["il", c, va] for c, va in jobs[1:8]]
        for args in cli:
            p = subprocess.run(PYCLI + args, capture_output=True, text=True, env=dict(os.environ, C2_BUILD="15.00"))
            rc, out, err = rs(args, "15.00")
            if p.stderr.startswith("Traceback"):
                good = rc == p.returncode and out == p.stdout and err.rstrip("\n").split("\n")[-1] == p.stderr.rstrip("\n").split("\n")[-1]
            else:
                good = (rc, out, err) == (p.returncode, p.stdout, p.stderr)
            n[good] += 1
            if not good:
                print("FAIL cli %r: py rc=%d out=%r err=%r | rs rc=%d out=%r err=%r" % (args, p.returncode, p.stdout[-200:],
                      p.stderr[-300:], rc, out[-200:], err[-300:]))
    print("parity %d/%d" % (n[1], sum(n)))
    return 0 if n[0] == 0 else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        worker(*sys.argv[2:5])
    else:
        sys.exit(main())
