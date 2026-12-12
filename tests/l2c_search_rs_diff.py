#!/usr/bin/env python3
"""Differential test of tools/l2c_search.py against `c2scope l2c_search` (the Rust port, crates/il2c/src/search.rs).

The rewrites: every lifted text of a sample (lift2il_rs_diff's functions, lifted by `c2scope il2c_lift`, whose
parity tests/il2c_lift_rs_diff.py checks) through l2c_search.variants (all families, then each alone) and
`c2scope l2c_search --variants`: same tags, same texts. The search: rows that do not lift (UNSUPPORTED lines, the
--json file), --from, and the CLI's errors. A row that lifts is compiled and scored (w8_score / lbench / w8_diff,
ported in crates/il2c/src/w8.rs); that needs a VS2012 cl, so it is compared by tests/w8_score_rs_diff.py, not here.

usage: python tests/l2c_search_rs_diff.py [--quick] [-n PER_DLL] [--bin C2SCOPE] [--jobs J] [-v]"""
import json, os, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
sys.path.insert(0, os.path.join(HERE, "tests"))
sys.path.insert(0, TOOLS)
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
JOBS = int(sys.argv[sys.argv.index("--jobs") + 1]) if "--jobs" in sys.argv else 8
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
PER = int(sys.argv[sys.argv.index("-n") + 1]) if "-n" in sys.argv else (4 if QUICK else 20)
FAMS = ["alias,swap,cmp,decl", "swap", "cmp", "decl", "alias", "swap,alias"]


def norm(s):
    s = s.replace("\r\n", "\n")
    k = s.find("Traceback (most recent call last):")
    if k < 0:
        return s
    last = [l for l in s[k:].split("\n") if l.strip()][-1]
    return s[:k] + "Traceback (most recent call last):\n" + last


def run(args, json_out=None):
    res = []
    for cmd in ([sys.executable, os.path.join(TOOLS, "l2c_search.py")], [RS, "l2c_search"]):
        if json_out and os.path.exists(json_out):
            os.remove(json_out)
        p = subprocess.run(cmd + args, capture_output=True, text=True, cwd=HERE, errors="replace")
        j = open(json_out, "rb").read() if json_out and os.path.exists(json_out) else None
        res.append((p.returncode, p.stdout.replace("\r\n", "\n"), norm(p.stderr), j))
    return res


def report(name, r):
    same = r[0] == r[1]
    if VERBOSE or not same:
        print("  %-4s %s" % ("ok" if same else "DIFF", name[:150]), flush=True)
    if not same:
        for i, k in enumerate(("exit", "stdout", "stderr", "json")):
            if r[0][i] != r[1][i]:
                print("    %s:\n      py %r\n      rs %r" % (k, str(r[0][i])[:600], str(r[1][i])[:600]))
    return same


def main():
    import lift2il_rs_diff as L
    import l2c_search
    tmp = tempfile.mkdtemp(prefix="l2c_search_rs_diff_")
    jobs = L.make_corpora(tmp, PER)

    def lift(j):
        c, va = j
        p = subprocess.run([RS, "il2c_lift", "unit", c, va], capture_output=True, text=True, errors="replace",
                           env=dict(os.environ, C2_BUILD="15.00"))
        return p.returncode, p.stdout.replace("\r\n", "\n")

    with ThreadPoolExecutor(JOBS) as ex:
        lifted = list(ex.map(lift, jobs))
    texts = [t for rc, t in lifted if rc == 0]
    fails = [j for j, (rc, _) in zip(jobs, lifted) if rc != 0]
    print("l2c_search parity: %d functions, %d lifted, %d not" % (len(jobs), len(texts), len(fails)), flush=True)

    # the rewrites
    n = ok = nv = 0
    tags = {}
    for k, t in enumerate(texts):
        tp = os.path.join(tmp, "t%d.cpp" % k)
        open(tp, "w").write(t)
        for fam in FAMS:
            want = [json.dumps([tag[0], tag[1], v]) for tag, v in l2c_search.variants(open(tp).read(), tuple(fam.split(",")))]
            p = subprocess.run([RS, "l2c_search", "--variants", tp, fam], capture_output=True, text=True, errors="replace")
            got = p.stdout.replace("\r\n", "\n").splitlines()
            n += 1
            nv += len(want)
            if fam == FAMS[0]:
                for w in want:
                    tg = json.loads(w)[0]
                    tags[tg] = tags.get(tg, 0) + 1
            same = p.returncode == 0 and got == want
            ok += same
            if not same or VERBOSE:
                print("  %-4s variants %s %s (%d / %d)" % ("ok" if same else "DIFF", tp, fam, len(want), len(got)))
                if not same:
                    for a, b in zip(want, got):
                        if a != b:
                            print("    py %s\n    rs %s" % (a[:300], b[:300]))
                            break
                    if p.stderr:
                        print("    " + p.stderr[-300:])
    print("variants: %d/%d texts x families equal (%d variants: %s)" % (
        ok, n, nv, ", ".join("%s %d" % kv for kv in sorted(tags.items()))), flush=True)

    # the search on rows that do not lift, and the CLI
    m = mo = 0
    by = {}
    for c, va in fails:
        by.setdefault(c, []).append(va)
    for c, vas in by.items():
        jo = os.path.join(tmp, "out.json")
        for args in ([c] + vas[:6], [c] + vas[:3] + ["--json", jo, "--jobs", "1"], [c, "--rounds", "1", vas[0]]):
            m += 1
            r = run(args, jo if "--json" in args else None)
            if "--jobs" not in args:            # a pool of 4: lines in the order the workers finish
                r = [(x[0], sorted(x[1].split("\n")[:-2]), x[1].split("\n")[-2:]) + x[2:] for x in r]
            mo += report(" ".join(args), r)
        frm = os.path.join(tmp, "from.jsonl")
        with open(frm, "w") as f:
            for q, va in enumerate(vas[:5]):
                f.write(json.dumps({"va": va, "status": "DIFF" if q != 1 else "MATCH", "ins": 50.0 + q}) + "\n")
            f.write(json.dumps({"va": "nope", "status": "DIFF", "ins": 99}) + "\n")
        for args in ([c, "--from", frm, "--jobs", "1"], [c, "--from", frm, "--min-ins", "51.5", "--jobs", "1"]):
            m += 1
            mo += report(" ".join(args), run(args))
    c0, va0 = jobs[0]
    head = json.loads(open(c0).readline())
    bad = os.path.join(tmp, "bad.jsonl")
    with open(bad, "w") as f:
        f.write(json.dumps(dict(head, image=os.path.join(tmp, "no_such.dll"))) + "\n")
        f.write(json.dumps({"va": "00401000", "size": 16, "mask": [], "status": "matched"}) + "\n")
        f.write(json.dumps({"va": "zz", "size": 16, "mask": [], "status": "matched"}) + "\n")
        f.write(json.dumps({"va": "00401010", "mask": [], "status": "matched"}) + "\n")
    noc2 = os.path.join(tmp, "noc2.jsonl")
    with open(noc2, "w") as f:
        f.write(json.dumps({k: v for k, v in head.items() if k != "c2"}) + "\n")
        f.write(json.dumps({"va": "00401000", "size": 16, "mask": [], "status": "matched"}) + "\n")
    frm_none = os.path.join(tmp, "from_none.jsonl")
    open(frm_none, "w").write(json.dumps({"va": va0, "status": "DIFF", "ins": None}) + "\n")
    empty = os.path.join(tmp, "empty.jsonl")
    open(empty, "w").write("")
    for args in ([], ["-h"], ["--rounds", "x", c0], [c0, "--min-ins", "q"], [c0, "--families"], [c0, va0, "--bogus"],
                 [c0, "--rounds", "2", va0, "--jobs", "3", va0], [c0], ["--rounds", "2", c0], ["no_such.jsonl"],
                 [empty], [c0, "ffffffff"], [c0, "--from", "no_such.jsonl"], [c0, "--from", frm_none],
                 [bad, "00401000", "zz", "00401010", "--jobs", "1"], [noc2, "00401000"], [noc2],
                 [bad, "00401000", "--jobs", "0"], [bad, "--jobs", "0"], [c0, "--min-ins=1e3", "--from", frm_none]):
        m += 1
        mo += report("cli %s" % " ".join(args), run(args))
    print("search + cli: %d/%d equal" % (mo, m))
    print("l2c_search parity: %d/%d" % (ok + mo, n + m))
    return 0 if ok + mo == n + m else 1


if __name__ == "__main__":
    sys.exit(main())
