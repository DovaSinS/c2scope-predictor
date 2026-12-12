#!/usr/bin/env python3
"""Differential test of tools/il2c_lift.py against `c2scope il2c_lift` (the Rust port, crates/il2c: lift.rs, unit.rs).

Functions: x86 code of a few C:\\Windows\\SysWOW64 DLLs and the staged VS2010 / VS2012 binaries (lift2il_rs_diff's
starts: a `8b ff 55 8b ec` prologue or a call target, size to the next start, cap 1000). Each runs as
`lift DLL VA --size N` (plain, --partial, --outline, --c2 13.10), and through a temp corpus as `unit CORPUS VA`
(plain, --partial, --od; a /Od row) and `outline CORPUS VA`; then `check` (an empty pick here: its compile and score
need a VS2012 cl and are compared by tests/w8_score_rs_diff.py) and the CLI error paths. stdout, exit code and stderr must be equal (a traceback by its last line).

usage: python tests/il2c_lift_rs_diff.py [--quick] [-n PER_DLL] [--bin C2SCOPE] [--jobs J] [-v]"""
import json, os, random, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
sys.path.insert(0, os.path.join(HERE, "tests"))
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
JOBS = int(sys.argv[sys.argv.index("--jobs") + 1]) if "--jobs" in sys.argv else 8
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
PER = int(sys.argv[sys.argv.index("-n") + 1]) if "-n" in sys.argv else (4 if QUICK else 25)


def norm(s):
    """A traceback (a chained one too) as its first line and its last line."""
    s = s.replace("\r\n", "\n")
    k = s.find("Traceback (most recent call last):")
    if k < 0:
        return s
    last = [l for l in s[k:].split("\n") if l.strip()][-1]
    return s[:k] + "Traceback (most recent call last):\n" + last


def run(args, env=None):
    e = dict(os.environ, **(env or {}))
    res = []
    for cmd in ([sys.executable, os.path.join(TOOLS, "il2c_lift.py")], [RS, "il2c_lift"]):
        p = subprocess.run(cmd + args, capture_output=True, text=True, env=e, cwd=HERE, errors="replace")
        res.append((p.returncode, p.stdout.replace("\r\n", "\n"), norm(p.stderr)))
    return res


def report(name, r):
    same = r[0] == r[1]
    if VERBOSE or not same:
        print("  %-4s %s" % ("ok" if same else "DIFF", name[:150]), flush=True)
    if not same:
        import difflib
        for i, k in enumerate(("exit", "stdout", "stderr")):
            if r[0][i] != r[1][i]:
                print("    %s:" % k)
                print("\n".join(list(difflib.unified_diff(str(r[0][i]).splitlines(), str(r[1][i]).splitlines(),
                                                          "python", "rust", lineterm="", n=1))[:30]))
    return same


def main():
    import lift2il_rs_diff as L
    tmp = tempfile.mkdtemp(prefix="il2c_lift_rs_diff_")
    jobs = L.make_corpora(tmp, PER)          # [(corpus, va)], rows status matched, mask []
    rows = {}
    for c, va in jobs:
        for l in open(c).read().splitlines()[1:]:
            r = json.loads(l)
            rows[(c, r["va"])] = r
    cases = []
    for k, (c, va) in enumerate(jobs):
        r = rows[(c, va)]
        img = json.loads(open(c).readline())["image"]
        base = ["lift", img, va, "--size", str(r["size"])]
        cases += [("lift", base, None), ("lift --partial", base + ["--partial"], None)]
        if k % 3 == 0:
            cases += [("lift --outline", base + ["--outline"], None), ("lift --c2 13.10", base + ["--c2", "13.10"], None)]
        if k % 4 == 0:
            cases += [("unit", ["unit", c, va], {"C2_BUILD": "15.00"}), ("unit --od", ["unit", "--od", c, va], {"C2_BUILD": "15.00"}),
                      ("outline", ["outline", c, va], None)]
    print("il2c_lift parity: %d functions, %d cases (jobs %d)" % (len(jobs), len(cases), JOBS), flush=True)
    n = ok = 0
    tally = {}
    with ThreadPoolExecutor(JOBS) as ex:
        for (name, args, env), r in zip(cases, ex.map(lambda x: run(x[1], x[2]), cases)):
            n += 1
            ok += report("%s %s" % (name, " ".join(args[1:])), r)
            k = "ok" if r[0][0] == 0 else (r[0][2].strip().splitlines() or ["?"])[-1][:50]
            tally[name + ": " + k] = tally.get(name + ": " + k, 0) + 1
    print("functions: %d/%d equal" % (ok, n), flush=True)
    for k, v in sorted(tally.items(), key=lambda kv: -kv[1])[:25]:
        print("  %4d  %s" % (v, k))

    # EH: functions that link an fs:[0] frame (`64 a1 00 00 00 00` near the start), through the EH writers
    from w8_emit import Image
    rnd, eh = random.Random(5), []
    for dll in L.DLLS:
        p = dll if os.path.isabs(dll) else os.path.join(r"C:\Windows\SysWOW64", dll)
        if not os.path.exists(p):
            continue
        img = Image(p)
        st = L.starts(img)
        erows = [{"va": "%08x" % a, "size": min(1000, b - a), "mask": [], "status": "matched"} for a, b in zip(st, st[1:])
                 if b - a >= 16 and b"\x64\xa1\x00\x00\x00\x00" in img.data[img.off(a):img.off(a) + min(48, b - a)]]
        erows = rnd.sample(erows, min(PER * 4, len(erows)))
        cp = os.path.join(tmp, "eh_%s.jsonl" % os.path.basename(dll))
        with open(cp, "w") as f:
            f.write(json.dumps({"corpus": "sw", "image": p, "c2": "15.00", "flags": "/O2 /Oy- /GS- /EHsc"}) + "\n")
            for r in erows:
                f.write(json.dumps(r) + "\n")
        eh += [(cp, p, r) for r in erows]
    ecases = []
    for cp, p, r in eh:
        ecases += [("eh lift", ["lift", p, r["va"], "--size", str(r["size"])], None),
                   ("eh lift --partial", ["lift", p, r["va"], "--size", str(r["size"]), "--partial"], None),
                   ("eh unit --partial", ["unit", "--partial", cp, r["va"]], {"C2_BUILD": "15.00"})]
    print("EH: %d functions, %d cases" % (len(eh), len(ecases)), flush=True)
    etally = {}
    with ThreadPoolExecutor(JOBS) as ex:
        for (name, args, env), r in zip(ecases, ex.map(lambda x: run(x[1], x[2]), ecases)):
            n += 1
            ok += report("%s %s" % (name, " ".join(args[1:])), r)
            k = "ok" if r[0][0] == 0 else (r[0][2].strip().splitlines() or ["?"])[-1][:60]
            if r[0][0] == 0:
                o = r[0][1]
                ehw = sorted({x[1] for x in re.findall(r"^struct ((S0|L|N|P|EW)_[0-9a-f]{8})", o, 8)})
                k = "ok" + (" (EH %s)" % "/".join(ehw + (["try"] if "try {" in o else [])) if ehw or "try {" in o else "")
            etally[name + ": " + k] = etally.get(name + ": " + k, 0) + 1
    print("functions + EH: %d/%d equal" % (ok, n), flush=True)
    for k, v in sorted(etally.items(), key=lambda kv: -kv[1])[:40]:
        print("  %4d  %s" % (v, k))

    # a corpus of its own: /Od rows, a /TC row, flags in the head, statuses for check
    c0, va0 = jobs[0]
    head = json.loads(open(c0).readline())
    hand = os.path.join(tmp, "hand.jsonl")
    sel = [rows[j] for j in jobs[:8]]
    with open(hand, "w") as f:
        f.write(json.dumps(dict(head, flags="/O2 /Ob1")) + "\n")
        for q, r in enumerate(sel):
            r = dict(r, status="nomatch")
            if q % 3 == 1:
                r["flags"] = "/Od /Oy-"
            if q % 3 == 2:
                r["flags"] = "/O2 /TC"
            f.write(json.dumps(r) + "\n")
    m = mo = 0
    for r in sel:
        if r["va"] not in [x["va"] for x in sel]:
            continue
        for args in (["unit", hand, r["va"]], ["unit", hand, "0x" + r["va"].lstrip("0").upper()], ["unit", "--partial", hand, r["va"]]):
            m += 1
            mo += report(" ".join(args), run(args, {"C2_BUILD": "15.00"}))
    empty = os.path.join(tmp, "empty.jsonl")
    open(empty, "w").write("")
    badrow = os.path.join(tmp, "badrow.jsonl")
    open(badrow, "w").write(json.dumps(head) + "\n{bad\n")
    for args in ([], ["-h"], ["lift"], ["lift", "-h"], ["lift", head["image"], "zz", "--size", "10"],
                 ["lift", head["image"], va0, "--size", "x"], ["lift", "no_such.dll", va0, "--size", "16"],
                 ["lift", os.path.join(HERE, "README.md"), va0, "--size", "16"], ["nope", hand], ["unit"],
                 ["unit", hand], ["unit", hand, "ffffffff"], ["outline", hand], ["outline", hand, "12"],
                 ["unit", "no_such.jsonl", "0"], ["unit", empty, "0"], ["unit", badrow, "0"],
                 ["check", hand], ["check", hand, "--sample", "0"], ["check", hand, "--json", os.path.join(tmp, "x.json")],
                 ["unit", hand, va0, "--bogus"], ["unit", "--sample", "q", hand]):
        m += 1
        mo += report("cli %s" % " ".join(args), run(args))
    print("other: %d/%d equal" % (mo, m))
    print("il2c_lift parity: %d/%d" % (ok + mo, n + m))
    return 0 if ok + mo == n + m else 1


if __name__ == "__main__":
    sys.exit(main())
