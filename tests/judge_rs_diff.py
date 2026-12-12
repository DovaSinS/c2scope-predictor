#!/usr/bin/env python3
"""Differential test: tools/judge.py against `c2scope judge` (crates/judge/src/judge.rs, judge_cli.rs).

1. Jobs from real x86 code (functions of a few C:\\Windows\\SysWOW64 DLLs, decoded with capstone, as judge.py
   export writes them): each function against itself, against its neighbour, and judge.py's own `mutants` of it.
   Python: judge.judge_job in-process; Rust: `c2scope judge run` (one process per job). Every result dict must be
   equal (an ERROR row, a Python exception, compares its verdict only). The mutants files must be equal too.
2. Listings: tests/data C files compiled by VS2012's x86 cl (/FAsc; VS8_ROOT), each function judged as
   `--listing OURS.asm --asm-vs ORIG.s [--show]` against the capstone text of the /O1 and the /O2 compile's
   bytes, and `export` / `hints` on rows of them (stdout, exit code, the files).
3. CLI errors and the x64 refusal.

Known deviation: judge.py walks a block's incoming edges from a set (hash-seed order); Rust in insertion order.

usage: python tests/judge_rs_diff.py [--bin C2SCOPE] [--per N] [-v]"""
import json, os, random, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
sys.path.insert(0, TOOLS)
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
PER = int(sys.argv[sys.argv.index("--per") + 1]) if "--per" in sys.argv else 60
VERBOSE = "-v" in sys.argv
DLLS = ["kernelbase.dll", "user32.dll", "msvcrt.dll", "gdi32full.dll", "ole32.dll", "msvcp_win.dll", "shell32.dll"]
F4WORK = os.environ.get("F4_WORK") or os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # game\, f4check\, claims\ live here
VS = os.path.join(F4WORK, "tools", "vs2012", "Program Files", "Microsoft Visual Studio 11.0")
OK, BAD = [0], [0]


def check(name, a, b):
    if a == b:
        OK[0] += 1
        if VERBOSE:
            print("  ok   %s" % name)
        return
    BAD[0] += 1
    print("  DIFF %s\n    python %s\n    rust   %s" % (name, str(a)[:600], str(b)[:600]), flush=True)


def last(s):
    s = (s or "").replace("\r\n", "\n")
    k = s.find("Traceback (most recent call last):")
    if k < 0:
        return s
    return s[:k] + "Traceback: " + [l for l in s[k:].split("\n") if l.strip()][-1]


def funcs_of(path, per, rnd):
    import pefile, capstone
    pe = pefile.PE(path, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    out = []
    for s in pe.sections:
        if not s.Characteristics & 0x20000000:
            continue
        b, raw = s.VirtualAddress + base, s.get_data()
        st = []
        i = raw.find(b"\x8b\xff\x55\x8b\xec")
        while i >= 0:
            st.append(i)
            i = raw.find(b"\x8b\xff\x55\x8b\xec", i + 1)
        for i in rnd.sample(st, min(per, len(st))):
            ins = []
            for x in md.disasm(raw[i:i + 3000], b + i):
                ins.append([x.address, x.mnemonic, x.op_str])
                if x.mnemonic.startswith("ret") or len(ins) > 300:
                    nb = raw[x.address - b + x.size:x.address - b + x.size + 1]
                    if nb in (b"\xcc", b"\x90") or len(ins) > 300:
                        break
            out.append(("%s_%08x" % (os.path.basename(path).split(".")[0], ins[0][0]), ins, base))
        break
    return out


def job(jid, ours, orig, base, func):
    return dict(id=jid, func=func, image=[base, base + 0x10000000],
                ours=[[a, mn, ops, None, "%s %s" % (mn, ops)] for a, mn, ops in ours],
                frame=[], orig=[[a, mn, ops] for a, mn, ops in orig])


def py_judge(J, j):
    try:
        return json.loads(json.dumps(J.judge_job(j)))
    except BaseException as e:
        return dict(id=j["id"], verdict="ERROR", reason=type(e).__name__)


def rs(args, inp=None, env=None):
    p = subprocess.run([RS] + args, capture_output=True, text=True, input=inp, cwd=HERE, env=env, errors="replace")
    return p.returncode, p.stdout.replace("\r\n", "\n"), last(p.stderr)


def py(args, env=None):
    env = dict(env or os.environ, PYTHONUTF8="1")
    p = subprocess.run([sys.executable, os.path.join(TOOLS, "judge.py")] + args, capture_output=True, text=True,
                       cwd=HERE, env=env, errors="replace")
    return p.returncode, p.stdout.replace("\r\n", "\n"), last(p.stderr)


def compare_runs(J, tmp, jobs, tag):
    path = os.path.join(tmp, tag + ".jsonl")
    with open(path, "w") as f:
        for j in jobs:
            f.write(json.dumps(j) + "\n")
    out = os.path.join(tmp, tag + ".rs.jsonl")
    rc, so, se = rs(["judge", "run", path, "-o", out, "--jobs", "8"])
    got = {}
    for l in open(out):
        r = json.loads(l)
        got[r["id"]] = r
    import collections
    cnt = collections.Counter()
    for j in jobs:
        a = py_judge(J, j)
        b = got.get(j["id"])
        cnt[a["verdict"]] += 1
        if a["verdict"] == "ERROR" or (b and b.get("verdict") == "ERROR"):
            check("%s %s (verdict)" % (tag, j["id"]), a["verdict"], b and b["verdict"])
        else:
            check("%s %s" % (tag, j["id"]), a, b)
    print("%s: %d jobs, python verdicts %s; run stdout %r" % (tag, len(jobs), dict(cnt), so.strip()), flush=True)
    return path


def listing_cases(tmp):
    """VS2012 x86 /FAsc listings of tests/data C files; orig.s from the /O1 and /O2 compiles' bytes."""
    import capstone, judge, tsweep, c2trace
    if not os.path.isdir(VS):
        print("listings: no VS2012 at %s, skipped" % VS)
        return
    env = dict(os.environ, VS8_ROOT=VS)
    env.pop("C2_BUILD", None)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    srcs = sorted(f for f in os.listdir(os.path.join(HERE, "tests", "data")) if f.endswith(".c"))[:14]
    rows = []
    for src in srcs:
        lst = {}
        for fl in ("/O1", "/O2"):
            d = os.path.join(tmp, "l", src + fl.strip("/"))
            os.makedirs(d, exist_ok=True)
            subprocess.run([sys.executable, os.path.join(TOOLS, "msvc.py"), "cl", "/nologo", "/c", fl, "/FAsc",
                            "/Fa" + d + "\\", "/Fo" + d + "\\", os.path.join(HERE, "tests", "data", src)],
                           capture_output=True, text=True, env=env, cwd=d)
            asm = os.path.join(d, src[:-2] + ".cod")
            if os.path.exists(asm):
                lst[fl] = asm
        if len(lst) < 2:
            continue
        text = open(lst["/O2"], errors="replace").read()
        for fn in re.findall(r"^(_\w+)\s+PROC", text, re.M)[:6]:
            for fl in ("/O1", "/O2"):
                try:
                    li = tsweep.listing_instrs(lst[fl], fn)
                except BaseException:
                    continue
                if li.decoded is None:
                    continue
                code = b""
                body = open(lst[fl], errors="replace").read()
                i, j = c2trace.listing_proc(body, fn)
                for ln in body[i:j].splitlines():
                    m = re.match(r"^(?:\s+[0-9a-f]{5})?\t([0-9a-f]{2}(?: [0-9a-f]{2})*)", ln)
                    if m:
                        code += bytes.fromhex(m.group(1).replace(" ", ""))
                origp = os.path.join(tmp, "%s_%s%s.s" % (src, fn, fl.strip("/")))
                with open(origp, "w") as f:
                    for x in md.disasm(code, 0x401000):
                        f.write("%x %s %s\n" % (x.address, x.mnemonic, x.op_str))
                for show in ([], ["--show"]):
                    args = ["--listing", lst["/O2"], "--func", fn, "--asm-vs", origp] + show
                    check("listing %s %s vs %s %s" % (src, fn, fl, show), py(args, env), rs(["judge"] + args, env=env))
                rows.append(dict(id="t_%x" % (len(rows) + 0x401000), func=fn, asm=lst["/O2"], orig=origp))
    rows.append(dict(id="t_missing", func="_nope", asm=os.path.join(tmp, "no.asm"), orig=os.path.join(tmp, "no.s")))
    if rows:
        rows.append(dict(rows[0], id="t_noproc", func="_no_such_function"))
    rp = os.path.join(tmp, "rows.jsonl")
    with open(rp, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    symf = os.path.join(tmp, "syms.txt")
    with open(symf, "w") as f:
        f.write("00402000 _rand\n0x00403000 _memset junk\n")
    for extra in ([], ["--symbols", symf], ["--symbols", "t=" + symf]):
        a = py(["export", rp, "-o", rp + ".py"] + extra, env)
        b = rs(["judge", "export", rp, "-o", rp + ".rs"] + extra, env=env)
        check("export %s (stdout)" % extra, a, b)
        pa = [json.loads(l) for l in open(rp + ".py")]
        pb = [json.loads(l) for l in open(rp + ".rs")]
        check("export %s (%d jobs)" % (extra, len(pa)), pa, pb)
    # judged exports, then hints
    J = judge
    res = [py_judge(J, j) for j in pa]
    out = os.path.join(tmp, "res.jsonl")
    with open(out, "w") as f:
        for r in res:
            f.write(json.dumps(r) + "\n")
    rsout = os.path.join(tmp, "res.rs.jsonl")
    rs(["judge", "run", rp + ".rs", "-o", rsout, "--jobs", "4"])
    got = {json.loads(l)["id"]: json.loads(l) for l in open(rsout)}
    for r in res:
        check("export job %s" % r["id"], r, got.get(r["id"]) if r["verdict"] != "ERROR" else r)
    for extra in ([], ["--project", "t"], ["--project", "zz"]):
        a = py(["hints", out, "--out", os.path.join(tmp, "hpy")] + extra)
        b = rs(["judge", "hints", out, "--out", os.path.join(tmp, "hrs")] + extra)
        check("hints %s" % extra, a[0:2], (b[0], b[1].replace("hrs", "hpy")))
    fa = sorted(os.listdir(os.path.join(tmp, "hpy"))) if os.path.isdir(os.path.join(tmp, "hpy")) else []
    fb = sorted(os.listdir(os.path.join(tmp, "hrs"))) if os.path.isdir(os.path.join(tmp, "hrs")) else []
    check("hints files", fa, fb)
    for f in fa:
        if f in fb:
            check("hints file %s" % f, open(os.path.join(tmp, "hpy", f)).read(), open(os.path.join(tmp, "hrs", f)).read())


def cli_cases(tmp):
    env = dict(os.environ)
    env.pop("C2_BUILD", None)
    for args in (["--func"], ["x.cpp"], ["--listing", "x"], ["mutants"], ["export", "r"], ["run"], ["hints", "r"],
                 ["run", "x", "-o", os.path.join(tmp, "o"), "--jobs", "z"], ["mutants", "-h"], ["export", "-h"],
                 ["hints", "-h"], ["run", "-h"], ["--c2", "17.00", "x.cpp", "--func", "f", "--asm-vs", "x"]):
        a, b = py(args, env), rs(["judge"] + args, env=env)
        check("cli %s" % args, a, b)


def main():
    import judge as J
    rnd = random.Random(17)
    tmp = tempfile.mkdtemp(prefix="judge_rs_")
    fns = []
    for d in DLLS:
        p = os.path.join(r"C:\Windows\SysWOW64", d)
        if os.path.exists(p):
            fns += funcs_of(p, PER, rnd)
    print("%d functions" % len(fns), flush=True)
    names = ["?f@@YAHH@Z", "?g@@YAXPAH@Z", "?h@@YANN@Z", "?m@C@@QAEHH@Z", "_f@8", "@f@8", None, "?k@@YA_JH@Z"]
    base_jobs = []
    for k, (jid, ins, base) in enumerate(fns):
        base_jobs.append(job(jid + "_self", ins, ins, base, names[k % len(names)]))
        if k + 1 < len(fns):
            nid, nins, nbase = fns[k + 1]
            base_jobs.append(job(jid + "_next", ins, nins, base, names[(k + 3) % len(names)]))
    p = compare_runs(J, tmp, base_jobs, "base")
    a = subprocess.run([sys.executable, os.path.join(TOOLS, "judge.py"), "mutants", p, "-o", p + ".mpy"],
                       capture_output=True, text=True)
    b = rs(["judge", "mutants", p, "-o", p + ".mrs"])
    check("mutants stdout", a.stdout.replace("\r\n", "\n"), b[1])
    check("mutants file", open(p + ".mpy").read(), open(p + ".mrs").read())
    ms = [json.loads(l) for l in open(p + ".mpy")]
    compare_runs(J, tmp, ms, "mutants")
    listing_cases(tmp)
    cli_cases(tmp)
    print("judge: %d/%d equal" % (OK[0], OK[0] + BAD[0]))
    return 1 if BAD[0] else 0


if __name__ == "__main__":
    sys.exit(main())
