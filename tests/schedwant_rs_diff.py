#!/usr/bin/env python3
"""Differential test: tools/schedwant.py and tools/c2sched17.py in pure Python (C2SCOPE_PY=1) against the Rust
front ends `c2scope schedwant` and `c2scope c2sched17` (cl 17.00 x64): stdout, exit code and written files equal.

usage: python tests/schedwant_rs_diff.py [--quick] [--bin C2SCOPE] [-v]

Cases: schedwant --from-keep on every kept compile under ../../../tmp/order_test (the game's functions, --asm-vs
orig.s; --depth 1 / --top 4 / --edges / --region on some); schedwant with a compile (tests/data/sched17 swmove
--want-src, --want-lex; ncol_temp/late.cpp); c2sched17 with a compile (report, --ready, --check, --predict, --raw,
--export and the export's check / predict, /favor:ATOM). --quick: the first 4 kept compiles only."""
import glob, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SW = os.path.join(HERE, "tools", "schedwant.py")
CS = os.path.join(HERE, "tools", "c2sched17.py")
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
OT = os.path.abspath(os.path.join(HERE, "..", "..", "..", "tmp", "order_test"))
VERBOSE = "-v" in sys.argv
N = [0, 0]


def run(cmd, env):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=HERE)
    return r.stdout, r.returncode, r.stderr


PTR = re.compile(rb"\b(?:0x)?[0-9a-f]{6,8}\b")
NUM = re.compile(rb"\b\d{7,10}\b")


def masked(b, raw=False):
    """Heap addresses (a node, the graph's first / tail tuple) differ between two compiles of the same source: a
    cached compile (Python) against a fresh one. Masked: hex words of 6-8 digits in the raw log, integers of 7+
    digits in the export."""
    if b is None:
        return b
    return PTR.sub(b"P", b) if raw else NUM.sub(b"N", PTR.sub(b"P", b))    # hex first: an all-digit address


def case(name, py_cmd, rs_cmd, files=(), raw=False):
    env_py = dict(os.environ, C2SCOPE_PY="1", C2_BUILD="17.00")
    env_rs = dict(os.environ, C2_BUILD="17.00")
    res = []
    for cmd, env in ((py_cmd, env_py), (rs_cmd, env_rs)):
        r = run(cmd, env)
        out = masked(r[0].encode(), True).decode() if raw else r[0]
        res.append(((out,) + r[1:], [masked(open(f, "rb").read()) if os.path.exists(f) else None for f in files]))
        for f in files:
            if os.path.exists(f):
                os.unlink(f)
    (py, fpy), (rs, frs) = res
    same = py[:2] == rs[:2] and fpy == frs
    N[0] += 1
    N[1] += same
    print("  %-6s %-90s (%d lines)" % ("ok" if same else "DIFF", name[:90], py[0].count("\n")), flush=True)
    if not same and VERBOSE:
        import difflib
        print("\n".join(list(difflib.unified_diff(py[0].splitlines(), rs[0].splitlines(), "python", "rust", lineterm="", n=1))[:40]))
        if py[1] != rs[1]:
            print("    rc python %d rust %d\n    py stderr: %s\n    rs stderr: %s" % (py[1], rs[1], py[2][-400:], rs[2][-400:]))
        if fpy != frs:
            print("    written files differ")


def main():
    # a fresh clone has no game image / order_test folder (they sit outside the repo): skip, don't fail
    for need in (OT,):
        if not os.path.exists(need):
            print("skip: %s not found (outside the repo, not shipped with it)" % need)
            return 0
    quick = "--quick" in sys.argv
    py = sys.executable
    # 1. schedwant --from-keep on the kept game compiles
    dirs = sorted(d for d in glob.glob(os.path.join(OT, "0x*")) if os.path.isfile(os.path.join(d, "keep", "c2trace.log")))
    for k, d in enumerate(dirs[:4] if quick else dirs):
        m = re.search(r"--func (\S+)", open(os.path.join(d, "schedwant.log"), errors="replace").readline())
        if not m:
            continue
        args = [os.path.join(d, "src.cpp"), "--func", m.group(1), "--asm-vs", os.path.join(d, "orig.s"), "--from-keep",
                os.path.join(d, "keep")]
        extra = ([], ["--depth", "1", "--top", "4"], ["--edges"], ["--region", "0"], ["--region", "1", "--top", "3"])[k % 5]
        case("schedwant --from-keep %s %s" % (os.path.basename(d), " ".join(extra)), [py, SW] + args + extra,
             [RS, "schedwant"] + args + extra)
    # 2. schedwant with a compile
    sw_a = os.path.join(HERE, "tests", "data", "sched17", "schedwant17.c")
    sw_b = os.path.join(HERE, "tests", "data", "sched17", "schedwant17b.c")
    late = os.path.join(HERE, "tests", "data", "ncol_temp", "late.cpp")
    lcl = ["--", "-O2", "-Ob1", "-EHsc", "-GS-"]
    for name, args in (("swmove --want-src", [sw_a, "--func", "swmove", "--want-src", sw_b, "--", "-O2"]),
                       ("swmove --want-src --edges --depth 1", [sw_a, "--func", "swmove", "--want-src", sw_b, "--edges",
                                                                "--depth", "1", "--", "-O2"]),
                       ("swmove --want-lex", [sw_a, "--func", "swmove", "--region", "0", "--want-lex", "1,3,2,4", "--", "-O2"]),
                       ("late pick --want-src", [late, "--func", "pick", "--want-src", late, "--region", "0"] + lcl),
                       ("late pick --want-lex", [late, "--func", "pick", "--region", "0", "--want-lex", "2,1"] + lcl),
                       ("no --asm-vs", [late, "--func", "pick"] + lcl)):
        case("schedwant " + name, [py, SW] + args, [RS, "schedwant"] + args)
    # 3. c2sched17 with a compile, and its export
    exp = os.path.join(tempfile.gettempdir(), "schedwant_rs_diff_export.json")
    for src, func, cl in ((sw_a, "swmove", ["-O2"]), (late, "", lcl[1:]), (sw_a, "swmove", ["-O2", "-favor:ATOM"])):
        tag = "%s %s %s" % (os.path.basename(src), func, " ".join(cl))
        base = [src, "--func", func]
        for opt in ([], ["--ready"], ["--check"], ["--predict"], ["--il"], ["--raw"]):
            if opt == ["--raw"] and src == late:
                continue
            case("c2sched17 %s %s" % (" ".join(opt), tag), [py, CS] + base + opt + ["--"] + cl,
                 [RS, "c2sched17"] + base + opt + ["--"] + cl, raw=opt == ["--raw"])
        for opt in ([], ["--il"]):
            case("c2sched17 --export %s %s" % (" ".join(opt), tag), [py, CS] + base + opt + ["--export", exp, "--"] + cl,
                 [RS, "c2sched17"] + base + opt + ["--export", exp, "--"] + cl, files=[exp])
        subprocess.run([py, CS] + base + ["--il", "--export", exp, "--"] + cl, capture_output=True,
                       env=dict(os.environ, C2SCOPE_PY="1", C2_BUILD="17.00"), cwd=HERE)
        for opt in ([], ["--predict"]):
            case("c2sched17 EXPORT %s %s" % (" ".join(opt), tag), [py, CS, exp] + opt, [RS, "c2sched17", exp] + opt)
        os.unlink(exp)
    print("%d/%d cases agree" % (N[1], N[0]))
    return 0 if N[0] == N[1] else 1


if __name__ == "__main__":
    sys.exit(main())
