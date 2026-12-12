#!/usr/bin/env python3
"""Differential test: tools/c2ltcg.py against `c2scope c2ltcg` (crates/trace/src/ltcg.rs).

Inputs: tests/data/ltcg17_a.cpp + ltcg17_b.cpp (and ltcg_a.c / ltcg_b.c as C++) built with cl 17.00 x64 (--c2 17.00,
the one traced toolchain installed): `asm` (whole listing, --func, --out DIR with its map / listing / .s files, --export,
a missing function, a source that does not compile), the traced subcommands through the link (regs and scratch = the
c2ncol report, il, raw, tsweep over a template), and the CLI errors. stdout, exit code and stderr's last line must be
equal; heap addresses in il / raw output and the temp directory are masked.

Python runs with C2SCOPE_PY=1: without it, on Windows x64 with tools/c2rs/target/release/c2scope.exe built,
c2trace.run_trace hands the compile to `c2scope trace run`, which ignores c2ltcg's run_tool patch (a Python bug: the
traced subcommands then trace <main> alone, no /GL, no link).

usage: python tests/c2ltcg_rs_diff.py [--bin C2SCOPE] [-v]"""
import os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
VERBOSE = "-v" in sys.argv
DATA = os.path.join(HERE, "tests", "data")
A, B = os.path.join(DATA, "ltcg17_a.cpp"), os.path.join(DATA, "ltcg17_b.cpp")
OK = [0, 0]


def last(s):
    s = s.replace("\r\n", "\n").strip()
    return s.splitlines()[-1] if s else ""


def mask(s, tmp):
    s = s.replace("\r\n", "\n").replace(tmp, "TMP")
    s = re.sub(r"c2ltcg_\w{8}", "c2ltcg_X", s)
    return s


def run(name, args, tmp, hexmask=False, files=None):
    res = []
    for k, cmd in enumerate(([sys.executable, os.path.join(TOOLS, "c2ltcg.py")], [RS, "c2ltcg"])):
        env = dict(os.environ)
        env.pop("C2_BUILD", None)
        env.pop("C2TRACE_FUNC", None)
        if k == 0:
            env["C2SCOPE_PY"] = "1"
        a = [x.replace("{K}", "py" if k == 0 else "rs") for x in args]
        p = subprocess.run(cmd + a, capture_output=True, text=True, cwd=HERE, env=env, errors="replace")
        out = mask(p.stdout.replace(os.path.join(tmp, "py" if k == 0 else "rs"), "KEEP"), tmp)
        if hexmask:
            out = re.sub(r"\b[0-9a-f]{6,16}\b", "H", out)
            out = re.sub(r"(?m)^# thread \d+\n", "", out)       # link /LTCG's code generation threads: run-dependent
        got = [p.returncode, out, last(p.stderr).replace("\\py\\\\", "K").replace("\\rs\\\\", "K")]
        for f in files or ():
            fp = os.path.join(tmp, "py" if k == 0 else "rs", f)
            got.append(re.sub(rb"Timestamp is .*", b"T", open(fp, "rb").read()) if os.path.exists(fp) else None)
        res.append(got)
    ok = res[0] == res[1]
    OK[0 if ok else 1] += 1
    print("%s %s" % ("ok  " if ok else "DIFF", name))
    if not ok or VERBOSE:
        for i, (x, y) in enumerate(zip(*res)):
            if x != y:
                print("   field %d: py %r\n             rs %r" % (i, str(x)[:1500], str(y)[:1500]))


def main():
    tmp = tempfile.mkdtemp(prefix="c2ltcg_rs_")
    bad = os.path.join(tmp, "bad.cpp")
    open(bad, "w").write("int f( { return 0; }\n")
    tpl = os.path.join(tmp, "tpl.cpp")
    open(tpl, "w").write(open(A).read().replace("return f12(x * 3, y);", "return f12(x * {{3<|>5}}, y);"))
    C17 = ["--c2", "17.00"]
    W = ["--with", B]
    cases = [
        ("asm", C17 + ["asm", A] + W, {}),
        ("asm --func cdiv", C17 + ["asm", A] + W + ["--func", "cdiv"], {}),
        ("asm --func ?ck1@@YAHH@Z", C17 + ["asm", A] + W + ["--func", "?ck1@@YAHH@Z"], {}),
        ("asm --func missing", C17 + ["asm", A] + W + ["--func", "nosuchfn"], {}),
        ("asm --export c12,cx", C17 + ["asm", A, "--with", B, "--export", "?c12@@YAHHH@Z,?cx@@YAHPEAHHHHHH@Z"], {}),
        ("asm --out DIR", C17 + ["asm", A] + W + ["--out", os.path.join(tmp, "{K}")],
         dict(files=["ltcg.map", "ltcg.asm", "_c12@@YAHHH@Z.s", "_fdiv@@YAHHH@Z.s"])),
        ("asm --out DIR /TC", C17 + ["asm", A] + W + ["--out", os.path.join(tmp, "{K}"), "--", "/TC"],
         dict(files=["ltcg.map", "ltcg.asm", "c12.s", "fdiv.s", "fxmm.s"])),
        ("asm C sources /TP", C17 + ["asm", os.path.join(DATA, "ltcg_a.c"), "--with", os.path.join(DATA, "ltcg_b.c"), "--", "/TP"], {}),
        ("asm no --with", C17 + ["asm", A], {}),
        ("asm bad source", C17 + ["asm", bad], {}),
        ("asm two sources", C17 + ["asm", A, B], {}),
        ("no sub", [], {}),
        ("bad sub", ["nosuch", A], {}),
        ("regs x64 cdiv", C17 + ["regs", A] + W + ["--func", "cdiv"], {}),
        ("regs x64 ck1 --why", C17 + ["regs", A] + W + ["--func", "ck1", "--why"], {}),
        ("scratch x64 cshl", C17 + ["scratch", A] + W + ["--func", "cshl"], {}),
        ("regs x64 no --func", C17 + ["regs", A] + W, {}),
        ("scratch x64 --func=", C17 + ["scratch", A] + W + ["--func=cx"], {}),
        ("il cdiv", C17 + ["il", A] + W + ["--func", "cdiv"], dict(hexmask=True)),
        ("raw NColor", C17 + ["raw", A] + W + ["--func", "cdiv", "-H", "@NColor@4", "--max", "30"], dict(hexmask=True)),
        ("tsweep template", C17 + ["tsweep", tpl] + W + ["--func", "c12", "--metric", "0"], {}),
    ]
    for name, args, kw in cases:
        run(name, args, tmp, **kw)
    print("c2ltcg: %d/%d equal" % (OK[0], OK[0] + OK[1]))
    return 1 if OK[1] else 0


if __name__ == "__main__":
    sys.exit(main())
