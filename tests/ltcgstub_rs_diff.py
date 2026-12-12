#!/usr/bin/env python3
"""Differential test: tools/ltcgstub.py against `c2scope ltcgstub` (crates/sweep/src/ltcgstub.rs).

Inputs: (1) an x64 /LTCG image of tests/data/ltcg17_a.cpp + ltcg17_b.cpp built with cl 17.00 (`c2ltcg.py asm --out`,
/TC so the map names have no `?`): facts, callees, stub (plain, --std, --vary, --regs refused), stubs (--protos,
--vary, --prelude, --out) and cmp (callers rebuilt against the stubs, --check-stubs, --no-gl, --keep, a missing
function, a bad proto). (2) x86 SysWOW64 DLLs (exports in .text; cmp on x86 is not ported: no x86 toolchain here): facts, callees, stub with every convention keyword
and custom register conventions (--regs; calleesum's `regs=` path), a stubs file with regs= / std / custom words.
(3) Fallout4.exe (x64, .pdata starts): facts and callees. (4) the CLI errors. stdout, exit code, stderr's last line
and any written file must be equal (the temp directory masked).

usage: python tests/ltcgstub_rs_diff.py [--quick] [-n FUNCS] [--bin C2SCOPE] [-v]"""
import os, random, re, shutil, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
VERBOSE = "-v" in sys.argv
QUICK = "--quick" in sys.argv
N = int(sys.argv[sys.argv.index("-n") + 1]) if "-n" in sys.argv else (4 if QUICK else 12)
DATA = os.path.join(HERE, "tests", "data")
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
EXE64 = os.path.join(F4WORK, "game", "Fallout4.exe")
SYS32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "SysWOW64")
DLLS = ["kernelbase.dll", "user32.dll", "msvcrt.dll", "ole32.dll", "gdi32full.dll"]
OK = [0, 0]
TMP = tempfile.mkdtemp(prefix="ltcgstub_rs_")


def last(s):
    s = s.replace("\r\n", "\n").strip()
    return s.splitlines()[-1] if s else ""


def run(name, args, files=()):
    res = []
    for k, cmd in enumerate(([sys.executable, os.path.join(TOOLS, "ltcgstub.py")], [RS, "ltcgstub"])):
        side = "py" if k == 0 else "rs"
        a = [x.replace("{K}", side) for x in args]
        env = dict(os.environ)
        env.pop("C2_BUILD", None)
        p = subprocess.run(cmd + a, capture_output=True, text=True, cwd=HERE, env=env, errors="replace")
        m = lambda s: re.sub(r"ltcgstub_\w{8}", "ltcgstub_X",         # cmp's own temp dir
                             s.replace("\r\n", "\n").replace(os.path.join(TMP, side), "K").replace(TMP, "T"))
        got = [p.returncode, m(p.stdout), m(last(p.stderr))]
        for f in files:
            fp = f.replace("{K}", side)
            got.append(open(fp, "rb").read() if os.path.exists(fp) else None)
        res.append(got)
    ok = res[0] == res[1]
    OK[0 if ok else 1] += 1
    if not ok or VERBOSE:
        print("%s %s" % ("ok  " if ok else "DIFF", name))
        for x, y in zip(*res):
            if x != y:
                print("   py %r\n   rs %r" % (str(x)[:1500], str(y)[:1500]))
    return res[0]


def x64_funcs(rnd, n):
    import pefile
    pe = pefile.PE(EXE64, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    raw = pe.get_data(d.VirtualAddress, d.Size)
    rf = [struct.unpack_from("<III", raw, i) for i in range(0, len(raw) - 11, 12)]
    return [base + b for b, e, _ in rnd.sample(rf, n) if e > b]


def x86_funcs(rnd, path, n):
    import pefile
    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(directories=[0])
    base = pe.OPTIONAL_HEADER.ImageBase
    ex = [e.address for e in getattr(pe, "DIRECTORY_ENTRY_EXPORT", None).symbols if e.address and not e.forwarder]
    text = [(s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize) for s in pe.sections if s.Characteristics & 0x20000000]
    ex = sorted({a for a in ex if any(lo <= a < hi for lo, hi in text)})
    return [base + a for a in rnd.sample(ex, min(n, len(ex)))]


PROTOS86 = ["int f(int a, int b)", "void __thiscall C::f(int* a, int b)", "int __stdcall f(int* a, int b, char* c)",
            "int __fastcall f(int a, int b, int c)", "void * __cdecl f(void* d, const void* s, unsigned n)",
            "void f(void)", "double f(double x, int* y)", "C& C::operator=(const C& o)", "char* f(char* p)"]
REGS86 = [None, "eax", "eax,ecx", "edx,ecx,eax", "ecx"]


def main():
    if not os.path.exists(RS):
        sys.exit("build c2scope first: " + RS)
    rnd = random.Random(5)
    A, B = os.path.join(DATA, "ltcg17_a.cpp"), os.path.join(DATA, "ltcg17_b.cpp")
    d = os.path.join(TMP, "img")
    subprocess.run([sys.executable, os.path.join(TOOLS, "c2ltcg.py"), "--c2", "17.00", "asm", A, "--with", B, "--out", d,
                    "--", "/TC"], capture_output=True, cwd=HERE)
    dll = os.path.join(d, "ltcg.dll")
    sys.path.insert(0, TOOLS)
    import c2ltcg
    va = {n: v for n, v, _ in c2ltcg.read_map(os.path.join(d, "ltcg.map"))}
    if "fdiv" not in va:
        sys.exit("the 17.00 LTCG image did not build: %s" % sorted(va))
    h = lambda n: "%x" % va[n]
    # (1) the x64 LTCG image
    run("facts x64 callees", ["facts", dll] + [h(n) for n in ("fdiv", "fshl", "fx", "fxmm", "f12", "kc", "kv")])
    run("facts x64 callers", ["facts", dll] + [h(n) for n in ("c12", "ck1", "cdiv", "cshl", "cx", "cxm")])
    for n in ("c12", "ck1", "cdiv", "cshl", "cx", "cxm"):
        run("callees x64 " + n, ["callees", dll, h(n)])
    decl = {"f12": "int f12(int unused, int b)", "kc": "int kc(int a, int k)", "kv": "int kv(int a, int k)",
            "fdiv": "int fdiv(int a, int b)", "fshl": "int fshl(int a, int b)", "fx": "int fx(int a)",
            "fxmm": "int fxmm(double *p, int n)"}
    for n, dcl in decl.items():
        run("stub x64 " + n, ["stub", dll, h(n), "--proto", dcl])
        run("stub x64 --std --vary " + n, ["stub", dll, h(n), "--proto", dcl, "--std", "--vary"])
    run("stub x64 double ret", ["stub", dll, h("fxmm"), "--proto", "double fxmm(double *p, int n)"])
    run("stub x64 member", ["stub", dll, h("fdiv"), "--proto", "int C::fdiv(int a)"])
    run("stub x64 --regs refused", ["stub", dll, h("fdiv"), "--proto", decl["fdiv"], "--regs", "ecx"])
    run("stub x64 bad proto", ["stub", dll, h("fdiv"), "--proto", "not a proto"])
    run("stub x64 no --proto", ["stub", dll, h("fdiv")])
    protos = os.path.join(TMP, "protos")
    with open(protos, "w") as f:
        f.write("# the callees\n")
        for n, dcl in decl.items():
            f.write("%x  %s%s\n" % (va[n], dcl, "  std" if n == "kv" else ""))
    prel = os.path.join(TMP, "prelude.h")
    open(prel, "w").write("/* prelude */\nint ltcgstub_gread;")
    stubs = {s: os.path.join(TMP, s, "stubs.cpp") for s in ("py", "rs")}
    for s in stubs:
        os.makedirs(os.path.join(TMP, s), exist_ok=True)
    run("stubs x64 --out --vary --prelude", ["stubs", dll, "--protos", protos, "--out", os.path.join(TMP, "{K}", "stubs.cpp"),
                                             "--vary", "--prelude", prel], files=[os.path.join(TMP, "{K}", "stubs.cpp")])
    run("stubs x64 stdout", ["stubs", dll, "--protos", protos])
    run("stubs no --protos", ["stubs", dll])
    bad = os.path.join(TMP, "bad_protos")
    open(bad, "w").write("zz int f(void)\n")
    run("stubs bad line", ["stubs", dll, "--protos", bad])
    open(os.path.join(TMP, "regs_protos"), "w").write("%x  int fdiv(int a, int b) regs=ecx\n" % va["fdiv"])
    run("stubs x64 regs= refused", ["stubs", dll, "--protos", os.path.join(TMP, "regs_protos")])
    st = os.path.join(TMP, "stubs.cpp")             # one copy both sides read (the per-side dirs are masked)
    open(st, "wb").write(open(stubs["py"], "rb").read())
    C17 = ["--c2", "17.00"]        # cmp on the default build (14.00, x86) is not ported
    for n in ("cdiv", "cx", "cxm", "ck1", "c12", "cshl"):
        run("cmp x64 " + n, C17 + ["cmp", dll, h(n), A, "--with", st, "--func", n] + (["--check-stubs", protos] if n == "cdiv" else []))
    run("cmp x64 --quiet --no-gl", C17 + ["cmp", dll, h("cx"), A, "--with", st, "--func", "cx", "--quiet", "--no-gl"])
    run("cmp x64 --keep --export /TC", C17 + ["cmp", dll, h("cdiv"), A, "--with", B, "--func", "cdiv", "--keep", os.path.join(TMP, "{K}", "k"),
                                    "--export", "cdiv", "--", "/TC"])
    run("cmp x64 missing func", C17 + ["cmp", dll, h("cdiv"), A, "--with", B, "--func", "nosuchfn", "--", "/TC"])
    run("cmp x64 build fails", C17 + ["cmp", dll, h("cdiv"), protos, "--func", "cdiv"])
    run("cmp no --func", ["cmp", dll, h("cdiv"), A])
    # (2) x86 SysWOW64 DLLs
    for name in DLLS:
        path = os.path.join(SYS32, name)
        if not os.path.exists(path):
            continue
        fs = x86_funcs(rnd, path, N)
        run("facts x86 %s (%d)" % (name, len(fs)), ["facts", path] + ["%x" % v for v in fs])
        for v in fs:
            run("callees x86 %s %x" % (name, v), ["callees", path, "%x" % v])
            p = rnd.choice(PROTOS86)
            r = rnd.choice(REGS86)
            run("stub x86 %s %x %s %s" % (name, v, p, r), ["stub", path, "%x" % v, "--proto", p] + (["--regs", r] if r else []) +
                (["--std"] if rnd.random() < 0.2 else []) + (["--vary"] if rnd.random() < 0.3 else []) +
                (["--tu", "%x-%x" % (v - 0x1000, v + 0x1000)] if rnd.random() < 0.3 else []))
        pf = os.path.join(TMP, name + ".protos")
        with open(pf, "w") as f:
            for v in fs:
                r = rnd.choice(REGS86)
                f.write("0x%x  %s%s%s\n" % (v, rnd.choice(PROTOS86), "  regs=" + r if r else "",
                                            rnd.choice(["", "", " std", " custom"])))
        run("stubs x86 " + name, ["stubs", path, "--protos", pf, "--vary"])
    # (3) Fallout4.exe (outside the repo: a fresh clone skips these cases)
    if not os.path.exists(EXE64):
        print("skip: the Fallout4.exe cases (%s not found, not shipped with the repo)" % EXE64)
    else:
        fs = x64_funcs(rnd, N)
        run("facts Fallout4 (%d)" % len(fs), ["facts", EXE64] + ["%x" % v for v in fs])
        for v in fs[:max(2, N // 2)]:
            run("callees Fallout4 %x" % v, ["callees", EXE64, "%x" % v])
    # (4) CLI
    run("no args", [])
    run("bad sub", ["nosuch"])
    run("facts no va", ["facts", dll])
    run("facts bad va", ["facts", dll, "zz"])
    run("facts missing exe", ["facts", os.path.join(TMP, "none.dll"), "1000"])
    run("stub bad --tu", ["stub", dll, h("fdiv"), "--proto", decl["fdiv"], "--tu", "1-2-3"])
    run("callees unknown option", ["callees", dll, h("cdiv"), "--nope"])
    print("ltcgstub: %d/%d equal" % (OK[0], OK[0] + OK[1]))
    return 1 if OK[1] else 0


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    sys.exit(rc)
