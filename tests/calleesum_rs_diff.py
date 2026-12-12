#!/usr/bin/env python3
"""Differential test: tools/calleesum.py against `c2scope calleesum` (crates/sweep/src/calleesum.rs).

Inputs: real functions of Fallout4.exe (x64, .pdata starts) and of SysWOW64 DLLs (x86, export table), each run
plain, --caller, --trace, -v, --no-stub, with --tu around it, --nparams, --proto spellings (member, static, every
x86 convention, refs, by-value structs, `T& operator=`), --conv, --pop, --pure; CLI errors. stdout, exit code and
stderr (the last line of a traceback) must be equal. Python runs in-process (one pefile load per binary, the
instruction cache emptied before each case, as a fresh process has it); Rust runs as a process per case.

usage: python tests/calleesum_rs_diff.py [--quick] [-n FUNCS] [--bin C2SCOPE] [-v]"""
import io, os, random, struct, subprocess, sys, traceback

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
N = int(sys.argv[sys.argv.index("-n") + 1]) if "-n" in sys.argv else (6 if QUICK else 40)
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
EXE64 = os.path.join(F4WORK, "game", "Fallout4.exe")
SYS32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "SysWOW64")
DLLS = ["kernelbase.dll", "user32.dll", "gdi32full.dll", "msvcrt.dll", "ole32.dll", "combase.dll", "shell32.dll"]
OK = [0, 0]


class Proxy:
    """sys.stdout while calleesum is imported: its functions bind `out=sys.stdout` at definition time."""
    def __init__(self):
        self.buf = io.StringIO()

    def write(self, s):
        return self.buf.write(s)

    def flush(self):
        pass


OUT, ERR = Proxy(), Proxy()
_stdout, _stderr = sys.stdout, sys.stderr
sys.path.insert(0, TOOLS)
sys.stdout = OUT
import calleesum  # noqa: E402
sys.stdout = _stdout
_real = calleesum.Exe
_exes = {}


def _exe(path):
    e = _exes.get(path)
    if e is None:
        e = _exes[path] = _real(path)
    e.cache = {}
    return e


calleesum.Exe = _exe


def last(s):
    s = s.replace("\r\n", "\n").strip()
    return s.splitlines()[-1] if "Traceback" in s and s else s


def py(args):
    OUT.buf, ERR.buf = io.StringIO(), io.StringIO()
    sys.stdout, sys.stderr = OUT, ERR
    sys.argv = ["calleesum.py"] + args
    code = 0
    try:
        calleesum.main()
    except SystemExit as e:
        if isinstance(e.code, str):
            ERR.write(e.code + "\n")
            code = 1
        else:
            code = e.code or 0
    except Exception:
        ERR.write(traceback.format_exc())
        code = 1
    finally:
        sys.stdout, sys.stderr = _stdout, _stderr
    return code, OUT.buf.getvalue(), last(ERR.buf.getvalue())


def rs(args):
    p = subprocess.run([RS, "calleesum"] + args, capture_output=True, text=True, cwd=HERE, errors="replace")
    return p.returncode, p.stdout.replace("\r\n", "\n"), last(p.stderr)


def case(name, args):
    a, b = py(args), rs(args)
    OK[1] += 1
    if a == b:
        OK[0] += 1
        if VERBOSE:
            print("  ok   %s" % name)
        return
    print("  DIFF %s  %s" % (name, " ".join(args)))
    import difflib
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            print("    part %d:" % i)
            print("\n".join(list(difflib.unified_diff(str(x).splitlines(), str(y).splitlines(), "python", "rust",
                                                      lineterm="", n=1))[:30]))


def x64_funcs(rnd, n):
    import pefile
    pe = pefile.PE(EXE64, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    raw = pe.get_data(d.VirtualAddress, d.Size)
    rf = [struct.unpack_from("<III", raw, i) for i in range(0, len(raw) - 11, 12)]
    return [(base + b, e - b) for b, e, _ in rnd.sample(rf, n) if e > b]


def x86_funcs(rnd, path, n):
    import pefile
    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(directories=[0])
    base = pe.OPTIONAL_HEADER.ImageBase
    ex = [e.address for e in getattr(pe, "DIRECTORY_ENTRY_EXPORT", None).symbols if e.address and not e.forwarder]
    text = [(s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize) for s in pe.sections if s.Characteristics & 0x20000000]
    ex = sorted({a for a in ex if any(lo <= a < hi for lo, hi in text)})
    return [base + a for a in rnd.sample(ex, min(n, len(ex)))]


PROTOS64 = ["void Foo::f(int* a, char* b)", "static int Foo::g(void* p, void* q, void* r, void* s, void* t)",
            "int* __cdecl f(int** pp)", "Foo& Foo::operator=(const Foo& o)", "void f(void)", "double f(double x, int* y)"]
PROTOS86 = ["void __thiscall C::f(T** a, U* b)", "int __stdcall f(int* a, int b, char* c)", "void __fastcall f(int* a, int* b, int* c)",
            "void * __cdecl f(void* d, const void* s, unsigned n)", "C& C::operator=(const C& o)", "static int C::g(int* a)",
            "__declspec(noinline) bool f(double d, __int64 q, long long r, int* p)", "void f(S s, int& r, ...)",
            "unsigned long __stdcall f(void*, int, struct X* = 0)", "f(int a)", "virtual void C::h(char* p) const throw()"]


def main():
    if not os.path.exists(RS):
        sys.exit("build c2scope first: " + RS)
    rnd = random.Random(17)
    # x64: a fresh clone has no game image (it sits outside the repo): skip those cases, don't fail
    if not os.path.exists(EXE64):
        print("skip: the x64 cases (%s not found, not shipped with the repo)" % EXE64)
    for va, size in x64_funcs(rnd, N) if os.path.exists(EXE64) else []:
        v = "%x" % va
        case("x64 %s" % v, [EXE64, v])
        case("x64 caller %s" % v, [EXE64, "--caller", v])
        case("x64 tu %s" % v, [EXE64, v, "--tu", "%x-%x" % (va - 0x4000, va + 0x4000), "--trace", "-v"])
        case("x64 proto %s" % v, [EXE64, v, "--proto", rnd.choice(PROTOS64), "--conv", "cdecl"])
        case("x64 nparams %s" % v, [EXE64, v, "--nparams", str(rnd.randint(0, 7)), "--no-stub", "--depth", "1"])
        case("x64 tu caller %s" % v, [EXE64, "--caller", v, "--tu", "%x-%x" % (va - 0x20000, va + 0x20000)])
    # x86
    for dll in DLLS[:3] if QUICK else DLLS:
        path = os.path.join(SYS32, dll)
        if not os.path.exists(path):
            continue
        for va in x86_funcs(rnd, path, N):
            v = "%x" % va
            case("%s %s" % (dll, v), [path, v])
            case("%s caller %s" % (dll, v), [path, "--caller", v])
            case("%s tu %s" % (dll, v), [path, v, "--tu", "%x-%x" % (va - 0x8000, va + 0x8000), "-v", "--trace"])
            case("%s proto %s" % (dll, v), [path, v, "--proto", rnd.choice(PROTOS86)])
            case("%s conv %s" % (dll, v), [path, v, "--conv", rnd.choice(["thiscall", "stdcall", "cdecl", "fastcall"]),
                                           "--nparams", str(rnd.randint(0, 5)), "--pure", "%x,%x" % (va + 0x20, va + 0x40)])
            case("%s tu caller %s" % (dll, v), [path, "--caller", v, "--tu", "%x-%x" % (va - 0x40000, va + 0x40000),
                                                "--pop", "%x=8" % (va + 0x10), "--pop", "%x=0x0" % (va + 0x30)])
    # CLI
    k32 = os.path.join(SYS32, "kernelbase.dll")
    for name, args in [("no args", []), ("no va", [k32]), ("no file", ["nosuch.exe", "1000"]), ("help", ["-h"]),
                       ("bad conv", [k32, "1000", "--conv", "pascal"]), ("bad nparams", [k32, "1000", "--nparams", "x"]),
                       ("bad va", [k32, "zz"]), ("bad tu", [k32, "1000", "--tu", "12"]), ("bad tu2", [k32, "1000", "--tu", "1-2-3"]),
                       ("bad pop", [k32, "1000", "--pop", "12"]), ("bad pop val", [k32, "1000", "--pop", "12=q"]),
                       ("bad pure", [k32, "1000", "--pure", "1,x"]), ("bad proto", [k32, "1000", "--proto", "not a proto"]),
                       ("unknown opt", [k32, "1000", "--bogus"]), ("prefix", [k32, "1000", "--no-s", "--dep", "2"])]:
        case("cli " + name, args)
    if os.path.exists(EXE64):
        case("cli x64 conv note", [EXE64, "141000000", "--conv", "stdcall", "--proto", "void __stdcall f(int* a)", "--no-stub"])
    print("calleesum: %d/%d equal" % (OK[0], OK[1]))
    sys.exit(0 if OK[0] == OK[1] else 1)


if __name__ == "__main__":
    main()
