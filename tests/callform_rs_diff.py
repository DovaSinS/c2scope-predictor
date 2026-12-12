#!/usr/bin/env python3
"""Differential test: tools/callform.py against `c2scope callform` (crates/metrics/src/callform.rs).

Inputs: listings of real Fallout4.exe functions (x64, .pdata starts, capstone `VA mnemonic operands`), some calls
respelled the way orig.s / my_va.s show them (`[rip -> __imp_X]`, `[rip]`, FUN_<addr>, mangled names), and drafts
made from them (calls dropped, registers swapped, devirtualised `??1` calls, FUN_ <-> name respellings); the
run_tests.py fixtures; registries (a pack.json, a {"symbols": {...}} map, a flat map with odd values, a list);
CLI errors. stdout, exit code and stderr (the last line of a traceback) must be equal.

usage: python tests/callform_rs_diff.py [--quick] [-n FUNCS] [--bin C2SCOPE] [-v]"""
import json, os, random, shutil, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
QUICK = "--quick" in sys.argv
VERBOSE = "-v" in sys.argv
N = int(sys.argv[sys.argv.index("-n") + 1]) if "-n" in sys.argv else (12 if QUICK else 60)
F4WORK = os.environ.get("F4_WORK") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))  # game\, f4check\, claims\ live here
EXE = os.path.join(F4WORK, "game", "Fallout4.exe")
OK = [0, 0]


def last(s):
    s = s.replace("\r\n", "\n").strip()
    return s.splitlines()[-1] if "Traceback" in s and s else s


def proc(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=HERE, errors="replace")
    return p.returncode, p.stdout.replace("\r\n", "\n"), last(p.stderr)


def case(name, args):
    a = proc([sys.executable, os.path.join(TOOLS, "callform.py")] + args)
    b = proc([RS, "callform"] + args)
    OK[1] += 1
    if a == b:
        OK[0] += 1
        if VERBOSE:
            print("  ok   %s" % name)
        return
    print("  DIFF %s" % name)
    import difflib
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            print("    part %d:" % i)
            print("\n".join(list(difflib.unified_diff(str(x).splitlines(), str(y).splitlines(), "python", "rust",
                                                      lineterm="", n=1))[:30]))


def functions(rnd, n):
    """n real x64 functions with calls: [(va, [(mnemonic, operands)])]."""
    import pefile, capstone
    pe = pefile.PE(EXE, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    raw = pe.get_data(d.VirtualAddress, d.Size)
    rf = [struct.unpack_from("<III", raw, i) for i in range(0, len(raw) - 11, 12)]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    for b, e, _u in rnd.sample(rf, min(len(rf), n * 6)):
        if not 16 <= e - b <= 3000:
            continue
        ins = [(i.address, i.mnemonic, i.op_str) for i in md.disasm(pe.get_data(b, e - b), base + b)]
        if sum(m == "call" for _, m, _ in ins) >= 2:
            out.append((base + b, ins))
        if len(out) >= n:
            break
    return out


REGS = ["rax", "rcx", "rdx", "rbx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r14", "r15"]
IMPS = ["__imp_TlsGetValue", "__imp_EnterCriticalSection", "__imp_LeaveCriticalSection", "__imp_Sleep"]
NAMES = ["?f@@YAHXZ", "?g@Foo@@QEAAXH@Z", "??1Foo@@UEAA@XZ", "??1Bar@@UEAA@XZ", "@sym@4", "??0Baz@@QEAA@XZ"]


def respell(rnd, ins, names):
    """orig.s spellings: direct calls as FUN_<addr> or a bound name, [rip + d] as [rip -> imp] or [rip]."""
    lines = []
    for va, m, op in ins:
        if m == "call":
            if op.startswith("0x") and rnd.random() < 0.6:
                t = int(op, 16)
                op = names.setdefault(t, rnd.choice(NAMES)) if rnd.random() < 0.3 else "FUN_%x" % t
            elif "rip" in op:
                op = rnd.choice(["qword ptr [rip -> %s]" % rnd.choice(IMPS), "qword ptr [rip]", "[rip]", op])
        lines.append("%016x %s %s" % (va, m, op) if op else "%016x %s" % (va, m))
    return lines


def draft(rnd, lines, names):
    """A draft of a listing: some calls dropped/duplicated, registers swapped, FUN_ <-> name, ??1 devirtualised."""
    out = []
    for l in lines:
        va, m, *rest = l.split(" ", 2)
        op = rest[0] if rest else ""
        if m == "call":
            r = rnd.random()
            if r < 0.1:
                continue
            if r < 0.15:
                out.append(l)
            for g in REGS:
                if "[%s" % g in op and rnd.random() < 0.5:
                    op = op.replace("[%s" % g, "[%s" % rnd.choice(REGS), 1)
                    break
            if op.startswith("FUN_") and rnd.random() < 0.4:
                op = names.setdefault(int(op[4:], 16), rnd.choice(NAMES))
            elif op.startswith("qword ptr [r") and "+" not in op and rnd.random() < 0.3:
                op = "??1Foo@@UEAA@XZ"
        out.append("%s %s %s" % (va, m, op) if op else "%s %s" % (va, m))
    return out


def fixtures(d):
    """run_tests.py's callform cases."""
    def listing(name, lines):
        p = os.path.join(d, name)
        open(p, "w").write("\n".join(lines) + "\n")
        return p
    orig = listing("orig.s", ["00000000 call qword ptr [rax]", "00000005 call qword ptr [rax]",
                              "0000000a call qword ptr [r8 + 0x18]", "0000000f call qword ptr [rax + 0x20]",
                              "00000014 call qword ptr [rip -> __imp_TlsGetValue]", "00000019 call ?f@@YAHXZ",
                              "0000001e mov eax, 1"])
    missing = listing("missing.s", ["0000000a call qword ptr [rax + 0x18]", "0000000f call qword ptr [rax + 0x20]",
                                    "00000014 call qword ptr [rip -> __imp_TlsGetValue]", "00000019 call ?f@@YAHXZ"])
    equal = listing("equal.s", ["00000000 call qword ptr [r8]", "00000005 call qword ptr [rax]",
                                "0000000a call qword ptr [rax + 0x18]", "0000000f call qword ptr [rax + 0x20]",
                                "00000014 call qword ptr [rip]", "00000019 call FUN_1804d7200"])
    dev = listing("dev.s", open(equal).read().splitlines() + ["0000001e call ??1Foo@@UEAA@XZ",
                                                              "00000023 call ??1Foo@@UEAA@XZ"])
    reg = os.path.join(d, "reg.json")
    json.dump({"symbols": {"?callee@@YAXXZ": "0x180507190"}}, open(reg, "w"))
    sa = listing("sa.s", ["00000000 call FUN_180507190", "00000005 call FUN_180507190", "0000000a call ?z@@YAXXZ"])
    sb = listing("sb.s", ["00000000 call FUN_180507190", "00000005 call ?z@@YAXXZ"])
    sc = listing("sc.s", ["00000000 call FUN_180507190", "00000005 call ?other@@YAXXZ"])
    se = listing("se.s", ["00000000 call ?callee@@YAXXZ", "00000005 call ?other@@YAXXZ",
                          "0000000a call ?other@@YAXXZ"])
    plus = listing("plus.s", ["+0x0000 call qword ptr [rax]", "+0x0005 call [rip -> __imp_TlsGetValue]"])
    odd = listing("odd.s", ["00000000 CALL dword ptr [eax + 0x4]", "00000001: call qword ptr [rax - 0x8]",
                            "00000002 call qword ptr [rax + 0x14]", "00000003 call qword ptr [rbp - 0xc]",
                            "00000004 call rax", "00000005 call r10d", "00000006 call RAX", "00000007 call far ptr 0x10",
                            "00000008 call 0x140001000", "00000009 call @foo@8", "0000000a call sub_1400abcd",
                            "0000000b call qword ptr [rax + rcx*8]", "0000000c call qword ptr [rip + 0x1234]",
                            "0x0d call ??_Gx@@UEAAPEAXI@Z", "junk call rax", "0000000e   call   qword ptr [ r8 ]",
                            "0000000f call DAT_14000aaaa", "00000010 call off_14000bbbb", "00000011 call"])
    return [("fixture missing", [orig, missing]), ("fixture equal --targets", [orig, equal, "--targets"]),
            ("fixture equal", [orig, equal]), ("fixture dev", [orig, dev]), ("fixture dev --targets", [orig, dev, "--targets"]),
            ("fixture --syms both", [sa, sb, "--targets", "--syms", reg]),
            ("fixture --syms resolved pair", [sc, se, "--targets", "--syms", reg]),
            ("fixture dtor finding", [orig, dev, "--targets", "--syms", reg]),
            ("fixture +0xN census", [plus]), ("fixture odd forms", [odd, orig, "--targets"]),
            ("fixture odd census", [odd]), ("three listings", [orig, equal, dev])], (orig, equal, dev, sa, sb, sc, se)


def main():
    d = tempfile.mkdtemp(prefix="callform_rs_diff_")
    rnd = random.Random(17)
    cases, (orig, equal, dev, sa, sb, sc, se) = fixtures(d)
    for name, args in cases:
        case(name, args)
    # registries
    pk = os.path.join(d, "pack.json")
    json.dump({"callee_names": {"FUN_180507190": "?packed@@YAXXZ", "FUN_1804d7200": "?f@@YAHXZ", "foo": "x",
                                "sub_180507190": "?second@@YAXXZ"}, "data_names": {"DAT_180507190": 5}}, open(pk, "w"))
    flat = os.path.join(d, "flat.json")
    json.dump({"?callee@@YAXXZ": 0x180507190, "?b@@YAXXZ": "0x180507190", "?c@@YAXXZ": "zz", "": "0x1804d7200",
               "?d@@YAXXZ": "  0X1804_d7200 ", "?e@@YAXXZ": True, "?f@@YAHXZ": "-0x10", "symbols": [1]}, open(flat, "w"))
    lst = os.path.join(d, "list.json")
    json.dump([1, 2], open(lst, "w"))
    badpack = os.path.join(d, "bad.pack.json")
    json.dump({"callee_names": ["FUN_1"]}, open(badpack, "w"))
    for name, r in (("pack.json", pk), ("flat map", flat), ("list (AttributeError)", lst), ("bad pack", badpack),
                    ("missing registry", os.path.join(d, "nope.json"))):
        case("--syms %s" % name, [sc, se, "--targets", "--syms", r])
        case("--syms %s, sa/sb" % name, [sa, sb, "--syms", r, "--targets"])
    case("--syms with --targets off", [orig, dev, "--syms", pk])
    # real functions
    # a fresh clone has no game image (it sits outside the repo): skip those cases, don't fail
    if not os.path.exists(EXE):
        print("skip: the real-function cases (%s not found, not shipped with the repo)" % EXE)
    fs = functions(rnd, N) if os.path.exists(EXE) else []
    print("callform parity: %d Fallout4.exe functions" % len(fs), flush=True)
    for k, (va, ins) in enumerate(fs):
        names = {}
        a = respell(rnd, ins, names)
        b = draft(rnd, a, names)
        pa, pb = os.path.join(d, "%x.s" % va), os.path.join(d, "%x_my.s" % va)
        open(pa, "w").write("\n".join(a) + "\n")
        open(pb, "w").write("\n".join(b) + "\n")
        rp = os.path.join(d, "%x.json" % va)
        json.dump({"symbols": {n: "0x%x" % t for t, n in names.items()}}, open(rp, "w"))
        case("%x census" % va, [pa])
        case("%x diff" % va, [pa, pb])
        case("%x --targets" % va, [pa, pb, "--targets"])
        case("%x --targets --syms" % va, [pb, pa, "--targets", "--syms", rp])
        if k % 5 == 0:
            case("%x self" % va, [pa, pa, "--targets"])
    # CLI
    for name, args in (("no args", []), ("--bogus only", ["--bogus"]), ("-h", ["-h"]), ("--he", ["--he"]),
                       ("listing after option", [orig, "--targets", equal]), ("unknown options", [orig, "--bogus", "-x"]),
                       ("--syms missing value", [orig, "--syms"]), ("--syms -x", [orig, "--syms", "-x"]),
                       ("--t abbreviation", ["--t", orig, equal]), ("--s=", ["--s=" + os.path.join(d, "nope"), orig]),
                       ("-- separator", [orig, "--", equal]), ("no such listing", [orig, os.path.join(d, "nope.s")]),
                       ("--targets=x", [orig, "--targets=x"]), ("options first", ["--targets", "--syms", pk, orig, dev])):
        case("cli %s" % name, args)
    print("callform parity: %d/%d" % tuple(OK))
    shutil.rmtree(d, ignore_errors=True)
    return 0 if OK[0] == OK[1] else 1


if __name__ == "__main__":
    sys.exit(main())
