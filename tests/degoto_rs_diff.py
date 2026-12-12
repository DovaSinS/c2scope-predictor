#!/usr/bin/env python3
"""Differential test of tools/degoto.py against `c2scope degoto` (the Rust port, crates/degoto).

Inputs: (1) units lifted by tools/il2c_lift.py with L2C_GOTO=1 (the gotos kept) from x86 functions of 32-bit system
DLLs (C:/Windows/SysWOW64; starts found by the `mov edi, edi; push ebp; mov ebp, esp` prologue), plain and --partial,
cached in work/scratch/degoto_cases (`--regen` makes them again); (2) hand-written cases, one per goto shape and the
Fail paths; (3) the error paths (no arguments, a missing file). Each file is run as `FILE` and `FILE --all`: stdout,
stderr and the exit status must be equal (a Python traceback is compared by its last line;
`label L.. not found` in a Fail message is masked: Python names a hash-order-dependent one).

usage: python tests/degoto_rs_diff.py [--regen] [--n MAX] [--bin C2SCOPE] [--jobs J] [-v]"""
import os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
CASES = os.path.join(HERE, "work", "scratch", "degoto_cases")
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
NMAX = int(sys.argv[sys.argv.index("--n") + 1]) if "--n" in sys.argv else 400
JOBS = int(sys.argv[sys.argv.index("--jobs") + 1]) if "--jobs" in sys.argv else 8
DLLS = ("kernel32", "kernelbase", "user32", "gdi32", "advapi32", "ole32", "shell32", "msvcrt", "comctl32", "rpcrt4",
        "wininet", "crypt32", "setupapi", "shlwapi", "oleaut32", "urlmon")

HAND = {
    "to_return": "int f(int a)\n{\n    int t1;\n    if (a < 3) goto L1;\n    t1 = 2;\n    return t1;\nL1:;\n    return 0;\n}\n",
    "void_end": "void f(int a)\n{\n    if (a) goto L9;\n    g(1);\n    if (a == 2) goto L9;\n    g(2);\nL9:;\n}\n",
    "break": "int f(int* p)\n{\n    int i;\n    i = 0;\n    do {\n        if (p[i] == 0) goto L4;\n        i = i + 1;\n"
             "    } while (i < 10);\nL4:;\n    return i;\n}\n",
    "backward": "int f(int n)\n{\n    int s;\n    s = 0;\nL1:;\n    s = s + n;\n    n = n - 1;\n    if (n > 0) goto L1;\n"
                "    return s;\n}\n",
    "backward_mid": "int f(int n)\n{\n    int s;\n    s = 0;\n    goto L2;\nL1:;\n    s = s + 1;\nL2:;\n    n = n - 1;\n"
                    "    if (n != 0) goto L1;\n    return s;\n}\n",
    "while_chain": "int f(int n, int* p)\n{\n    int s;\n    s = 0;\nL1:;\n    if (n > 0) {\n        s = s + 1;\n"
                   "        if (p[n] != 0) {\n            n = n - 1;\n            goto L1;\n        }\n    }\n    return s;\n}\n",
    "forward": "int f(int a, int b)\n{\n    int r;\n    r = 0;\n    if (a) {\n        r = 1;\n        if (b) goto L3;\n"
               "        r = 2;\n    }\n    r = r + 5;\nL3:;\n    g(r);\n    return r;\n}\n",
    "into_code": "int f(int a, int b)\n{\n    int r;\n    r = 0;\n    if (a) goto L3;\n    if (b) {\n        r = 7;\n"
                 "L3:;\n        r = r + 1;\n    }\n    g(r);\n    return r;\n}\n",
    "switch": "int f(int x)\n{\n    int r;\n    switch (x) { case 0: case 2: goto L1; case 1: goto L2; default: goto L3; }\n"
              "L1:;\n    r = 5;\n    goto L4;\nL2:;\n    r = 6;\n    goto L4;\nL3:;\n    r = 0;\nL4:;\n    return r;\n}\n",
    "switch_shared": "int f(int x)\n{\n    int r;\n    switch (x) { case 0: goto L1; case 3: goto L3; case 1: goto L2; default: goto L3; }\n"
                     "L1:;\n    r = 5;\n    return r;\nL2:;\n    r = 6;\n    return r;\nL3:;\n    r = 0;\n    return r;\n}\n",
    "switch_nodefault": "int f(int x)\n{\n    switch (x) { case 0: goto L1; }\nL1:;\n    return 0;\n}\n",
    "flag_loop": "int f(int* p, int n)\n{\n    int i;\n    int j;\n    i = 0;\n    do {\n        j = 0;\n        do {\n"
                 "            if (p[j] == i) goto L7;\n            j = j + 1;\n        } while (j < n);\n        i = i + 1;\n"
                 "    } while (i < n);\n    g(0);\nL7:;\n    g(i);\n    return i;\n}\n",
    "flagexit": "int f(int* p, int n)\n{\n    int i;\n    i = 0;\n    do {\n        if (p[i] == 9) goto L5;\n        i = i + 1;\n"
                "    } while (i < n);\n    g(1);\nL6:;\n    g(2);\n    return i;\nL5:;\n    h(i);\n    goto L6;\n}\n",
    "missing_label": "int f(int a)\n{\n    if (a) goto L1;\n    return 0;\n}\n",
    "unbalanced": "int f(int a)\n{\n    if (a < (3) goto L1;\nL1:;\n    return 0;\n}\n",
    "unclosed": "int f(int a)\n{\n    if (a) {\n        goto L1;\nL1:;\n    return 0;\n}\n",
    "else_if": "int f(int a)\n{\n    int r;\n    if (a == 1) {\n        r = 1;\n    } else if (a == 2) {\n        goto L1;\n"
               "    } else {\n        r = 3;\n    }\n    return r;\nL1:;\n    return 9;\n}\n",
    "try_blk": "int f(int a)\n{\n    try {\n        if (a) goto L1;\n        g(1);\n    } catch (...) {\n        g(2);\n    }\n"
               "L1:;\n    return 0;\n}\n",
    "float_cond": "int f(float a, float b)\n{\n    if (a < b) goto L1;\n    g(1);\nL1:;\n    return 0;\n}\n",
    "two_bodies": "void g1(int a)\n{\n    if (a) goto L1;\n    g(1);\nL1:;\n}\n\nint g2(int b)\n{\n    int t;\n    t = 0;\n"
                  "    if (b > 1) goto L2;\n    t = 4;\nL2:;\n    return t;\n}\n",
    "no_goto": "int f(int a)\n{\n    return a;\n}\n",
    "crlf": "int f(int a)\r\n{\r\n    if (a) goto L1;\r\n    g(1);\r\nL1:;\r\n    return 0;\r\n}\r\n",
    "merge_or": "int f(int a, int b)\n{\n    if (a < 0) goto L1;\n    b = b + 1;\n    if (b > 4) goto L1;\n    g(b);\nL1:;\n"
                "    return b;\n}\n",
    "dupblock": "int f(int a)\n{\n    int t;\n    if (a) goto L1;\n    t = 3;\n    goto L2;\nL1:;\n    t = 0;\nL2:;\n    g(t);\n"
                "    return t;\n}\n",
    "rotate": "int f(int n)\n{\n    int s;\n    s = 0;\n    goto L2;\nL1:;\n    s = s + n;\nL2:;\n    n = n - 1;\n"
              "    if (n > 0) goto L1;\n    return s;\n}\n",
    "loopexit": "int f(int n)\n{\n    int i;\n    i = 0;\n    do {\n        if (g(i)) goto L8;\n        i = i + 1;\n"
                "    } while (i < n);\n    i = -1;\nL8:;\n    return i;\n}\n",
}


def lift_one(args):
    dll, va, size, partial = args
    os.environ["L2C_GOTO"] = "1"
    sys.path.insert(0, TOOLS)
    import il2c_lift, w8_emit
    try:
        text, _ = il2c_lift.unit(w8_emit.Image(dll), va, size, None, partial=partial)
    except Exception:
        return None
    return text if il2c_lift.degoto.HAS_GOTO.search(text) else None


def starts(path):
    import pefile
    pe = pefile.PE(path, fast_load=True)
    base, data, out = pe.OPTIONAL_HEADER.ImageBase, open(path, "rb").read(), []
    for s in pe.sections:
        if not s.Characteristics & 0x20000000:
            continue
        raw = data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
        st, k = [], raw.find(b"\x8b\xff\x55\x8b\xec")
        while k >= 0:
            st.append(k)
            k = raw.find(b"\x8b\xff\x55\x8b\xec", k + 1)
        for a, b in zip(st, st[1:]):
            n = b - a
            while n > 0 and raw[a + n - 1] in (0xcc, 0x90):
                n -= 1
            if 8 < n <= 1200:
                out.append((base + s.VirtualAddress + a, n))
    return out


def regen():
    os.makedirs(CASES, exist_ok=True)
    root = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "SysWOW64")
    jobs = []
    for d in DLLS:
        p = os.path.join(root, d + ".dll")
        if os.path.isfile(p):
            for va, n in starts(p):
                jobs.append((p, va, n, n > 600))
    got = 0
    with ProcessPoolExecutor(JOBS) as ex:
        for (p, va, n, part), text in zip(jobs, ex.map(lift_one, jobs, chunksize=8)):
            if text is None:
                continue
            name = "%s_%08x%s.cpp" % (os.path.basename(p)[:-4], va, "_p" if part else "")
            with open(os.path.join(CASES, name), "w", newline="") as f:
                f.write(text)
            got += 1
            if got >= NMAX:
                break
    print("regen: %d lifted units with goto (of %d functions tried at most)" % (got, len(jobs)))


def norm_err(s):
    """A traceback compares by its last line."""
    return s.strip().splitlines()[-1] if s.startswith("Traceback") else s


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    # Python's r_switch walks a set of label names (hash-randomised per process): which missing label its Fail
    # names first changes from run to run; the Rust takes the case order
    return re.sub(r"label L\w+ not found", "label L? not found", r.stdout), norm_err(r.stderr), r.returncode


def main():
    if "--regen" in sys.argv or not os.path.isdir(CASES):
        regen()
    hand = os.path.join(HERE, "work", "scratch", "degoto_hand")
    os.makedirs(hand, exist_ok=True)
    for k, v in HAND.items():
        with open(os.path.join(hand, k + ".cpp"), "w", newline="") as f:
            f.write(v)
    files = [os.path.join(hand, k + ".cpp") for k in HAND] + \
        [os.path.join(CASES, f) for f in sorted(os.listdir(CASES))][:NMAX]
    cases = [[f] for f in files] + [[f, "--all"] for f in files] + [[], [os.path.join(hand, "no_such_file.cpp")]]
    py = [sys.executable, os.path.join(TOOLS, "degoto.py")]

    def one(a):
        return a, run(py + a), run([RS, "degoto"] + a)
    ok, bad = 0, []
    with ThreadPoolExecutor(JOBS) as ex:
        for a, p, r in ex.map(one, cases):
            if p == r:
                ok += 1
            else:
                bad.append((a, p, r))
    for a, p, r in bad[:10]:
        print("DIFF", " ".join(a))
        if "-v" in sys.argv:
            print("  py rc %s stderr %r\n  rs rc %s stderr %r" % (p[2], p[1][-300:], r[2], r[1][-300:]))
            pl, rl = p[0].splitlines(), r[0].splitlines()
            for i in range(max(len(pl), len(rl))):
                x, y = (pl[i] if i < len(pl) else None), (rl[i] if i < len(rl) else None)
                if x != y:
                    print("  line %d\n    py %r\n    rs %r" % (i + 1, x, y))
                    break
    print("degoto parity: %d/%d" % (ok, len(cases)))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
