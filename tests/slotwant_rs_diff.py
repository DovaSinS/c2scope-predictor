#!/usr/bin/env python3
"""Differential test: tools/slotwant.py against `c2scope slotwant` (tools/c2rs/crates/slots/src/slotwant.rs), cl 17.00:
tests/data/slotwant scope.cpp / size.cpp / size64.cpp with explicit wants (--want), with wants derived from an
original (--asm-vs: an orig.s made from our own object of scope_orig.cpp / size64.cpp; --image: a small PE holding
that function), --diag, --no-verify, the verification compiles (both sides in the same --keep DIR, one after the
other: verified.json must be equal too), --depth 1 / 3, and the error paths. stdout and the exit code must be equal,
stderr too up to line order (the "compiled [k]" lines come in completion order); a Python traceback: the Rust side
fails too with the same stdout.

usage: uv run python tests/slotwant_rs_diff.py [-v]      (C2SCOPE_RS=PATH: another c2scope binary)"""
import difflib, os, shutil, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RS = os.path.abspath(os.environ["C2SCOPE_RS"]) if os.environ.get("C2SCOPE_RS") else \
    os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
SW = os.path.join(HERE, "tools", "slotwant.py")
D = os.path.join(HERE, "tests", "data", "slotwant")


def func_bytes(obj, func):
    sys.path.insert(0, os.path.join(HERE, "tools"))
    import x64check
    coff = x64check.Coff(obj)
    fns = [s for s in coff.functions() if s["name"] == func]
    if not fns:
        return None
    s = fns[0]
    sec = coff.sections[s["section"]]["data"]
    nxt = [x["value"] for x in coff.functions() if x["section"] == s["section"] and x["value"] > s["value"]]
    return sec[s["value"]:min(nxt) if nxt else len(sec)]


def orig_s(code, path):
    """'VA mnemonic operands' lines of code at 0x140001000 (an original equal to that compile)."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    with open(path, "w") as fp:
        for i in md.disasm(code, 0x140001000):
            fp.write(("0x%x %s %s" % (i.address, i.mnemonic, i.op_str)).rstrip() + "\n")


def pe64(code, path):
    """A minimal PE32+ image: one .text section at RVA 0x1000 holding code, image base 0x140000000."""
    raw = code + b"\xcc" * (-len(code) % 0x200)
    fh = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    oh = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 11, 0, len(raw), 0, 0, 0x1000, 0x1000, 0x140000000,
                     0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000,
                     0, 16) + b"\0" * 128
    sh = struct.pack("<8sIIIIIIHHI", b".text", len(code), 0x1000, len(raw), 0x200, 0, 0, 0, 0, 0x60000020)
    hdr = b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40) + b"PE\0\0" + fh + oh + sh
    with open(path, "wb") as fp:
        fp.write(hdr + b"\0" * (0x200 - len(hdr)) + raw)


def main():
    tmp = tempfile.mkdtemp(prefix="slotwant_rs_")
    env = dict(os.environ)
    env.pop("C2SCOPE_PY", None)
    env.pop("C2_BUILD", None)
    sc, sco, sz, sz64 = (os.path.join(D, x) for x in ("scope.cpp", "scope_orig.cpp", "size.cpp", "size64.cpp"))
    origs = {}
    for src in (sco, sz64, sc):
        keep = os.path.join(tmp, "o_" + os.path.basename(src))
        subprocess.run([RS, "slots", "trace", src, "--func", "f", "--quiet", "--keep", keep, "--c2", "17.00"],
                       capture_output=True, env=env)
        code = func_bytes(os.path.join(keep, os.path.splitext(os.path.basename(src))[0] + ".obj"), "?f@@YAXH@Z")
        if code:
            o = os.path.join(tmp, os.path.basename(src) + ".s")
            orig_s(code, o)
            exe = os.path.join(tmp, os.path.basename(src) + ".exe")
            pe64(code, exe)
            origs[src] = (o, exe)
    c2 = ["--c2", "17.00"]
    k = [0]

    def keep():
        k[0] += 1
        return ["--keep", os.path.join(tmp, "k%d" % k[0])]
    cases = []
    if sco in origs:
        o, exe = origs[sco]
        cases += [[sc, "--func", "f", "--asm-vs", o, "--diag"] + c2 + keep(),
                  [sc, "--func", "f", "--asm-vs", o] + c2 + keep(),
                  [sc, "--func", "f", "--asm-vs", o, "--no-verify", "--depth", "3"] + c2 + keep(),
                  [sc, "--func", "f", "--asm-vs", o, "--no-verify", "--depth", "1", "--top", "3"] + c2 + keep(),
                  [sc, "--func", "f", "--image", exe, "--va", "0x140001000", "--no-verify"] + c2 + keep(),
                  [sc, "--func", "f", "--image", exe, "--va", "140001000", "--diag"] + c2 + keep(),
                  [sc, "--func", "f", "--asm-vs", o, "--want", "apart:a,b", "--no-verify"] + c2 + keep(),
                  [sc, "--func", "f", "--asm-vs", o, "--diag"] + c2]          # the default work dir
    if sz64 in origs:
        o, exe = origs[sz64]
        cases += [[sz, "--func", "f", "--asm-vs", o, "--diag"] + c2 + keep(),
                  [sz, "--func", "f", "--asm-vs", o] + c2 + keep(),
                  [sz, "--func", "f", "--asm-vs", o, "--min-size", "4", "--jobs", "2", "--max-compiles", "3"] + c2 + keep(),
                  [sz, "--func", "f", "--image", exe, "--va", "0x140001000"] + c2 + keep()]
    if sc in origs:                                     # an original equal to ours: every want met
        cases += [[sc, "--func", "f", "--asm-vs", origs[sc][0]] + c2 + keep()]
    cases += [[sc, "--func", "f", "--want", "with:a,b"] + c2 + keep(),
              [sc, "--func", "f", "--want", "with:a,b", "--no-verify"] + c2 + keep(),
              [sc, "--func", "f", "--want", "with:a,b", "--want", "frame=0x40", "--depth", "3"] + c2 + keep(),
              [sz, "--func", "f", "--want", "ncol:64=1", "--no-verify"] + c2 + keep(),
              [sz, "--func", "f", "--want", "ncol:256=0", "--want", "with:h,nb"] + c2 + keep(),
              [sz, "--func", "f", "--want", "at:nb=-300", "--no-verify"] + c2 + keep(),
              [sz, "--func", "f", "--want", "apart:a,nb", "--want", "frame=384"] + c2 + keep(),
              [sz64, "--func", "f", "--want", "frame=576", "--want", "with:h,a"] + c2 + keep(),
              [sc, "--func", "f"] + c2 + keep(),
              [sc, "--func", "f", "--want", "bogus"] + c2 + keep(),
              [sc, "--func", "f", "--want", "with:zz,b"] + c2 + keep(),
              [sc, "--func", "f", "--want", "with:a"] + c2 + keep(),
              [sc, "--func", "f", "--want", "frame=x"] + c2 + keep(),
              [sc, "--func", "nosuch"] + c2 + keep(),
              [sc, "--func", "f", "--asm-vs", os.path.join(tmp, "missing.s")] + c2 + keep(),
              [sc, "--want", "with:a,b"] + c2,
              [sc, "--func", "f", "--depth", "x"] + c2]
    ok = 0
    for args in cases:
        kd = args[args.index("--keep") + 1] if "--keep" in args else None
        py = subprocess.run([sys.executable, SW] + args, capture_output=True, text=True, env=env, cwd=HERE)
        pv = open(os.path.join(kd, "verified.json")).read() if kd and os.path.exists(os.path.join(kd, "verified.json")) else None
        if kd and os.path.exists(os.path.join(kd, "verified.json")):
            os.remove(os.path.join(kd, "verified.json"))
        rs = subprocess.run([RS, "slotwant"] + args, capture_output=True, text=True, env=env, cwd=HERE)
        rv = open(os.path.join(kd, "verified.json")).read() if kd and os.path.exists(os.path.join(kd, "verified.json")) else None
        perr = sorted(ln for ln in py.stderr.splitlines() if "events are not ported to this build" not in ln)
        if "Traceback" in py.stderr:
            same = py.stdout == rs.stdout and rs.returncode != 0
        elif py.returncode == 2:                    # argparse's usage text: the exit code only
            same = rs.returncode == 2 and py.stdout == rs.stdout
        else:
            same = (py.stdout, perr, py.returncode, pv) == (rs.stdout, sorted(rs.stderr.splitlines()), rs.returncode, rv)
        ok += same
        print("  %-4s %s" % ("ok" if same else "DIFF", " ".join(os.path.basename(x) for x in args)), flush=True)
        if not same and "-v" in sys.argv:
            for p, r in ((py.stdout, rs.stdout), ("\n".join(perr), "\n".join(sorted(rs.stderr.splitlines()))), (pv or "", rv or "")):
                for ln in list(difflib.unified_diff(p.splitlines(), r.splitlines(), "python", "rust", lineterm="", n=1))[:30]:
                    print("      " + ln)
            print("      rc %d / %d" % (py.returncode, rs.returncode))
    shutil.rmtree(tmp, ignore_errors=True)
    print("%d/%d cases agree" % (ok, len(cases)))
    return 0 if ok == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
