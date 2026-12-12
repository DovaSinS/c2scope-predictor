#!/usr/bin/env python3
"""Differential test: tools/odslots.py against `c2scope odslots` (tools/c2rs/crates/slots/src/odslots.rs) on allotemp
logs (--parse) written here in the hook's format (no cl 15.00 is staged for a live /Od trace): random walks, a cut-off
last allocation, noise lines, both --orig forms; stdout, stderr and exit code must be equal (a Python traceback: the
Rust side fails too with the same stdout).

usage: uv run python tests/odslots_rs_diff.py [-v]      (C2SCOPE_RS=PATH: another c2scope binary)"""
import difflib, os, random, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RS = os.path.abspath(os.environ["C2SCOPE_RS"]) if os.environ.get("C2SCOPE_RS") else \
    os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")


def log(rnd, n, cut):
    out, off = ["# c2trace raw", "noise line"], 0
    for s in range(n):
        size, align = rnd.choice([1, 2, 4, 8, 12, 16, 0xf0, 0x100]), rnd.choice([1, 4, 8, 16])
        off -= size
        out.append("E %d 0 1 %x %x 0 0 12ff00 0 0 12fe00 | StkAllocateLocals" % (s, align, size))
        if cut and s == n - 1:
            break
        out.append("X %d 0 1 %x 0 |" % (s, off & 0xffffffff))
        if rnd.random() < 0.2:
            out.append("X 99 0 1 5 0 |")           # an exit with no entry pending
    return "\r\n".join(out) + "\n", off


def main():
    tmp = tempfile.mkdtemp(prefix="odslots_rs_")
    rnd = random.Random(3)
    cases = []
    for k in range(12):
        text, low = log(rnd, rnd.randint(1, 30), k % 4 == 3)
        p = os.path.join(tmp, "l%d.log" % k)
        open(p, "w", newline="").write(text)
        o1 = os.path.join(tmp, "o%d.txt" % k)
        open(o1, "w").write("".join("%s %d refs\n" % (rnd.choice(["-0x%x", "-%d"]) % rnd.randint(1, -low + 8),
                                                       rnd.randint(0, 9)) for _ in range(10)) + "junk\n")
        o2 = os.path.join(tmp, "p%d.txt" % k)
        open(o2, "w").write("".join("[ebp - %s]\n" % rnd.choice(["0x%x", "%d"]) % rnd.randint(1, 40) for _ in range(5)))
        cases += [["--parse", p], ["--parse", p, "--orig", o1], ["--parse", p, "--orig", o2]]
    e = os.path.join(tmp, "empty.log")
    open(e, "w").write("nothing\n")
    cases += [["--parse", e], ["x.cpp"], []]
    ok = 0
    for args in cases:
        py = subprocess.run([sys.executable, os.path.join(HERE, "tools", "odslots.py")] + args, capture_output=True, text=True)
        rs = subprocess.run([RS, "odslots"] + args, capture_output=True, text=True)
        if "Traceback" in py.stderr:
            same = py.stdout == rs.stdout and rs.returncode != 0
        elif py.returncode == 2:                    # argparse's usage text: the exit code only
            same = rs.returncode == 2 and py.stdout == rs.stdout
        else:
            same = (py.stdout, py.stderr, py.returncode) == (rs.stdout, rs.stderr, rs.returncode)
        ok += same
        print("  %-4s %s" % ("ok" if same else "DIFF", " ".join(os.path.basename(a) for a in args)))
        if not same and "-v" in sys.argv:
            for a, b in ((py.stdout, rs.stdout), (py.stderr, rs.stderr)):
                for ln in list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=1))[:20]:
                    print("      " + ln)
    shutil.rmtree(tmp, ignore_errors=True)
    print("%d/%d cases agree" % (ok, len(cases)))
    return 0 if ok == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
