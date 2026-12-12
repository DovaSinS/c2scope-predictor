#!/usr/bin/env python3
"""Differential test of tools/diffclass.py classify() against `c2scope diffclass --batch` (the Rust port).
Cases: windows of real x86 code (a 32-bit system DLL's code, read only) and mutations of them at the instruction
level: the same, masked bytes changed, a register or displacement changed, two instructions swapped, a mov or an add
inserted, an instruction dropped, cut to under half, random byte flips. The [cls, detail] pairs must be equal.

usage: python tests/diffclass_rs_diff.py [--n WINDOWS] [--bin C2SCOPE] [-v]"""
import json, os, random, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
import diffclass  # noqa: E402

RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
NWIN = int(sys.argv[sys.argv.index("--n") + 1]) if "--n" in sys.argv else 300


def code():
    root = os.environ.get("SystemRoot", r"C:\Windows")
    for name in ("SysWOW64\\kernel32.dll", "SysWOW64\\ntdll.dll"):
        p = os.path.join(root, name)
        if os.path.isfile(p):
            return open(p, "rb").read()[0x400:0x80400]
    sys.exit("no 32-bit system DLL found")


def mutations(rng, win, va):
    ins = diffclass.dis(win, va)
    if len(ins) < 4:
        return []
    parts = [bytes(i.bytes) for i in ins]
    whole = b"".join(parts)
    out = [(whole, whole, []), (whole, whole[:len(whole) // 3], [])]
    k = rng.randrange(len(whole))
    out.append((whole, whole[:k] + bytes([whole[k] ^ 0x5a]) + whole[k + 1:], [k]))           # masked change
    for _ in range(4):                                                                         # random flips
        k = rng.randrange(len(whole))
        out.append((whole, whole[:k] + bytes([rng.randrange(256)]) + whole[k + 1:], []))
    for _ in range(3):                                                                         # modrm reg field
        j = rng.randrange(len(parts))
        p = bytearray(parts[j])
        if len(p) >= 2:
            p[-1 if len(p) == 2 else 1] ^= 0x08
            out.append((whole, b"".join(parts[:j] + [bytes(p)] + parts[j + 1:]), []))
    for j, p in enumerate(parts):                                                              # a displacement
        if len(p) >= 3 and p[0] in (0x8b, 0x89) and (p[1] >> 6) == 1:
            q = p[:2] + bytes([p[2] ^ 0x04]) + p[3:] if (p[1] & 7) != 4 else p
            out.append((whole, b"".join(parts[:j] + [q] + parts[j + 1:]), []))
            break
    j = rng.randrange(len(parts) - 1)                                                          # swap two
    out.append((whole, b"".join(parts[:j] + [parts[j + 1], parts[j]] + parts[j + 2:]), []))
    j = rng.randrange(len(parts))
    out.append((whole, b"".join(parts[:j] + [b"\x8b\xc1"] + parts[j:]), []))                  # mov eax, ecx
    out.append((whole, b"".join(parts[:j] + [b"\x03\xc1"] + parts[j:]), []))                  # add eax, ecx
    out.append((whole, b"".join(parts[:j] + parts[j + 1:]), []))                              # one dropped
    out.append((whole, b"".join(parts[:j] + [b"\x83\xec\x10"] + parts[j:]), []))              # sub esp, 16
    return out


def main():
    rng = random.Random(1)
    data = code()
    cases = []
    for _ in range(NWIN):
        off = rng.randrange(0, len(data) - 96)
        va = 0x10001000 + off
        win = data[off:off + rng.choice((16, 32, 64, 96))]
        for t, m, mask in mutations(rng, win, va):
            cases.append(dict(theirs=t.hex(), mine=m.hex(), va=va, mask=mask))
    fd, path = tempfile.mkstemp(suffix=".jsonl")
    with os.fdopen(fd, "w") as f:
        for c in cases:
            f.write(json.dumps(c) + "\n")
    try:
        r = subprocess.run([RS, "diffclass", "--batch", path], capture_output=True, text=True)
    finally:
        os.unlink(path)
    got = [json.loads(x) for x in r.stdout.splitlines()]
    ok, cls = 0, {}
    for c, g in zip(cases, got):
        want = list(diffclass.classify(bytes.fromhex(c["theirs"]), bytes.fromhex(c["mine"]), c["va"], c["mask"]))
        want = json.loads(json.dumps(want))
        cls[want[0]] = cls.get(want[0], 0) + 1
        if want == g:
            ok += 1
        elif "-v" in sys.argv:
            print("DIFF", c, "\n  py", want, "\n  rs", g)
    if len(got) != len(cases):
        print("rust gave %d lines for %d cases (rc %d): %s" % (len(got), len(cases), r.returncode, r.stderr[-300:]))
    print("classes:", dict(sorted(cls.items())))
    print("%d/%d cases agree" % (ok, len(cases)))
    return 0 if ok == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
