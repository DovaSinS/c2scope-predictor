#!/usr/bin/env python3
"""Differential test: x64metrics' Rust fast path (lev, difflib opcodes: tools/c2rs crate pyext) against its Python code.

usage: uv run python tests/x64metrics_rs_diff.py [--pairs N] [--seed S]

Inputs: the c2 disassemblies in work/port1700/t/*.s (real instruction text, 40-1300 lines; skipped without work/),
pairs of different functions and each function against a mutated copy of itself (deleted, inserted, substituted,
duplicated and swapped instructions: the near-misses lbench64 / regfix64 score), plus random short sequences over a
small alphabet (many ties for difflib's longest-match choice). For each pair: lev, the opcodes, and metrics() (all
fields) must be equal. Prints agreement counts and wall clock for both paths; exit 1 on a difference."""
import glob, os, random, re, sys, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
import difflib, x64metrics as X  # noqa: E402


def arg(name, default):
    return type(default)(sys.argv[sys.argv.index(name) + 1]) if name in sys.argv else default


def listing(path):
    rows = []
    for ln in open(path, errors="replace"):
        m = re.match(r"^([0-9a-f]{8}) (.*?)(?: ;.*)?$", ln.rstrip("\n"))
        if m:
            rows.append(("+0x%x" % (len(rows) * 4), m.group(2)))
    return rows


def mutate(rows, rng):
    out = list(rows)
    for _ in range(rng.randint(1, max(2, len(out) // 15))):
        if not out:
            break
        i = rng.randrange(len(out))
        k = rng.randrange(5)
        if k == 0:
            del out[i]
        elif k == 1:
            out.insert(i, (out[i][0], rng.choice(("nop", "mov eax, ecx", "push esi", "xor eax, eax"))))
        elif k == 2:
            out[i] = (out[i][0], re.sub(r"\be([a-d]x|si|di)\b", lambda m: "e" + rng.choice(("ax", "bx", "cx", "dx", "si", "di")), out[i][1]))
        elif k == 3:
            out.insert(i, out[i])
        elif i + 1 < len(out):
            out[i], out[i + 1] = out[i + 1], out[i]
    return [("+0x%x" % (4 * j), r[1]) for j, r in enumerate(out)]


def main():
    rng = random.Random(arg("--seed", 7))
    files = sorted(glob.glob(os.path.join(HERE, "work", "port1700", "t", "*.s")))
    ls = [l for l in (listing(f) for f in files) if l]
    pairs = []
    for i, a in enumerate(ls):
        pairs.append(("self-mutated %d" % i, a, mutate(a, rng)))
    for _ in range(arg("--pairs", 120)):
        if len(ls) >= 2:
            a, b = rng.sample(ls, 2)
            pairs.append(("two functions", a, b))
    for k in range(400):
        n, m = rng.randint(0, 40), rng.randint(0, 40)
        al = ["mov", "add", "jmp +L", "call <target>", "push", "x"][: rng.randint(1, 6)]
        pairs.append(("random", [("+0x%x" % j, rng.choice(al)) for j in range(n)], [("+0x%x" % j, rng.choice(al)) for j in range(m)]))
    if X._RS is None:
        sys.exit("the Rust extension is not built (cargo build --release --manifest-path tools/c2rs/Cargo.toml)")
    rs = X._RS
    agree = {"lev": 0, "opcodes": 0, "metrics": 0}
    t = {"py": 0.0, "rs": 0.0}
    for what, a, b in pairs:
        ka, kb = X.keys(a), X.keys(b)
        agree["lev"] += X.lev_py(ka, kb) == rs.lev(ka, kb)
        agree["opcodes"] += difflib.SequenceMatcher(None, ka, kb, autojunk=False).get_opcodes() == [tuple(x) for x in rs.opcodes(ka, kb)]
        X._RS = None
        t0 = time.time()
        mp = X.metrics(a, b)
        t["py"] += time.time() - t0
        X._RS = rs
        t0 = time.time()
        mr = X.metrics(a, b)
        t["rs"] += time.time() - t0
        agree["metrics"] += mp == mr
    n = len(pairs)
    big = sum(1 for _, a, b in pairs if len(a) * len(b) > 100000)
    print("%d pairs (%d with n*m > 1e5): lev %d/%d, opcodes %d/%d, metrics() %d/%d equal" % (
        n, big, agree["lev"], n, agree["opcodes"], n, agree["metrics"], n))
    print("metrics() wall clock over all pairs: python %.2f s, rust fast path %.2f s (%.1fx)" % (
        t["py"], t["rs"], t["py"] / max(t["rs"], 1e-9)))
    return 0 if all(v == n for v in agree.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
