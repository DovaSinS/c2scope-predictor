#!/usr/bin/env python3
"""il2c_od.py vs `c2scope il2c_od` (crates/il2c_od): every pass on real lifted bodies, outputs and module globals.

usage: il2c_od_rs_diff.py [--dlls a.dll,b.dll] [--max N] [--rerecord] [--bin PATH] [--quick]

Inputs: tools/il2c_lift.py's /Od path run in-process over x86 functions of C:/Windows/SysWOW64 DLLs (starts at the
`8b ff 55 8b ec` hotpatch prologue, size to the next start, at most 600 bytes), with every il2c_od function il2c_lift
calls wrapped to record its arguments (cached in work/scratch/il2c_od_cases). Replayed in order (globals carried from
case to case, cleared between functions as il2c_lift does, WEBS kept: il2c_lift never clears it), then every pass
again on every distinct recorded body and on the /O2 units (cross-feed). Python runs the twin of the Rust driver
below with PYTHONHASHSEED=0. Exit 1 on any difference.
"""
import argparse, json, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
CASES = os.path.join(ROOT, "work", "scratch", "il2c_od_cases")
LIFT_FACING = ["od_fold", "od_struct_copies", "od_clean", "od_inline_calls", "od_switch", "od_return_merge",
               "od_short_circuit", "od_goto_else", "od_loops", "od_parens", "this_home", "od_frame", "od_postinc",
               "od_unelse"]
CROSS = ["od_fold", "od_struct_copies", "od_clean", "od_inline_calls", "od_switch", "od_return_merge", "od_unelse",
         "od_short_circuit", "od_goto_else", "od_loops", "od_parens", "this_home", "od_frame", "od_postinc",
         "rename_webs", "split_webs", "drop_dead_defs", "chain_consts", "ternaries", "minparens", "negate", "fix_line"]
CLEAR = {"f": "clear", "which": ["SDECLS", "DELS", "SWTEMPS", "BITFIELDS", "POSTINC", "KCONST"]}


def starts(img):
    out = []
    for s in img.pe.sections:
        if not s.Characteristics & 0x20000000:
            continue
        raw = img.data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
        out += [img.base + s.VirtualAddress + m.start() for m in re.finditer(rb"\x8b\xff\x55\x8b\xec", raw)]
    return sorted(out)


def record(dlls, cap):
    """Run il2c_lift's /Od path with the il2c_od functions wrapped: [groups of cases], [/O2 unit texts]."""
    os.environ.setdefault("C2_BUILD", "15.00")
    import il2c_lift, il2c_od
    from w8_emit import Image
    log = []
    orig = {n: getattr(il2c_od, n) for n in LIFT_FACING}

    def wrap(n):
        def w(*a):
            c = {"f": n, "body": a[0]}
            if n in ("od_fold",):
                c["deep"] = list(a[1]) if len(a) > 1 else []
            if n == "od_frame":
                c["size"], c["va"] = a[1], a[2]
            log.append(c)
            return orig[n](*a)
        return w
    for n in LIFT_FACING:
        setattr(il2c_od, n, wrap(n))
    groups, o2 = [], []
    for dll in dlls:
        img = Image("C:/Windows/SysWOW64/" + dll)
        st = starts(img)
        for a, b in list(zip(st, st[1:]))[:cap]:
            size = min(b - a, 600)
            for partial in (False, True):
                del log[:]
                try:
                    il2c_lift.unit(img, a, size, None, flags="/Od /Ob1", partial=partial)
                except Exception:
                    pass
                if log:
                    groups.append(list(log))
                    break
            try:
                o2.append(il2c_lift.unit(img, a, size, None, partial=True)[0])
            except Exception:
                pass
    for n in LIFT_FACING:
        setattr(il2c_od, n, orig[n])
    return groups, o2


# ---- the Python twin of crates/il2c_od/src/driver.rs ----

def twin(cases_path, out_path):
    import il2c_od as M

    def g():
        return {"WEBS": [[a, b] for a, b in M.WEBS.items()], "SDECLS": sorted(M.SDECLS), "DELS": sorted(M.DELS),
                "SWTEMPS": sorted(M.SWTEMPS), "BITFIELDS": [list(x) for x in sorted(M.BITFIELDS)],
                "POSTINC": [[a, b] for a, b in sorted(M.POSTINC.items())], "KCONST": sorted(M.KCONST)}

    def call(c):
        f, b = c["f"], c.get("body", "")
        lines = b.split("\n")
        if f == "od_fold":
            return M.od_fold(b, c.get("deep") or ()), None
        if f in ("od_struct_copies", "od_clean", "od_inline_calls", "od_switch", "od_return_merge", "od_unelse",
                 "od_short_circuit", "od_goto_else", "od_loops", "od_parens", "od_postinc"):
            return getattr(M, f)(b), None
        if f == "this_home":
            return M.this_home(b)
        if f == "od_frame":
            t, body = M.od_frame(b, c.get("size") or 0, c.get("va") or 0)
            return body, t
        if f in ("rename_webs", "split_webs", "drop_dead_defs", "chain_consts"):
            return "\n".join(getattr(M, f)(lines)), None
        if f == "ternaries":
            return "\n".join(M.ternaries(lines, set(c.get("deep") or ()))), None
        if f in ("minparens", "negate", "fix_line"):
            return "\n".join(getattr(M, f)(l) for l in lines), None
        if f == "clear":
            w = c.get("which") or []
            for n in ("SDECLS", "DELS", "SWTEMPS", "BITFIELDS", "POSTINC", "KCONST"):
                if not w or n in w:
                    getattr(M, n).clear()
            if "WEBS" in w:
                M.WEBS.clear()
            return None, None
        raise KeyError(f)
    with open(cases_path) as fi, open(out_path, "w") as fo:
        for l in fi:
            if not l.strip():
                continue
            c = json.loads(l)
            try:
                out, extra = call(c)
                err = None
            except Exception as e:
                out = extra = None
                err = type(e).__name__
            fo.write(json.dumps({"out": out, "extra": extra, "err": err, "g": g()}) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dlls", default="kernel32.dll,user32.dll,gdi32.dll,advapi32.dll,ole32.dll,shell32.dll,"
                    "comctl32.dll,ws2_32.dll,crypt32.dll,wininet.dll")
    ap.add_argument("--max", type=int, default=400, help="functions per DLL")
    ap.add_argument("--rerecord", action="store_true")
    ap.add_argument("--quick", action="store_true", help="the replay only (no cross-feed)")
    ap.add_argument("--bin", default=os.path.join(ROOT, "tools", "c2rs", "target", "release", "c2scope.exe"))
    ap.add_argument("--twin", nargs=2, help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.twin:
        twin(*a.twin)
        return 0
    os.makedirs(CASES, exist_ok=True)
    rec = os.path.join(CASES, "recorded.json")
    if a.rerecord or not os.path.exists(rec):
        groups, o2 = record(a.dlls.split(","), a.max)
        json.dump({"groups": groups, "o2": o2}, open(rec, "w"))
    d = json.load(open(rec))
    groups, o2 = d["groups"], d["o2"]
    sets = {"replay": []}
    for gr in groups:
        sets["replay"] += gr + [CLEAR]
    if not a.quick:
        bodies, seen = [], set()
        for gr in groups:
            for c in gr:
                if c["body"] not in seen:
                    seen.add(c["body"])
                    bodies.append(c)
        cross = []
        for c in bodies + [{"body": t} for t in o2]:
            for f in CROSS:
                x = {"f": f, "body": c["body"], "deep": c.get("deep") or ["t5001", "t5002"],
                     "size": c.get("size") or 64, "va": c.get("va") or 0x401000}
                cross.append(x)
            cross.append(CLEAR)
        sets["cross"] = cross
    bad_total = 0
    for name, cases in sets.items():
        cp = os.path.join(CASES, "%s.jsonl" % name)
        with open(cp, "w") as f:
            for c in cases:
                f.write(json.dumps(c) + "\n")
        po, ro = cp + ".py.out", cp + ".rs.out"
        env = dict(os.environ, PYTHONHASHSEED="0")
        subprocess.run([sys.executable, os.path.abspath(__file__), "--twin", cp, po], check=True, env=env)
        with open(ro, "w") as f:
            subprocess.run([a.bin, "il2c_od", "--batch", cp], check=True, stdout=f)
        P = [json.loads(l) for l in open(po)]
        R = [json.loads(l) for l in open(ro)]
        assert len(P) == len(R) == len(cases), (len(P), len(R), len(cases))
        per = {}
        shown = 0
        for c, p, r in zip(cases, P, R):
            f = c["f"]
            if f == "clear":
                continue
            ok = p["out"] == r["out"] and p["extra"] == r["extra"] and p["g"] == r["g"] and \
                (p["err"] == r["err"] or (r["err"] == "PANIC" and p["err"] in ("IndexError", "KeyError", "RecursionError")))
            t = per.setdefault(f, [0, 0])
            t[0] += ok
            t[1] += 1
            if not ok and shown < 3:
                shown += 1
                print("DIFF %s %s: err %s/%s" % (name, f, p["err"], r["err"]))
                for k in ("out", "extra", "g"):
                    if p[k] != r[k]:
                        pk, rk = json.dumps(p[k]), json.dumps(r[k])
                        i = next((i for i in range(min(len(pk), len(rk))) if pk[i] != rk[i]), min(len(pk), len(rk)))
                        print("  %s differs at %d:\n    py %s\n    rs %s" % (k, i, pk[max(0, i - 80):i + 80],
                                                                         rk[max(0, i - 80):i + 80]))
        tot = [sum(v[0] for v in per.values()), sum(v[1] for v in per.values())]
        bad_total += tot[1] - tot[0]
        print("%s: %d/%d  %s" % (name, tot[0], tot[1], ", ".join("%s %d/%d" % (f, v[0], v[1]) for f, v in sorted(per.items()))))
    return 1 if bad_total else 0


if __name__ == "__main__":
    sys.exit(main())
