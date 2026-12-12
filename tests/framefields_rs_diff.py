#!/usr/bin/env python3
"""Differential test: Python (C2SCOPE_PY=1) against Rust (`c2scope slots orig|origmap|framefields`)
for `tools/framefields.py` and `tools/c2slots.py` x64 (`--c2 17.00`).

usage: python tests/framefields_rs_diff.py [-v]
"""
import difflib
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # game\, f4check\, claims\ live here
FF = os.path.join(HERE, "tools", "framefields.py")
SL = os.path.join(HERE, "tools", "c2slots.py")
RS = os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
VERBOSE = "-v" in sys.argv


def run(cmd, env):
    t = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=HERE)
    return r.stdout, r.stderr, r.returncode, time.time() - t


def strip_unported(err):
    return "\n".join(ln for ln in err.splitlines()
                     if "events are not ported to this build" not in ln)


def diff_case(name, cmd, env_py, env_rs):
    py = run(cmd, env_py)
    rs = run(cmd, env_rs)
    same = (py[0], strip_unported(py[1]), py[2]) == (rs[0], strip_unported(rs[1]), rs[2])
    if VERBOSE or not same:
        print("  %-4s %-66s py %5.2f s  rs %5.2f s" % (
            "ok" if same else "DIFF", name[-66:], py[3], rs[3]), flush=True)
    if not same and VERBOSE:
        for label, a, b in (("stdout", py[0], rs[0]), ("stderr", py[1], rs[1])):
            for ln in list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python " + label, "rust " + label, lineterm="", n=2))[:40]:
                print("      " + ln)
        print("      rc %d / %d" % (py[2], rs[2]))
    return same, py[3], rs[3]


def main():
    if not os.path.exists(RS):
        sys.exit("tools/c2rs not built: cargo build --release --manifest-path tools/c2rs/Cargo.toml")
    tmp = tempfile.mkdtemp(prefix="framefields_rs_")
    env_py = dict(os.environ, C2SCOPE_PY="1", C2_BUILD="17.00")
    env_rs = dict(os.environ, C2_BUILD="17.00")
    env_rs.pop("C2SCOPE_PY", None)

    n = ok = 0
    tpy = trs = 0.0
    try:
        frames = os.path.join(HERE, "tests", "data", "slots17", "frames.cpp")
        frames2 = os.path.join(HERE, "tests", "data", "slots17", "frames2.cpp")
        cases = []
        for fn in ("al32", "al64", "alp", "ac", "ac2", "aca"):
            cases.append(("framefields frames %s" % fn,
                          [sys.executable, FF, frames, "--func", fn, "--orig-src", frames, "--", "-O2", "-GS"]))
            cases.append(("framefields frames %s --all" % fn,
                          [sys.executable, FF, frames, "--func", fn, "--orig-src", frames, "--all", "--", "-O2", "-GS"]))

        cases.append(("framefields frames2 big1 --all",
                      [sys.executable, FF, frames2, "--func", "big1", "--orig-src", frames2, "--all", "--", "-O2"]))

        p17_inc = os.path.join(F4WORK, "f4check", "include")
        for tag, base_va, fn in [
            ("0x1417f51f0", 0x1417f51f0, "recomputePatchDependencies"),
            ("0x141efbe50", 0x141efbe50, "buildGeometryFromGeomSources"),
        ]:
            pack = os.path.join(F4WORK, "claims", "offline", tag)
            orig_raw = os.path.join(pack, "orig.s")
            src = os.path.join(pack, "t1.cpp")
            if os.path.isfile(orig_raw) and os.path.isfile(src) and os.path.isdir(p17_inc):
                # c2slots.read_orig expects VA-form lines (`0x...`), whereas claim orig.s uses `+0xOFF`
                orig = os.path.join(tmp, tag + ".va.s")
                with open(orig, "w") as out_fp:
                    for ln in open(orig_raw):
                        s = ln.lstrip()
                        if s.startswith("+0x"):
                            parts = s.split(None, 2)
                            va = base_va + int(parts[0][1:], 16)
                            mn = parts[1] if len(parts) > 1 else ""
                            ops = parts[2].strip() if len(parts) > 2 else ""
                            if mn.startswith(("j", "loop")) and ops.startswith("+0x"):
                                ops = "0x%x" % (base_va + int(ops[1:], 16))
                            out_fp.write("0x%x %s %s\n" % (va, mn, ops))
                        else:
                            out_fp.write(ln)
                cases.append(("c2slots orig " + tag, [sys.executable, SL, "orig", "--orig", orig]))
                # Keep one snapshot+asm for offline search & origmap diffing
                keep_d = os.path.join(tmp, "keep_" + tag)
                snap_p = os.path.join(tmp, tag + ".snap.json")
                asm_p = os.path.join(keep_d, "t1.asm")
                r = subprocess.run([sys.executable, SL, src, "--func", fn, "--keep", keep_d, "--export", snap_p,
                                    "--quiet", "--", "-O2", "-GS-", "-EHsc", "-GR", "/I", p17_inc],
                                   capture_output=True, text=True, env=env_py, cwd=HERE)
                if r.returncode == 0 and os.path.isfile(snap_p) and os.path.isfile(asm_p):
                    cases.append(("c2slots offline search " + tag,
                                  [sys.executable, SL, "search", snap_p, "--asm", asm_p, "--orig", orig]))
                cases.append(("c2slots run_one orig+search " + tag,
                              [sys.executable, SL, src, "--func", fn, "--orig", orig, "--search", "--quiet",
                               "--", "-O2", "-GS-", "-EHsc", "-GR", "/I", p17_inc]))
                cases.append(("framefields orig " + tag,
                              [sys.executable, FF, src, "--func", fn, "--orig", orig,
                               "--", "-O2", "-GS-", "-EHsc", "-GR", "/I", p17_inc]))
                cases.append(("framefields orig --all " + tag,
                              [sys.executable, FF, src, "--func", fn, "--orig", orig, "--all",
                               "--", "-O2", "-GS-", "-EHsc", "-GR", "/I", p17_inc]))

        for cname, cmd in cases:
            s, tp, tr = diff_case(cname, cmd, env_py, env_rs)
            n += 1; ok += s; tpy += tp; trs += tr
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("python %.2f s, rust %.2f s" % (tpy, trs))
    print("%d/%d cases agree" % (ok, n))
    return 0 if ok == n else 1


if __name__ == "__main__":
    sys.exit(main())
