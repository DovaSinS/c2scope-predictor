#!/usr/bin/env python3
"""Differential test: tools/ncolsim.py (pure Python, C2SCOPE_PY=1) against `c2scope ncolsim` (tools/c2rs/crates/ncolsim)
for `whatif` and `why` (including compiler-temp `tN REG` and wrapper e2e).

usage: python tests/ncolsim_why_rs_diff.py [-v]
"""
import difflib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F4WORK = os.environ.get("F4_WORK") or os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # game\, f4check\, claims\ live here
NS = os.path.join(HERE, "tools", "ncolsim.py")
CN = os.path.join(HERE, "tools", "c2ncol.py")
RS = os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")
VERBOSE = "-v" in sys.argv


def run(cmd, env):
    t = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=HERE)
    return r.stdout, r.stderr, r.returncode, time.time() - t


def export_il(src, out_json, extra_cl=()):
    cmd = [sys.executable, CN, "--c2", "17.00", src, "--export", out_json, "--il", "--",
           "-O2", "-Ob1", "-EHsc", "-GS-", "-fp:precise", "-arch:SSE2"] + list(extra_cl)
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=HERE)
    if r.returncode != 0:
        raise RuntimeError("c2ncol export failed for %s:\n%s\n%s" % (src, r.stdout, r.stderr))


def build_cases(tmp):
    cases = []

    def add_export_cases(tag, jpath):
        d = json.load(open(jpath, encoding="utf-8"))
        for f in d.get("functions", []):
            fn = f.get("func") or ""
            cands = f.get("cands") or []
            st = f.get("state") or {}
            blk = st.get("blk") or []
            if not fn or len(cands) < 2:
                continue
            fn_q = fn[:24]
            c0 = cands[0]
            c0s = c0["name"].split("$")[0]
            # Pick a block where c0 has an app
            app_blk = None
            for a in c0.get("apps") or []:
                if 0 <= a < len(blk):
                    app_blk = blk[a]
                    break
            # Find named candidates and temp candidates
            named_cs = [c for c in cands if c.get("name") and not (c["name"].split("$")[0][0] in "ts" and c["name"].split("$")[0][1:].isdigit()) and c["name"] not in ("?", "-")]
            temp_cs = [c for c in cands if c.get("name") and c["name"].split("$")[0][0] in "ts" and c["name"].split("$")[0][1:].isdigit()]

            cases.append(("%s whatif prio %s" % (tag, fn_q),
                          ["whatif", jpath, "--func", fn_q, "prio:%s=999999" % c0s]))
            cases.append(("%s whatif live %s" % (tag, fn_q),
                          ["whatif", jpath, "--func", fn_q, "live:0:3"]))
            if app_blk is not None:
                cases.append(("%s whatif +app %s" % (tag, fn_q),
                              ["whatif", jpath, "--func", fn_q, "+app:%s:%d:2" % (c0s, app_blk)]))
                cases.append(("%s whatif -app %s" % (tag, fn_q),
                              ["whatif", jpath, "--func", fn_q, "-app:%s:%d" % (c0s, app_blk)]))
            cases.append(("%s whatif bucket local %s" % (tag, fn_q),
                          ["whatif", jpath, "--func", fn_q, "bucket:%s=local" % c0s]))
            cases.append(("%s whatif bucket global %s" % (tag, fn_q),
                          ["whatif", jpath, "--func", fn_q, "bucket:%s=global" % c0s]))
            cases.append(("%s whatif bucket const %s" % (tag, fn_q),
                          ["whatif", jpath, "--func", fn_q, "bucket:%s=const" % c0s]))
            cases.append(("%s whatif split@blocks %s" % (tag, fn_q),
                          ["whatif", jpath, "--func", fn_q, "split:%s@blocks" % c0s]))
            # Explicit cut inside first range if length >= 2
            for lo, hi in c0.get("ranges") or []:
                if hi > lo:
                    cases.append(("%s whatif split=T %s" % (tag, fn_q),
                                  ["whatif", jpath, "--func", fn_q, "split:%s=%d" % (c0s, lo + 1)]))
                    break
            if len(cands) >= 2:
                c1s = cands[1]["name"].split("$")[0]
                cases.append(("%s whatif index+before %s" % (tag, fn_q),
                              ["whatif", jpath, "--func", fn_q, "index:%s=0" % c1s, "before:%s:%s" % (c1s, c0s)]))

            # `why` cases on named and temp candidates
            for nc in named_cs[:2]:
                ncs = nc["name"].split("$")[0]
                cases.append(("%s why %s %s" % (tag, ncs, fn_q),
                              ["why", jpath, "--func", fn_q, ncs]))
                cur_reg = (nc.get("regions") or [{}])[0].get("reg", "")
                alt_reg = "rdx" if cur_reg != "rdx" else "rcx"
                cases.append(("%s why %s %s %s" % (tag, ncs, alt_reg, fn_q),
                              ["why", jpath, "--func", fn_q, ncs, alt_reg]))
                if app_blk is not None and nc["name"] == c0["name"]:
                    cases.append(("%s why %s %s +app %s" % (tag, ncs, alt_reg, fn_q),
                                  ["why", jpath, "--func", fn_q, ncs, alt_reg, "+app:%s:%d" % (ncs, app_blk)]))
            for tc in temp_cs[:2]:
                tcs = tc["name"].split("$")[0]
                cases.append(("%s why temp %s %s" % (tag, tcs, fn_q),
                              ["why", jpath, "--func", fn_q, tcs]))
                cur_reg = (tc.get("regions") or [{}])[0].get("reg", "")
                alt_reg = "rcx" if cur_reg != "rcx" else "rbx"
                cases.append(("%s why temp %s %s %s" % (tag, tcs, alt_reg, fn_q),
                              ["why", jpath, "--func", fn_q, tcs, alt_reg]))

    late_json = os.path.join(tmp, "late.json")
    export_il(os.path.join(HERE, "tests", "data", "ncol_temp", "late.cpp"), late_json)
    add_export_cases("late", late_json)

    p17_inc = os.path.join(F4WORK, "f4check", "include")
    for tag, rel in [
        ("1419ebf90", os.path.join("claims", "offline", "0x1419ebf90", "t1.cpp")),
        ("141ac3750", os.path.join("claims", "offline", "0x141ac3750", "t2.cpp")),
    ]:
        src = os.path.join(F4WORK, rel)
        if os.path.isfile(src) and os.path.isdir(p17_inc):
            outj = os.path.join(tmp, tag + ".json")
            export_il(src, outj, ["/I", p17_inc])
            add_export_cases(tag, outj)

    ncol_14193 = os.path.join(F4WORK, "tmp", "ncol_14193b2f0.json")
    if os.path.isfile(ncol_14193):
        add_export_cases("14193b2f0", ncol_14193)

    # Error handling parity case
    cases.append(("whatif missing func error", ["whatif", late_json, "--func", "NO_SUCH_FN", "prio:x=1"]))
    cases.append(("why missing func error", ["why", late_json, "--func", "NO_SUCH_FN", "x"]))
    return cases


def main():
    if not os.path.exists(RS):
        sys.exit("tools/c2rs not built: cargo build --release --manifest-path tools/c2rs/Cargo.toml")
    tmp = tempfile.mkdtemp(prefix="ncolsim_why_rs_")
    env_py = dict(os.environ, C2SCOPE_PY="1")
    env_rs = dict(os.environ)
    n = ok = 0
    tpy = trs = 0.0
    try:
        cases = build_cases(tmp)
        for name, args in cases:
            py = run([sys.executable, NS] + args, env_py)
            rs = run([RS, "ncolsim"] + args, env_rs)
            n += 1
            tpy += py[3]
            trs += rs[3]
            if "Traceback" in py[1]:
                same = py[0] == rs[0] and rs[2] != 0 and py[2] != 0
                note = " (both fail)"
            else:
                same = py[:3] == rs[:3]
                note = ""
            ok += same
            if VERBOSE or not same:
                print("  %-4s %-70s py %5.2f s  rs %5.2f s%s" % (
                    "ok" if same else "DIFF", name[-70:], py[3], rs[3], note), flush=True)
            if not same and VERBOSE:
                for label, a, b in (("stdout", py[0], rs[0]), ("stderr", py[1], rs[1])):
                    diff = list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python " + label, "rust " + label, lineterm="", n=2))
                    for ln in diff[:40]:
                        print("      " + ln)
                print("      rc %d / %d" % (py[2], rs[2]))

        # Wrapper end-to-end check (tools/ncolsim.py delegates to Rust when C2SCOPE_PY unset)
        if cases:
            wrap_args = cases[0][1]
            env_wrap = dict(os.environ)
            env_wrap.pop("C2SCOPE_PY", None)
            wpy = run([sys.executable, NS] + wrap_args, env_py)
            wrs = run([sys.executable, NS] + wrap_args, env_wrap)
            n += 1
            same = wpy[:3] == wrs[:3]
            ok += same
            print("  %-4s %-70s" % ("ok" if same else "DIFF", "wrapper e2e: " + cases[0][0]), flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("python %.2f s, rust %.2f s" % (tpy, trs))
    print("%d/%d cases agree" % (ok, n))
    return 0 if ok == n else 1


if __name__ == "__main__":
    sys.exit(main())
