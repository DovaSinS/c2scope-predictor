#!/usr/bin/env python3
"""The convergence driver: written sources that miss only in the back end, searched to a byte-exact rewrite.

usage: converge.py run CORPUS --from RUNDIR [--classes schedule,copies,regalloc,frame] [--limit N] [--vas VA,VA] [--jobs J]
                         [--tag NAME] [--families F,F] [--max-size B] [--timeout S] [--cheap auto|full|pch|trim|pch+trim]
       converge.py show OUTDIR

RUNDIR is an lbench `--task src` run: each function's own source compiled and its miss classified (diffclass.py).
For each function of the chosen classes, smallest first:
  1. the original's listing is written from the image (tsweep's `VA mnemonic operands` form);
  2. rwsweep searches the meaning-preserving rewrite families (alias, split, swap, cmp, cflow, subst, touch, wrap, ...)
     of the function's body, scoring each variant against the original (--asm-vs), and combines the helpful ones;
  3. every variant (and combination) rwsweep reports at bdiff 0 is compiled again as the full unit and scored under
     the CI rule by rwsweep itself (--ci: lbench.ci_verify, size, every unmasked byte, relocations on masked bytes,
     fixups covered), in rwsweep's process, which runs with the row's compiler build (C2_BUILD); the first that
     MATCHes, in order of how readable its rewrite family is, is kept. (Until 2026-12-01 converge compiled them in its
     own process, whose toolchain is the one C2_BUILD named when converge started: Mount & Blade's 13.10.3052 rows
     were verified with 14.00, and 0x43f6d0's 7 matching variants scored DIFF.)
Output: work/converge/<corpus>/<tag>/{results.jsonl, <va>.cpp (the matching variant), <va>.diff}. Nothing is written
to the source tree: a match goes into the project through its own check (spore-decomp: tools/contrib/check.py).
Each stage's variants are in their own directory (rwsweep --stage s1, s2, ..: work/rwsweep/<unit>@<build>/s<k>/vNNNN):
ids restart in every stage, so a variant is named by stage and id; results.jsonl gives the match's (and otherwise the
best one's: `best`) stage, id, family, rewrite, source line and file, and <va>.verify / <va>.log say the stage too.

Big units (Mount & Blade: 200+ headers per unit): rwsweep compiles each variant through a cheaper unit once that unit
reproduced the full unit's bytes for the target (--cheap, tools/cheapunit.py); stage 1's choice is passed to the later
stages. --timeout caps a row; each stage gets the rest as rwsweep's --budget and stops at twice what its measured
compile time predicts, keeping what it measured (results.jsonl: unit, compile_s, cut). A function whose body is not in
its unit (a template member instantiated from a header) is SKIP with where the body is, without a compile. rwsweep's
unit / estimate / progress / CUT OFF lines are relayed while a row runs (docs/c2/tracer.md "converge").
"""
import argparse, collections, json, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import corpus as corpusmod

OUT = os.path.join(ROOT, "work", "converge")
# rewrite families by how readable the result is (a plain alias or reordering beats a helper template or __assume)
READABLE = ["swap", "split", "cmp", "cflow", "subst", "unalias", "reread", "alias", "paren", "const", "guard", "byval",
            "touch", "wrap"]


def project_root(path):
    d = os.path.dirname(os.path.abspath(path))
    while d != "/" and not os.path.exists(os.path.join(d, ".git")):      # a worktree's .git is a file
        d = os.path.dirname(d)
    return d


def rel_flags(flags, root):
    """/I paths under root made relative to it: rwsweep runs from the project root (its tracer wants such paths)."""
    out = []
    for f in flags.split():
        if f[:2] == "/I" and os.path.isabs(f[2:]) and f[2:].startswith(root + os.sep):
            f = "/I" + os.path.relpath(f[2:], root)
        out.append(f)
    return out


def write_listing(img, row, path):
    import diffclass
    va = int(row["va"], 16)
    with open(path, "w") as f:
        f.write("FUN_%s  (%d bytes)\n" % (row["va"], row["size"]))
        for i in diffclass.dis(img.bytes_at(va, row["size"]), va):
            f.write("%08x  %s  %s\n" % (i.address, i.mnemonic, i.op_str))


def family_of(rewrite_line):
    m = re.match(r"\s*v\d+(?:\+v\d+)*\s+(\w+)", rewrite_line)
    return m.group(1) if m else None


# the search in stages, cheapest and most productive first (pilot, 2026-11-25: all 6 matches of 40 came from alias);
# a later stage runs only when the stage before it moved some variant closer to the original (rdiff or bdiff below
# the baseline's): when no single rewrite of a family helps, wider families rarely do. That stop is a heuristic, not a
# proof (a later family can match where no earlier one helped): --all-stages runs every stage. A stage with no
# variant at all is no evidence and never stops the row.
STAGES = ["alias", "split,subst,swap,cmp,unalias,reread", "touch,wrap,paren,cflow,const,guard,byval"]


# rwsweep lines relayed to converge's own output while a row runs (the rest goes to <va>.log)
PROGRESS = re.compile(r"(unit:|unit trial:|baseline:|estimate:|progress:|CUT OFF|not rewritable|\d+ variables, |ci: )")
# rwsweep --ci's verdict per variant: `ci: <id> <STATUS> <detail>: <variant .cpp>`
CI_LINE = re.compile(r"^ci: (v\d+(?:\+v\d+)*)\s+(\S+)\s+(.*): (\S+\.cpp)$", re.M)


def run_streaming(argv, cwd, env, timeout, va, grace_of):
    """Run argv, relaying PROGRESS lines as they come; killed `timeout` s after the start, plus the grace grace_of(log
    so far) gives once rwsweep has said what a compile costs (its in-flight compiles finish past its own deadline).
    -> (output, killed)."""
    import threading, queue
    p = subprocess.Popen(argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                         errors="replace")
    q, lines = queue.Queue(), []

    def rd():
        for ln in p.stdout:
            q.put(ln)
        q.put(None)
    threading.Thread(target=rd, daemon=True).start()
    t0, killed = time.time(), False
    while True:
        left = t0 + timeout + grace_of("".join(lines)) - time.time()
        try:
            ln = q.get(timeout=max(0.1, min(left, 5)))
        except queue.Empty:
            if left <= 0:
                p.kill()
                killed = True
                break
            continue
        if ln is None:
            break
        lines.append(ln)
        if PROGRESS.match(ln):
            print("  %s %s" % (va, ln.rstrip()), flush=True)
    p.wait()
    return "".join(lines), killed


def unit_secs(log):
    """The per-compile time rwsweep measured for the unit it chose (None before it says)."""
    m = re.search(r"^estimate: \d+ variants x ([\d.]+) s", log, re.M)
    return float(m.group(1)) if m else None


def ci_secs(log, jobs):
    """The time rwsweep announced for its CI verification (full-unit compiles; 0 before it says)."""
    m = re.search(r"^ci: verifying (\d+) variants .*~([\d.]+) s each", log, re.M)
    return 0 if not m else (int(m.group(1)) + jobs - 1) // jobs * float(m.group(2)) * 1.5


def sweep(a, x, root, lst, families, budget, unit="auto", ci=None, stage=None):
    """One rwsweep run over the given families: (log, {id: row}, {id: (CI status, detail, .cpp)} of the variants and
    combinations at bdiff 0, vdir, base, improved). ci: rwsweep's --ci CORPUS:VA. stage: rwsweep's --stage (each
    stage's variants in their own directory: ids restart at v0000 in every stage).
    budget: rwsweep's --budget (it stops starting variants then and reports how far it got); the process itself is
    killed only when it overruns that by more than a few of its compiles."""
    import lbench
    argv = ["uv", "run", "--project", ROOT, os.path.join(HERE, "rwsweep.py"), os.path.relpath(x["src"], root),
            "--func", x["sym"], "--asm-vs", lst, "--jobs", str(a.jobs), "--families", families,
            "--budget", "%d" % max(30, budget), "--cheap", unit] + (["--ci", ci] if ci else []) + \
        (["--stage", stage] if stage else []) + \
        ["--"] + rel_flags(x["flags"], root)
    env = dict(os.environ, C2_BUILD=lbench.c2_name(x["c2"]))
    log, killed = run_streaming(argv, root, env, max(30, budget), x["va"],
                                lambda lg: 60 + 3 * (unit_secs(lg) or 100) + ci_secs(lg, a.jobs))
    if killed:
        log += "\nTIMEOUT"
    vdir = re.search(r"variants: (\S+)/v<id>/v<id>\.cpp", log)
    if not vdir:
        # rwsweep stops before its last line when a combination fails to compile (two alias rewrites both named
        # rw_a: C2374); its variant directory still appears in the compiler's paths
        m = re.search(r"work[\\/]rwsweep[\\/]([^\\/\s]+)[\\/]", log)
        vdir = re.match(r"(.*)", os.path.join(ROOT, "work", "rwsweep", m.group(1), *([stage] if stage else []))) \
            if m else None
    table = {}
    for ln in log.splitlines():
        m = re.match(r"\s*(v\d+)\s+(\w+)\s+\d+\s+\d+\s+(\d+)\*?\s+(\d+)\s+\d+\s+(.*)", ln)
        if m:
            table[m.group(1)] = dict(family=m.group(2), rdiff=int(m.group(3)), bdiff=int(m.group(4)),
                                     rewrite=m.group(5).strip())
    base = re.search(r"baseline: .*rdiff (\d+), bdiff (\d+)", log)
    base = (int(base.group(1)), int(base.group(2))) if base else None
    improved = bool(base) and any(t["rdiff"] < base[0] or t["bdiff"] < base[1] for t in table.values())
    cis = {m.group(1): (m.group(2), m.group(3), m.group(4)) for m in CI_LINE.finditer(log)}
    return log, table, cis, vdir.group(1) if vdir else None, base, improved


def described(table, vdir, v):
    """{family, rewrite, line} of a variant id (or a combination `v0003+v0010`) from the stage's table and its
    variants.jsonl (rwsweep writes every variant's there, measured or not)."""
    ds = {}
    try:
        for ln in open(os.path.join(vdir, "variants.jsonl")):
            d = json.loads(ln)
            ds[d["id"]] = d
    except (OSError, TypeError, ValueError):
        pass
    parts = [dict(ds.get(i, {}), **{k: table[i][k] for k in ("family", "rewrite") if k in table.get(i, {})})
             for i in v.split("+")]
    if len(parts) == 1:
        return {k: parts[0].get(k) for k in ("family", "rewrite", "line")}
    return dict(family="combo", rewrite=" + ".join("%s: %s" % (i, p.get("rewrite")) for i, p in zip(v.split("+"), parts)),
                line=[p.get("line") for p in parts])


def verify(x, outdir, table, cis, stage=None, vdir=None):
    """rwsweep's CI verdicts (cis) written to <va>.verify; the first MATCH, singles by how readable their family is,
    then combinations, kept as <va>.cpp and <va>.diff. -> dict(variant, family, rewrite, line, stage, path) or None.
    Each .verify line names the stage, the variant's file and its rewrite: ids restart in every stage."""
    def rank(v):
        fam = table.get(v, {}).get("family")
        return ("+" in v, READABLE.index(fam) if fam in READABLE else 99, v)
    with open(os.path.join(outdir, x["va"] + ".verify"), "a") as f:
        for v in sorted(cis, key=rank):
            d = described(table, vdir, v)
            f.write("%s%s %s %s | %s line %s: %s | %s\n" % ("stage %s " % stage if stage else "", v, cis[v][0], cis[v][1],
                                                         d.get("family"), d.get("line"), d.get("rewrite"), cis[v][2]))
    for v in sorted(cis, key=rank):
        st, _det, p = cis[v]
        if st != "MATCH":
            continue
        with open(os.path.join(outdir, x["va"] + ".cpp"), "w") as f:
            f.write(open(p).read())
        d = subprocess.run(["diff", "-u", x["src"], p], capture_output=True, text=True).stdout
        with open(os.path.join(outdir, x["va"] + ".diff"), "w") as f:
            f.write(d)
        d = described(table, vdir, v)
        return dict(variant=v, family=d.get("family") or "combo", rewrite=d.get("rewrite") or v, line=d.get("line"),
                    stage=stage, path=p)
    return None


def not_rewritable(x):
    """Why the row's function cannot be rewritten in its source (its body is not in the unit: a template member
    instantiated from a header, an inline member of a header's class), or None. No compile."""
    import cheapunit, c2trace
    try:
        text = open(x["src"], errors="replace").read()
    except OSError as e:
        return "source unreadable: %s" % e
    if cheapunit.defined_in_unit(text, c2trace.func_decl(x["sym"])):
        return None
    where, what = cheapunit.body_location(x["src"], text, x["sym"], x["flags"].split())
    return "not rewritable here: body in %s (%s)" % (where, what) if where else "not rewritable here: %s" % what


def run_one(a, corp, x, outdir):
    t0 = time.time()
    res = dict(va=x["va"], size=x["size"], cls=x.get("cls"), sym=x["sym"], src=x["src"], variants=0, stages=0)
    why = not_rewritable(x)
    if why:
        with open(os.path.join(outdir, x["va"] + ".log"), "w") as f:
            f.write(why + "\n")
        res.update(status="SKIP", stop=why, secs=round(time.time() - t0), best_bdiff=None)
        return res
    row = next(r for r in corp.rows if r["va"] == x["va"])
    if row["c2"] != x.get("c2", row["c2"]):
        raise RuntimeError("%s: the lbench run compiled it with %s, the corpus says %s" % (x["va"], x["c2"], row["c2"]))
    root = project_root(x["src"])
    lst = os.path.join(outdir, x["va"] + ".s")
    write_listing(corp.image(), row, lst)
    stages = [a.families] if a.families else STAGES
    logs, best, unit, cleaned = [], None, a.cheap, False
    for k, fams in enumerate(stages):
        stage = "s%d" % (k + 1)
        log, table, cis, vdir, base, improved = sweep(a, x, root, lst, fams, a.timeout - (time.time() - t0), unit,
                                                      ci="%s:%s" % (os.path.abspath(corp.path), x["va"]), stage=stage)
        if not cleaned and vdir and os.path.basename(vdir) == stage:
            # an earlier run's later stages: gone, so every stage directory left is this run's
            import shutil
            cleaned = True
            for sib in os.listdir(os.path.dirname(vdir)):
                if re.fullmatch(r"s\d+", sib) and sib != stage:
                    shutil.rmtree(os.path.join(os.path.dirname(vdir), sib), ignore_errors=True)
        logs.append("### stage %d: %s (variants: %s)\n%s" % (k + 1, fams, vdir, log))
        res["stages"] = k + 1
        if re.search(r"^no variant: ", log, re.M):
            # no site for these families: no evidence either way, so the next stage runs (until 2026-12-01 an empty
            # stage 1 stopped the row as "no improvement": M&B 0x463cc0 has no alias site and 34 later variants)
            res.setdefault("empty", []).append(k + 1)
            continue
        if re.search(r"^Traceback \(most recent call last\)", log, re.M):
            # rwsweep died (M&B 0x513b40, gen_cflow's IndexError, was recorded as 0 variants, "no improvement")
            res.update(status="ERROR", stop="rwsweep crashed in stage %d: %s" % (k + 1, log.strip().splitlines()[-1][:200]))
            break
        res["variants"] += len(table)
        m = re.search(r"^unit: (\S+?)[: ]", log, re.M)
        if m:
            res["unit"] = m.group(1)
            if unit == "auto":
                unit = m.group(1)           # later stages check that unit's baseline only (no trial of the others)
        if unit_secs(log):
            res["compile_s"] = unit_secs(log)
        m = re.search(r"^CUT OFF: the deadline passed after (\d+) of (\d+) variants", log, re.M)
        if m:
            res["cut"] = "stage %d: %s of %s variants measured" % (k + 1, m.group(1), m.group(2))
        if base:
            res["baseline_bdiff"] = base[1]
        if table:
            b = min(t["bdiff"] for t in table.values())
            if best is None or b < best:
                v = min((t["bdiff"], t["rdiff"], i) for i, t in table.items())[2]
                res["best"] = dict(described(table, vdir, v), variant=v, stage=k + 1, bdiff=table[v]["bdiff"],
                                   rdiff=table[v]["rdiff"], path=os.path.join(vdir, v, v + ".cpp") if vdir else None)
            best = b if best is None else min(best, b)
        if cis:
            for st, _d, _p in cis.values():
                res.setdefault("ci", {})[st] = res.get("ci", {}).get(st, 0) + 1
            hit = verify(x, outdir, table, cis, k + 1, vdir)
            if hit:
                res.update(status="MATCH", **hit)
                break
        if "TIMEOUT" in log[-20:] or "CUT OFF" in log or (not improved and not a.all_stages) or \
                time.time() - t0 > a.timeout:
            res["stop"] = "timeout" if "TIMEOUT" in log[-20:] else "cut off: " + res["cut"] if "cut" in res else \
                "no improvement" if not improved else "budget"
            nr = re.search(r"^not rewritable here.*", log, re.M)
            if nr:
                res.update(status="SKIP", stop=nr.group(0))
            break
    with open(os.path.join(outdir, x["va"] + ".log"), "w") as f:
        f.write("\n".join(logs))
    res.setdefault("status", "NONE")
    res.setdefault("stop", "no variant in any stage" if res.get("empty") and len(res["empty"]) == res["stages"]
                   else None)
    res.update(secs=round(time.time() - t0), best_bdiff=best)
    return res


def cmd_run(a):
    corp = corpusmod.Corpus(a.corpus)
    rows = [json.loads(l) for l in open(os.path.join(a.from_, "results.jsonl"))]
    classes = set(a.classes.split(","))
    todo = sorted((x for x in rows if x.get("status") == "DIFF" and x.get("cls") in classes and x.get("sym")
                   and (not a.max_size or x["size"] <= a.max_size)), key=lambda x: (x["size"], x["va"]))
    if a.vas:
        want = {v.lower().replace("0x", "").zfill(8) for v in a.vas.split(",")}
        todo = [x for x in todo if x["va"] in want]
    if a.limit:
        todo = todo[:a.limit]
    outdir = os.path.join(OUT, corp.name, a.tag or time.strftime("%m%d-%H%M"))
    os.makedirs(outdir, exist_ok=True)
    done = set()
    rp = os.path.join(outdir, "results.jsonl")
    if os.path.exists(rp):
        done = {json.loads(l)["va"] for l in open(rp)}
    print("%d functions (%s) -> %s" % (len(todo), dict(collections.Counter(x["cls"] for x in todo)), outdir), flush=True)
    for x in todo:
        if x["va"] in done:
            continue
        r = run_one(a, corp, x, outdir)
        with open(rp, "a") as f:
            f.write(json.dumps(r) + "\n")
        print("%-10s %s %4dB %-9s %4ds %3d variants %s" % (r["status"], r["va"], r["size"], r.get("cls"), r["secs"],
              r["variants"], r.get("rewrite", "") if r["status"] == "MATCH" else r["stop"] if r["status"] in ("SKIP", "ERROR") or \
              r.get("stop") == "no variant in any stage"
              else "best listing bdiff %s of %s%s%s%s" % (r.get("best_bdiff"), r.get("baseline_bdiff"),
                                                "; unit %s %.1f s/compile" % (r["unit"], r.get("compile_s") or 0)
                                                if r.get("unit") else "",
                                                "" if not r.get("ci") else "; at bdiff 0, under the CI rule: " +
                                                " ".join("%s %d" % kv for kv in sorted(r["ci"].items())),
                                                "; CUT OFF at " + r["cut"] if r.get("cut") else
                                                "; " + r["stop"] if r.get("stop") == "timeout" else "")), flush=True)
    show(outdir)


def show(outdir):
    rs = [json.loads(l) for l in open(os.path.join(outdir, "results.jsonl"))]
    c = collections.Counter((r.get("cls"), r["status"]) for r in rs)
    print("%d functions: %d MATCH" % (len(rs), sum(1 for r in rs if r["status"] == "MATCH")))
    for cls in sorted({k[0] for k in c}, key=str):
        print("  %-10s " % cls + "  ".join("%s %d" % (st, n) for (k, st), n in sorted(c.items()) if k == cls))
    fam = collections.Counter(r.get("family") for r in rs if r["status"] == "MATCH")
    if fam:
        print("  matched by family: " + "  ".join("%s %d" % kv for kv in fam.most_common()))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("corpus")
    r.add_argument("--from", dest="from_", required=True)
    r.add_argument("--classes", default="schedule,copies", help="the pilot matched none of regalloc/frame (5 tried)")
    r.add_argument("--limit", type=int)
    r.add_argument("--vas", help="comma-separated VAs: only these rows (of the chosen classes)")
    r.add_argument("--max-size", type=int)
    r.add_argument("--jobs", type=int, default=3)
    r.add_argument("--families", help="one family set in place of the staged search (STAGES)")
    r.add_argument("--all-stages", action="store_true", help="run every stage, also after a stage that moved no "
                   "variant closer (the default stop is a heuristic: it can skip a row a later family would match)")
    r.add_argument("--timeout", type=int, default=1800, help="seconds per row at most (all stages); within it each "
                   "stage stops at twice what its measured compile time predicts")
    r.add_argument("--cheap", default="auto", help="rwsweep --cheap: auto (the fastest unit that reproduces the full "
                   "unit's bytes), full, pch, trim, pch+trim")
    r.add_argument("--tag")
    s = sub.add_parser("show")
    s.add_argument("outdir")
    a = ap.parse_args()
    if a.cmd == "run":
        cmd_run(a)
    else:
        show(a.outdir)


if __name__ == "__main__":
    main()
