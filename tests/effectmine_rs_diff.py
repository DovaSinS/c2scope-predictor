#!/usr/bin/env python3
"""Differential test: tools/effectmine.py against `c2scope effectmine` (crates/judge/src/effectmine.rs, agent R).

Both run as processes, each on its own database folder (EFFECTMINE_DIR) seeded with the same records.
1. table / stats on a synthetic database (seeded random records: classes, builds, contexts, traced models, F effects,
   a retired run, a broken line), with every option: stdout and the exit text equal.
2. mine --list under --c2 17.00 (the base compiled traced, NColor) on tests/data functions, on an empty and on the
   synthetic database (the class priors), with --want / --focus / --classes / --skip: stdout equal (the run folder
   masked).
3. Real x64 mining runs (--jobs 1, small budgets): --features regs and regs,frontend, a wanted effect, depth 2 and
   pairs, then the same run again (records reused from the database) and a query: stdout equal (run folder and
   seconds masked) and the effects.jsonl records equal (run id, time stamp and run folder masked).
4. CLI errors (no arguments, unknown command, query without --want, an x64-refused feature, an unreadable want, bad
   option values). Not compared: the x86 path.
5. (agent S) the default features (regs, slots, keys, loads, frontend; the `_loads` child) on real x64 mining runs:
   slots17/frames.cpp al32 (L effects) with the slot wants uses: / pos: / conf+: and site[@P]: wants, loadcse17.cpp
   intrin_kill (M effects) with a load: want, em__base --eager with keys: / site: wants and a query; the want errors
   (a slot name naming 2 / 0 elements, bad sites) and a variant that does not compile (cl's text muted).

usage: python tests/effectmine_rs_diff.py [--bin C2SCOPE] [--no-list] [--no-mine] [--no-feat] [-v]"""
import json, os, random, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(HERE, "tools")
F4WORK = os.environ.get("F4_WORK") or os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # game\, f4check\, claims\ live here
RS = (os.path.abspath(sys.argv[sys.argv.index("--bin") + 1]) if "--bin" in sys.argv else
      os.path.join(TOOLS, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else ""))
VERBOSE = "-v" in sys.argv
ENV = dict(os.environ, PYTHONUTF8="1")
ENV.pop("C2_BUILD", None)
if not ENV.get("C2_CL64"):
    ENV["C2_CL64"] = '"%s" "%s"' % (os.path.join(F4WORK, ".venv", "Scripts", "python.exe"), os.path.join(F4WORK, "f4check", "msvc11.py"))
    ENV.setdefault("F4_MSVC_ROOT", os.path.join(F4WORK, "tools", "vs2012"))
if not os.environ.get("C2_CL64") and not os.path.exists(os.path.join(F4WORK, "f4check", "msvc11.py")):
    print("skip: the x64 compile cases (set C2_CL64, or F4_WORK to the folder holding f4check/msvc11.py)")
    sys.argv += ["--no-list", "--no-mine", "--no-feat"]
DATA = os.path.join(HERE, "tests", "data")
TYPES = ["R.gone", "R.new", "R.app+", "R.app-", "R.live+", "R.before", "R.reg", "C.changed", "C.bag0", "C.regsonly",
         "C.same", "C.frame", "C.bdiff-", "K.frame+", "K.moved", "M.load+", "L.uses+", "F.fe:OPADD+"]
CLASSES = ["copy", "pad.init", "pad.init.top", "decl.extvar.before", "wrap.var.hs_id", "commute", "eqif.assign", "pair",
           "chain", "decl.helpers", "scope", "constq.add", "allfail"]


def last_line(s):
    s = s.replace("\r\n", "\n")
    if "Traceback (most recent call last):" in s:
        return [l for l in s.split("\n") if l.strip()][-1]
    return s.strip()


def synth_db(path):
    rnd = random.Random(7)
    os.makedirs(path, exist_ok=True)
    lines = []
    for i in range(400):
        cls = rnd.choice(CLASSES)
        ok = cls != "allfail" and rnd.random() > 0.1
        r = dict(run="run%d" % (i % 9), cls=cls, ok=ok, fkey="f%d|sha|b|" % (i % 4),
                 func=rnd.choice(["?em__base@@YAHPEAUS@@H@Z", "swap1", "x" * 70]),
                 build=rnd.choice(["17.00.61030-x64", "13.10.3077"]))
        if rnd.random() < 0.8:
            r["ctx"] = rnd.choice([dict(where="unit", line=None),
                                   dict(where="body", line=rnd.randrange(9), block=1, loop=rnd.random() < .5, var="p",
                                        vkind="param", vtype=rnd.choice(["int", "ptr"]), stmt="stmt")])
        if ok:
            r["traced"] = rnd.choice([["regs"], ["regs", "frontend"], ["regs", "keys", "loads"], []])
            r["types"] = sorted(rnd.sample(TYPES, rnd.randrange(4)))
            r["eff"] = {"R": rnd.sample(["+app:p:1:1", "gone:x", "reg:p:rbx>rdi"], rnd.randrange(3))}
            if rnd.random() < .3:
                r["eff"]["F"] = rnd.sample(["fe:OPADD(T<-V,C):+1", "fe:OPADD(T<-T,C):-1", "fi:OPMUL(T<-V,V):+2"], 2)
            r["code"] = dict(ident=rnd.choice([0, 0, 3]), code=rnd.choice([0, 2]), bag=rnd.choice([0, 1]),
                             bytes=rnd.choice([0, None, 4]))
        else:
            r["eff"], r["code"] = {}, {}
        lines.append(json.dumps(r, sort_keys=True))
    lines[5] = "{not json"
    lines.insert(9, "")
    open(os.path.join(path, "effects.jsonl"), "w").write("\n".join(lines) + "\n")
    open(os.path.join(path, "retired.txt"), "w").write("run3\nrun5\n")


def run(side, args, db):
    env = dict(ENV, EFFECTMINE_DIR=db)
    cmd = ([sys.executable, os.path.join(TOOLS, "effectmine.py")] if side == "py"
           else [RS, "effectmine"]) + args
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=HERE, errors="replace")
    return p.stdout.replace("\r\n", "\n"), last_line(p.stderr), p.returncode


def mask(s, db):
    s = s.replace(db, "<DB>").replace(db.replace("\\", "/"), "<DB>")
    s = re.sub(r"\d{8}-\d{6}-[0-9a-f]{6}(-\d+)?", "RUN", s)
    s = re.sub(r"(effectmine_inc_|tmp)\w+", "TMP", s)
    return re.sub(r"\); \d+s$", "); Ns", s, flags=re.M)


def records(db):
    out = []
    p = os.path.join(db, "effects.jsonl")
    for ln in open(p) if os.path.exists(p) else []:
        r = json.loads(ln)
        r.pop("ts", None)
        for k in ("dir", "run"):
            if isinstance(r.get(k), str):
                r[k] = mask(r[k], db)
        out.append(json.dumps(r, sort_keys=True))
    return out


FAILS = []


def check(name, a, b):
    if a != b:
        FAILS.append(name)
        print("FAIL", name)
        if VERBOSE or len(FAILS) < 4:
            al, bl = a.split("\n") if isinstance(a, str) else a, b.split("\n") if isinstance(b, str) else b
            for i, (x, y) in enumerate(zip(al, bl)):
                if x != y:
                    k = next((j for j, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
                    print("  first diff at %d:\n    py: %s\n    rs: %s" % (i, x[max(0, k - 150):k + 150], y[max(0, k - 150):k + 150]))
                    break
            else:
                print("  lengths %d vs %d" % (len(al), len(bl)))
    elif VERBOSE:
        print("ok  ", name)


def pair(name, args, seed=None, records_too=False, dbs=None):
    """one case on both sides, each on its own database (copied from seed, or the given dbs kept across cases)"""
    own = dbs is None
    if own:
        dbs = {s: tempfile.mkdtemp(prefix="em_%s_" % s, dir=SCRATCH) for s in ("py", "rs")}
        if seed:
            for s in dbs:
                shutil.rmtree(dbs[s])
                shutil.copytree(seed, dbs[s])
    got = {}
    for s in ("py", "rs"):
        out, err, rc = run(s, args, dbs[s])
        got[s] = (mask(out, dbs[s]), mask(err, dbs[s]), rc != 0)
    check(name, "\n".join(map(str, got["py"])), "\n".join(map(str, got["rs"])))
    if records_too:
        check(name + " [records]", records(dbs["py"]), records(dbs["rs"]))
    if own:
        for d in dbs.values():
            shutil.rmtree(d, ignore_errors=True)
    return got


SCRATCH = None


def main():
    global SCRATCH
    SCRATCH = tempfile.mkdtemp(prefix="em_diff_")
    seed = os.path.join(SCRATCH, "seed")
    synth_db(seed)
    # 1. table / stats
    for args in (["table"], ["table", "--min-n", "1"], ["table", "--all-types", "--min-n", "1"], ["table", "--min-n", "0"],
                 ["table", "--type", "R", "--min-n", "1"], ["table", "--type", r"F\.", "--min-n", "1"],
                 ["table", "--type", "nomatch"], ["table", "--class", "^(wrap|pad)", "--min-n", "1"],
                 ["table", "--build", "13.10.3077", "--min-n", "1"], ["table", "--by", "build", "--min-n", "1"],
                 ["table", "--by", "vtype"], ["table", "--by", "loop", "--min-n", "2"], ["table", "--by", "where"],
                 ["table", "--by", "bogus"], ["table", "--min-n", "x"], ["stats"], ["stats", "extra"], ["table", "-h"],
                 ["stats", "-h"]):
        pair(" ".join(args), args, seed)
    pair("stats (empty db)", ["stats"])
    pair("table (empty db)", ["table"])
    # 4. CLI errors
    for args in ([], ["-h"], ["bogus"], ["query", "x.cpp", "--func", "f"], ["mine", "x.cpp"], ["mine", "-h"],
                 ["mine", "x.cpp", "--func", "f", "--c2", "17.00", "--features", "regs,scratch"],
                 ["mine", os.path.join(DATA, "effectmine.cpp"), "--func", "em__base", "--c2", "17.00", "--want", "ins:3", "--list"],
                 ["mine", os.path.join(DATA, "effectmine.cpp"), "--func", "em__base", "--c2", "17.00", "--want", "what?", "--list"],
                 ["mine", "x.cpp", "--func", "f", "--want"], ["mine", "x.cpp", "--func", "f", "--jobs", "z"],
                 ["mine", os.path.join(DATA, "effectmine.cpp"), "--func", "no_such_fn", "--c2", "17.00", "--list"]):
        pair("cli " + " ".join(args), args)
    # 2. mine --list
    if "--no-list" not in sys.argv:
        em, lev, pa = (os.path.join(DATA, "effectmine.cpp"), os.path.join(DATA, "ncol_levers", "levers.cpp"),
                       os.path.join(DATA, "effectmine17", "pert_alias.cpp"))
        cases = [[em, "--func", "em__base"], [lev, "--func", "swap1"], [lev, "--func", "swap2"], [lev, "--func", "loop1"],
                 [lev, "--func", "four"], [lev, "--func", "hsw"], [pa, "--func", "em__base"],
                 [lev, "--func", "swap1", "--want", "+app:p:1", "reg:n=rbx", "--classes", "^(copy|pad|wrap|eqif)"],
                 [lev, "--func", "four", "--focus", "2-3,5", "--skip", "^decl"], [em, "--func", "em__base", "--want", "p>s"]]
        for c in cases:
            for sd in (None, seed):
                pair("list %s%s" % (" ".join(os.path.basename(x) for x in c), " (db)" if sd else ""),
                     ["mine"] + c + ["--c2", "17.00", "--list"], sd)
    # 3. mining runs
    if "--no-mine" not in sys.argv:
        em = os.path.join(DATA, "effectmine.cpp")
        dbs = {s: tempfile.mkdtemp(prefix="em_run_%s_" % s, dir=SCRATCH) for s in ("py", "rs")}
        base = ["mine", em, "--func", "em__base", "--c2", "17.00", "--jobs", "1"]
        pair("mine regs", base + ["--features", "regs", "--classes", "^(copy|pad.init.top|wrap.var|decl.extvar.before)$",
                                  "--max-compiles", "14", "--depth-compiles", "4", "--pairs", "3", "--want", "+app:p:1"],
             records_too=True, dbs=dbs)
        pair("mine regs again (database)", base + ["--features", "regs", "--classes", "^(copy|pad.init.top)$", "--max-compiles", "6",
                                                   "--depth", "1"], records_too=True, dbs=dbs)
        pair("mine regs,frontend", base + ["--features", "regs,frontend", "--classes", "^(commute|retwrap|index|copy|pad.init.top)$",
                                           "--max-compiles", "16", "--depth-compiles", "12", "--pairs", "3", "--want",
                                           "fe:OPARG(T:1004<-T:1004):+1", "fe:OPASSIGN(V:1004<-V:1004):+1",
                                           "fe:OPASSIGN(V:1004<-C:1004):+1"], records_too=True, dbs=dbs)
        pair("query", ["query", em, "--func", "em__base", "--c2", "17.00", "--jobs", "1", "--features", "regs",
                       "--want", "+app:p:1", "bdiff"], records_too=True, dbs=dbs)
        pair("table after runs", ["table", "--min-n", "1", "--all-types"], dbs=dbs)
    # 5. the default features (agent S)
    if "--no-feat" not in sys.argv:
        fr, lc, em = (os.path.join(DATA, "slots17", "frames.cpp"), os.path.join(DATA, "loadcse17.cpp"),
                      os.path.join(DATA, "effectmine.cpp"))
        dbs = {s: tempfile.mkdtemp(prefix="em_feat_%s_" % s, dir=SCRATCH) for s in ("py", "rs")}
        al = ["mine", fr, "--func", "al32", "--c2", "17.00", "--jobs", "1"]
        pair("feat al32 slots/site wants", al + ["--classes", "^(alias.ref|cmpflip|eqifv|pad.init.top)$", "--max-compiles", "40",
                                                 "--depth-compiles", "6", "--pairs", "3", "--want", "uses:v=9", "pos:v=1",
                                                 "conf+:a,n", "site@1:*:i>n", "site:*:n>i"], records_too=True, dbs=dbs)
        pair("feat al32 again (database), conf-", al + ["--classes", "^(alias.ref|cmpflip)$", "--max-compiles", "12", "--depth", "1",
                                                        "--want", "conf-:a,v", "uses:#5=2"], records_too=True, dbs=dbs)
        pair("feat al32 failing variants", al + ["--skip", "^(decl|deffn|move)", "--max-compiles", "80", "--depth", "1",
                                                 "--pairs", "0"], records_too=True)
        pair("feat intrin_kill loads", ["mine", lc, "--func", "intrin_kill", "--c2", "17.00", "--jobs", "1", "--classes",
                                        "^(eqif2|copy)$", "--max-compiles", "30", "--depth", "1", "--pairs", "2", "--want",
                                        "load:[p+92]:2"], records_too=True)
        dbe = {s: tempfile.mkdtemp(prefix="em_feat2_%s_" % s, dir=SCRATCH) for s in ("py", "rs")}
        pair("feat em__base eager keys", ["mine", em, "--func", "em__base", "--c2", "17.00", "--jobs", "1", "--eager",
                                          "--classes", "^(copy|pad.init.top|commute)$", "--max-compiles", "40",
                                          "--depth-compiles", "6", "--pairs", "2", "--want", "keys:frame:+1", "site:*:p>s"],
             records_too=True, dbs=dbe)
        pair("feat query slots", ["query", fr, "--func", "al32", "--c2", "17.00", "--jobs", "1", "--want", "uses:v=9",
                                  "conf+:n,v"], records_too=True, dbs=dbs)
        for w in (["uses:L8=2"], ["pos:nosuch=1"], ["conf+:a,nosuch"], ["site:x:a>b"], ["site:12>b"], ["uses:#x=1"],
                  ["site@3:1-2:n>i"]):
            pair("feat want " + " ".join(w), al + ["--want"] + w + ["--list"])
    shutil.rmtree(SCRATCH, ignore_errors=True)
    print("effectmine_rs_diff: %d failed" % len(FAILS) + ("" if not FAILS else ": " + "; ".join(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
