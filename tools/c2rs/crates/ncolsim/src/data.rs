//! The records of a `c2ncol.py --export` file as ncolsim.py reads them (ncolsim.load), with the per-record caches
//! ncolsim keeps on the dict (_tmap, _bc, _folds, _cands_syms, _regorder).

use crate::il::{self, Bc, Key, Tup};
use std::cell::OnceCell;
use std::collections::HashMap;
use trace::pyjson::J;

pub type Rg = (i64, i64);

#[derive(Clone, Debug)]
pub struct Region {
    pub reg: String,
    pub first: i64,
    pub last: i64,
}

#[derive(Clone, Debug)]
pub struct Sep {
    pub n: i64,
    pub ranges: Vec<Vec<i64>>,
}

#[derive(Clone, Debug, Default)]
pub struct Cand {
    pub name: String,
    pub prio: Option<i64>,
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub regions: Vec<Region>,
    pub apps: Vec<i64>,
    pub ranges: Vec<Rg>,
    pub prefwin: Option<Rg>,
    pub tied: Option<i64>,
    pub index: Option<i64>,
    pub sym: Option<i64>,
    pub prefs0: Vec<i64>,
    pub anti_r0: i64,
    pub useable0: Option<Vec<i64>>,
    pub separate: Vec<Sep>,
    pub lm_gone: Option<Vec<i64>>,
    pub minreg: Option<Vec<Vec<Rg>>>,
    pub covered: Option<Vec<Rg>>,
    pub covered_p: Option<Vec<(i64, i64, i64)>>,
    /// the JSON `apps` / `ranges` as printed (cmd_ilin compares and prints them)
    pub apps_json: Vec<i64>,
    pub split: bool,
    /// simulate's regions for this candidate in pick order: register, ranges held (the score card reads them)
    pub sim_done: Vec<(&'static str, Vec<Rg>)>,
    /// ranges set as Python tuples (il_state): printed `[(a, b)]`, not `[[a, b]]`
    pub ranges_tup: bool,
    /// prefwin set as a Python tuple (il_model_state): printed `(a, b)`, not `[a, b]`
    pub prefwin_tup: bool,
}

/// What il_model_state reads from a record besides Rec's fields (kept apart: f4pred builds Rec with a full literal):
/// `fflags`, `perfunc` (e4, e8, rbpscore), `regsets` with their tuple addresses (None: no `regsets` key).
#[derive(Clone, Debug, Default)]
pub struct RecX {
    pub fflags: Option<i64>,
    pub e4: Option<i64>,
    pub e8: Option<i64>,
    pub rbpscore: Option<i64>,
    pub regsets: Option<Vec<(String, Vec<i64>)>>,
}

#[derive(Clone, Debug)]
pub struct State {
    pub maxlive: i64,
    pub ntup: i64,
    pub live: Vec<i64>,
    pub blk: Vec<i64>,
    pub info: Vec<i64>,
    pub speed: bool,
    pub avail: Option<Vec<(i64, Vec<Rg>)>>,
    pub prefwin: Option<Vec<(i64, Vec<Rg>)>>,
    pub prefwin_hidden: Option<Vec<(i64, Vec<Rg>)>>,
    pub anti: Vec<i64>,
}

#[derive(Clone, Debug)]
pub struct Regset {
    pub n: Option<i64>,
    pub regs: Vec<i64>,
}

pub struct Rec {
    pub func: String,
    pub cands: Option<Vec<Cand>>,
    pub state: Option<State>,
    pub il: Option<Vec<String>>,
    pub il_pre: Option<Vec<String>>,
    pub regsets: Vec<Regset>,
    pub no_adjust: bool,
    pub tmap: OnceCell<Option<Vec<Tup>>>,
    pub blkof: OnceCell<Vec<i64>>,
    pub bc: OnceCell<Bc>,
    pub folds: OnceCell<HashMap<Key, (Vec<i64>, Vec<i64>)>>,
    pub cand_syms: OnceCell<Vec<Option<i64>>>,
    pub regorder: OnceCell<Vec<&'static str>>,
}

fn die_key(k: &str) -> ! {
    crate::die(&format!("KeyError: '{}'", k))
}

fn int(v: &J) -> i64 {
    v.as_i64().unwrap_or_else(|| crate::die("TypeError: a number expected in the export"))
}

fn ints(v: &J) -> Vec<i64> {
    match v {
        J::List(l) => l.iter().map(int).collect(),
        J::Null => vec![],
        _ => crate::die("TypeError: a list expected in the export"),
    }
}

fn rg(v: &J) -> Rg {
    let l = v.list();
    (int(&l[0]), int(&l[1]))
}

fn rgs(v: Option<&J>) -> Vec<Rg> {
    match v {
        Some(J::List(l)) => l.iter().map(rg).collect(),
        _ => vec![],
    }
}

fn regmap(v: Option<&J>) -> Option<Vec<(i64, Vec<Rg>)>> {
    match v {
        Some(J::Obj(m)) => Some(m.iter().map(|(k, x)| (k.parse::<i64>().unwrap_or_else(|_| crate::die("ValueError: int()")), rgs(Some(x)))).collect()),
        _ => None,
    }
}

fn opt_i(v: Option<&J>) -> Option<i64> {
    v.and_then(|x| x.as_i64())
}

fn cand(c: &J) -> Cand {
    let g = |k: &str| c.get(k);
    let name = g("name").and_then(|x| x.as_str()).unwrap_or_else(|| die_key("name")).to_string();
    let regions = match g("regions") {
        Some(J::List(l)) => l.iter().map(|r| Region {
            reg: r.get("reg").map(|x| x.py_str()).unwrap_or_default(),
            first: r.get("first").map(int).unwrap_or(0),
            last: r.get("last").map(int).unwrap_or(0),
        }).collect(),
        _ => vec![],
    };
    let prefs0 = match g("prefs") {
        Some(J::List(l)) if !l.is_empty() => match &l[0] {
            J::List(p) => p.iter().map(|x| int(&x.list()[0])).collect(),
            _ => vec![],
        },
        _ => vec![],
    };
    let anti_r0 = match g("anti_r") {
        Some(J::List(l)) if !l.is_empty() => l[0].as_i64().unwrap_or(0),
        _ => 0,
    };
    let useable0 = match g("useable") {
        Some(J::List(l)) if !l.is_empty() => match &l[0] {
            J::List(u) if !u.is_empty() => Some(u.iter().map(int).collect()),
            _ => None,
        },
        _ => None,
    };
    let separate = match g("separate") {
        Some(J::List(l)) => l.iter().map(|s| Sep {
            n: s.get("n").map(int).unwrap_or(0),
            ranges: match s.get("ranges") { Some(J::List(r)) => r.iter().map(ints).collect(), _ => vec![] },
        }).collect(),
        _ => vec![],
    };
    let prefwin = match g("prefwin") {
        Some(J::List(l)) if !l.is_empty() => Some((int(&l[0]), int(&l[1]))),
        _ => None,
    };
    let apps = g("apps").map(ints).unwrap_or_default();
    Cand {
        name,
        prio: opt_i(g("prio")),
        first: opt_i(g("first")),
        last: opt_i(g("last")),
        regions,
        apps: apps.clone(),
        apps_json: apps,
        ranges: rgs(g("ranges")),
        prefwin,
        tied: opt_i(g("tied")).filter(|t| *t != 0),
        index: opt_i(g("index")),
        sym: opt_i(g("sym")),
        prefs0,
        anti_r0,
        useable0,
        separate,
        ..Default::default()
    }
}

fn lines(v: Option<&J>) -> Option<Vec<String>> {
    match v {
        Some(J::List(l)) if !l.is_empty() => Some(l.iter().map(|x| x.py_str()).collect()),
        _ => None,
    }
}

fn state(s: &J) -> Option<State> {
    if !s.truthy() {
        return None;
    }
    let g = |k: &str| s.get(k);
    Some(State {
        maxlive: g("maxlive").map(int).unwrap_or(0),
        ntup: g("ntup").map(int).unwrap_or(0),
        live: g("live").map(ints).unwrap_or_default(),
        blk: g("blk").map(ints).unwrap_or_default(),
        info: g("info").map(ints).unwrap_or_default(),
        speed: g("speed").map(|x| x.truthy()).unwrap_or(true),
        avail: regmap(g("avail")),
        prefwin: regmap(g("prefwin")).filter(|m| !m.is_empty()),
        prefwin_hidden: regmap(g("prefwin_hidden")),
        anti: g("anti").map(ints).unwrap_or_default(),
    })
}

/// ncolsim.load
pub fn load(paths: &[String]) -> Vec<Rec> {
    load_x(paths).0
}

/// ncolsim.load, with each record's RecX
pub fn load_x(paths: &[String]) -> (Vec<Rec>, Vec<RecX>) {
    let mut out = vec![];
    let mut xs = vec![];
    for p in paths {
        let text = std::fs::read_to_string(p).unwrap_or_else(|e| crate::die(&format!("{}: {}", p, e)));
        let d = trace::pyjson::parse(&text).unwrap_or_else(|e| crate::die(&format!("json.decoder.JSONDecodeError: {}", e)));
        let fns = match d.get("functions") {
            Some(J::List(l)) => l,
            _ => die_key("functions"),
        };
        for f in fns {
            let (r, x) = rec_of(f);
            out.push(r);
            xs.push(x);
        }
    }
    (out, xs)
}

/// one record of an export (agent M: realize's NRun converts c2ncol's records in-process)
pub fn rec_of(f: &J) -> (Rec, RecX) {
    let pf = |k: &str| f.get("perfunc").and_then(|p| p.get(k)).and_then(|v| v.as_i64());
    let x = RecX {
        fflags: f.get("fflags").and_then(|v| v.as_i64()),
        e4: pf("e4"),
        e8: pf("e8"),
        rbpscore: pf("rbpscore"),
        regsets: f.get("regsets").map(|v| match v {
            J::List(l) => l.iter().map(|r| (r.get("tup").and_then(|x| x.as_str()).unwrap_or("
").to_string(),
                                            r.get("regs").map(ints).unwrap_or_default())).collect(),
            _ => vec![],
        }),
    };
    let r = Rec {
        func: f.get("func").map(|x| x.py_str()).unwrap_or_default(),
        cands: match f.get("cands") { Some(J::List(l)) => Some(l.iter().map(cand).collect()), _ => None },
        state: f.get("state").and_then(state),
        il: lines(f.get("il")),
        il_pre: lines(f.get("il_pre")),
        regsets: match f.get("regsets") {
            Some(J::List(l)) => l.iter().map(|r| Regset { n: opt_i(r.get("n")), regs: r.get("regs").map(ints).unwrap_or_default() }).collect(),
            _ => vec![],
        },
        no_adjust: f.get("no_adjust").map(|x| x.truthy()).unwrap_or(false),
        tmap: OnceCell::new(),
        blkof: OnceCell::new(),
        bc: OnceCell::new(),
        folds: OnceCell::new(),
        cand_syms: OnceCell::new(),
        regorder: OnceCell::new(),
    };
    (r, x)
}

impl Rec {
    /// il_tupmap (tuples by number: index n - 1)
    pub fn tm(&self) -> Option<&Vec<Tup>> {
        self.tmap.get_or_init(|| self.il.as_ref().map(|l| il::il_parse(l).unwrap_or_else(|_| crate::die("IndexError: list index out of range")))).as_ref()
    }
    pub fn tup(&self, n: i64) -> Option<&Tup> {
        let t = self.tm()?;
        if n >= 1 && (n as usize) <= t.len() { Some(&t[n as usize - 1]) } else { None }
    }
    /// _blk_of(tmap, n)
    pub fn blk_of(&self, n: i64) -> Option<i64> {
        let tm = self.tm()?;
        let bm = self.blkof.get_or_init(|| {
            let mut b = -1;
            tm.iter().map(|t| {
                if t.kind == "B" {
                    b += 1;
                }
                b
            }).collect()
        });
        if n >= 1 && (n as usize) <= bm.len() { Some(bm[n as usize - 1]) } else { None }
    }
    pub fn bc(&self) -> &Bc {
        self.bc.get_or_init(|| {
            let tups = il::il_parse(self.il.as_ref().unwrap_or_else(|| die_key("il"))).unwrap_or_else(|_| crate::die("IndexError"));
            il::bc_ctx(&tups, crate::model::walk_has("swcase")).unwrap_or_else(|_| crate::die("IndexError"))
        })
    }
    pub fn st(&self) -> &State {
        self.state.as_ref().unwrap_or_else(|| die_key("state"))
    }
    pub fn clone_for_sim(&self, new_cands: Option<Vec<Cand>>, new_state: Option<State>) -> Rec {
        Rec {
            func: self.func.clone(),
            cands: new_cands.or_else(|| self.cands.clone()),
            state: new_state.or_else(|| self.state.clone()),
            il: self.il.clone(),
            il_pre: self.il_pre.clone(),
            regsets: self.regsets.clone(),
            no_adjust: self.no_adjust,
            tmap: OnceCell::new(),
            blkof: OnceCell::new(),
            bc: OnceCell::new(),
            folds: OnceCell::new(),
            cand_syms: OnceCell::new(),
            regorder: OnceCell::new(),
        }
    }
}
