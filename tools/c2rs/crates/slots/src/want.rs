//! slotwant.search (tools/slotwant.py step 3, docs/c2/slotwant.md): the model edits replayed and scored by the wants.
//! The candidate edits come from slotwant.model_edits (Python, once); this is the replay / score loop over the
//! singles, the pairs of the best `pool` and (depth 3) the triples.

use crate::model::*;
use rayon::prelude::*;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};

pub struct Want {
    pub kind: String,
    pub a: Option<i64>,
    pub b: Option<i64>,
    pub val: Option<i64>,
    pub w: i64,
}

type Offs = HashMap<i64, Option<i64>>;

fn get(o: &Offs, i: Option<i64>) -> Option<i64> {
    i.and_then(|i| o.get(&i).cloned().flatten())
}

/// slotwant.ncols: {colour size: number of colours} from the element offsets
pub fn ncols(offs: &Offs, sizes: &HashMap<i64, i64>) -> HashMap<i64, i64> {
    let mut by: HashMap<i64, i64> = HashMap::new();
    for (i, o) in offs {
        if let (Some(o), Some(z)) = (o, sizes.get(i)) {
            let e = by.entry(*o).or_insert(0);
            *e = (*e).max(*z);
        }
    }
    let mut out = HashMap::new();
    for z in by.values() {
        *out.entry(align4(*z)).or_insert(0) += 1;
    }
    out
}

impl Want {
    pub fn met(&self, offs: &Offs, frame: Option<i64>, sizes: &HashMap<i64, i64>) -> bool {
        match self.kind.as_str() {
            "with" => get(offs, self.a).is_some() && get(offs, self.a) == get(offs, self.b),
            "apart" => get(offs, self.a) != get(offs, self.b),
            "at" => get(offs, self.a) == self.val,
            "frame" => frame == self.val,
            "ncol" => Some(*ncols(offs, sizes).get(&self.b.unwrap_or(i64::MIN)).unwrap_or(&0)) == self.val,
            _ => false,
        }
    }
}

pub struct Ctx {
    pub wants: Vec<Want>,
    pub orig_part: Vec<(i64, i64)>,
    pub ofr: Option<i64>,
}

impl Ctx {
    /// slotwant.agreement
    fn agreement(&self, offs: &Offs) -> i64 {
        if self.orig_part.is_empty() {
            return 0;
        }
        let mut ours: HashMap<Option<i64>, BTreeSet<i64>> = HashMap::new();
        let mut orig: HashMap<i64, BTreeSet<i64>> = HashMap::new();
        for &(i, o) in &self.orig_part {
            ours.entry(get(offs, Some(i))).or_default().insert(i);
            orig.entry(o).or_default().insert(i);
        }
        self.orig_part.iter().filter(|(i, o)| ours[&get(offs, Some(*i))] == orig[o]).count() as i64
    }

    /// slotwant.score -> (met weight, agreement, -|frame - orig|, -moved)
    pub fn score(&self, offs: &Offs, frame: Option<i64>, base: &Offs, sizes: &HashMap<i64, i64>) -> [i64; 4] {
        let met: i64 = self.wants.iter().filter(|w| w.met(offs, frame, sizes)).map(|w| w.w).sum();
        let fd = match (frame, self.ofr) {
            (Some(f), Some(o)) => -(f - o).abs(),
            _ => 0,
        };
        let mv = if base.is_empty() {
            0
        } else {
            let keys: BTreeSet<i64> = offs.keys().chain(base.keys()).cloned().collect();
            -(keys.into_iter().filter(|&i| get(base, Some(i)) != get(offs, Some(i))).count() as i64)
        };
        [met, self.agreement(offs), fd, mv]
    }
}

fn sizes_of(e: &HashMap<i64, Elem>) -> HashMap<i64, i64> {
    e.iter().map(|(i, x)| (*i, x.size)).collect()
}

/// (score, edits, frame) per row, best first, and the base score.
pub fn search(s: &Snap, ctx: &Ctx, cands: &[Vec<String>], frame0: Option<i64>, depth: i64, pool: usize, top: usize)
              -> R<([i64; 4], Vec<([i64; 4], Vec<String>, Option<i64>)>)> {
    let res = base_run(s)?;
    let sz0 = sizes_of(&s.elems);
    let base_s = ctx.score(&res.offs, frame0, &res.offs, &sz0);
    let run = |ed: &[String]| -> Option<([i64; 4], Option<i64>)> {
        let (r, e) = run_edits(s, ed).ok()?;
        let fr = frame0.map(|f| f + (r.t - res.t));
        Some((ctx.score(&r.offs, fr, &res.offs, &sizes_of(&e.elems)), fr))
    };
    let two = |x: &[i64; 4]| (x[0], x[1]);
    let mut singles: Vec<([i64; 4], Vec<String>, Option<i64>)> = cands.par_iter()
        .filter_map(|ed| run(ed).map(|(sc, fr)| (sc, ed.clone(), fr))).collect();
    singles.sort_by(|a, b| b.0.cmp(&a.0));
    let mut rows: Vec<([i64; 4], Vec<String>, Option<i64>)> =
        singles.iter().filter(|x| two(&x.0) > two(&base_s)).cloned().collect();
    let pl: Vec<&([i64; 4], Vec<String>, Option<i64>)> =
        singles.iter().filter(|x| two(&x.0) != two(&base_s)).take(pool).collect();
    if depth >= 2 {
        let pairs: Vec<(usize, usize)> = (0..pl.len()).flat_map(|a| (a + 1..pl.len()).map(move |b| (a, b))).collect();
        let got: Vec<Option<([i64; 4], Vec<String>, Option<i64>)>> = pairs.par_iter().map(|&(a, b)| {
            let (s1, e1, _) = pl[a];
            let (s2, e2, _) = pl[b];
            let mut ed = e1.clone();
            ed.extend(e2.iter().cloned());
            let (sc, fr) = run(&ed)?;
            if two(&sc) > two(s1).max(two(s2)) { Some((sc, ed, fr)) } else { None }
        }).collect();
        rows.extend(got.into_iter().flatten());
    }
    let key = |x: &([i64; 4], Vec<String>, Option<i64>)| (x.0, -(x.1.len() as i64));
    rows.sort_by(|a, b| key(b).cmp(&key(a)));
    if depth >= 3 {
        let mut more = vec![];
        for (sc0, ed0, _) in rows.iter().take(10) {
            for (_, e3, _) in &pl {
                if ed0.contains(&e3[0]) {
                    continue;
                }
                let mut ed = ed0.clone();
                ed.extend(e3.iter().cloned());
                if let Some((sc, fr)) = run(&ed) {
                    if two(&sc) > two(sc0) {
                        more.push((sc, ed, fr));
                    }
                }
            }
        }
        rows.extend(more);
        rows.sort_by(|a, b| key(b).cmp(&key(a)));
    }
    rows.truncate(top);
    Ok((base_s, rows))
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default()
}

/// The `wantsearch` request: {snap, wants: [{kind, a, b, val, w}], cands: [[EDIT..]..], frame0, ofr,
/// orig_part: [[element, offset]..], depth, pool, top} -> {base: score, rows: [{sc, ed, fr}]}
pub fn search_json(req: &Value) -> R<Value> {
    let s = Snap::from_value(&req["snap"]);
    let wants = req["wants"].as_array().cloned().unwrap_or_default().iter().map(|w| Want {
        kind: w["kind"].as_str().unwrap_or("").to_string(),
        a: int(w.get("a")),
        b: int(w.get("b")),
        val: int(w.get("val")),
        w: int(w.get("w")).unwrap_or(1),
    }).collect();
    let orig_part = req["orig_part"].as_array().cloned().unwrap_or_default().iter()
        .filter_map(|p| Some((int(p.get(0))?, int(p.get(1))?))).collect();
    let ctx = Ctx { wants, orig_part, ofr: int(req.get("ofr")) };
    let cands: Vec<Vec<String>> = req["cands"].as_array().cloned().unwrap_or_default().iter().map(strs).collect();
    let (b, rows) = search(&s, &ctx, &cands, int(req.get("frame0")), int(req.get("depth")).unwrap_or(2),
                           int(req.get("pool")).unwrap_or(40) as usize, int(req.get("top")).unwrap_or(12) as usize)?;
    Ok(json!({
        "base": b,
        "rows": rows.iter().map(|(sc, ed, fr)| json!({"sc": sc, "ed": ed, "fr": fr})).collect::<Vec<_>>(),
    }))
}
