//! CPython 3.12's iteration order of a set of str, under PYTHONHASHSEED=0 (hash randomization off: SipHash-1-3 with a
//! zero key, Objects/setobject.c's table, linear probes and resizes). Where a tool iterates a set of names, the Rust
//! port walks this order: the order Python gives with PYTHONHASHSEED=0 (any other seed is another, equally valid run).

fn rotl(x: u64, b: u32) -> u64 {
    x.rotate_left(b)
}

/// hash(s) for an ASCII / latin-1 str with PYTHONHASHSEED=0 (Python/pyhash.c siphash13, k0 = k1 = 0).
pub fn str_hash(s: &str) -> i64 {
    let data: Vec<u8> = s.chars().map(|c| c as u32 as u8).collect();
    if data.is_empty() {
        return 0;
    }
    let (k0, k1) = (0u64, 0u64);
    let mut v0 = k0 ^ 0x736f6d6570736575;
    let mut v1 = k1 ^ 0x646f72616e646f6d;
    let mut v2 = k0 ^ 0x6c7967656e657261;
    let mut v3 = k1 ^ 0x7465646279746573;
    let round = |v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64| {
        *v0 = v0.wrapping_add(*v1); *v2 = v2.wrapping_add(*v3);
        *v1 = rotl(*v1, 13) ^ *v0; *v3 = rotl(*v3, 16) ^ *v2;
        *v0 = rotl(*v0, 32);
        *v2 = v2.wrapping_add(*v1); *v0 = v0.wrapping_add(*v3);
        *v1 = rotl(*v1, 17) ^ *v2; *v3 = rotl(*v3, 21) ^ *v0;
        *v2 = rotl(*v2, 32);
    };
    let mut b = (data.len() as u64) << 56;
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let mi = u64::from_le_bytes(c.try_into().unwrap());
        v3 ^= mi;
        round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= mi;
    }
    let mut t = [0u8; 8];
    for (i, &x) in chunks.remainder().iter().enumerate() {
        t[i] = x;
    }
    b |= u64::from_le_bytes(t);
    v3 ^= b;
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;
    v2 ^= 0xff;
    for _ in 0..3 {
        round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    let h = ((v0 ^ v1) ^ (v2 ^ v3)) as i64;
    if h == -1 { -2 } else { h }
}

const LINEAR_PROBES: usize = 9;
const PERTURB_SHIFT: u32 = 5;
const MINSIZE: usize = 8;

/// A CPython set of str (no deletions): insertion and resizing as setobject.c does them.
pub struct PySet {
    table: Vec<Option<(i64, String)>>,
    fill: usize,
}

impl Default for PySet {
    fn default() -> Self {
        PySet { table: vec![None; MINSIZE], fill: 0 }
    }
}

impl PySet {
    fn mask(&self) -> usize {
        self.table.len() - 1
    }

    fn insert_clean(table: &mut [Option<(i64, String)>], hash: i64, key: String) {
        let mask = table.len() - 1;
        let mut perturb = hash as u64;
        let mut i = (hash as u64 as usize) & mask;
        loop {
            if table[i].is_none() {
                table[i] = Some((hash, key));
                return;
            }
            if i + LINEAR_PROBES <= mask {
                for j in 1..=LINEAR_PROBES {
                    if table[i + j].is_none() {
                        table[i + j] = Some((hash, key));
                        return;
                    }
                }
            }
            perturb >>= PERTURB_SHIFT;
            i = (i.wrapping_mul(5).wrapping_add(1).wrapping_add(perturb as usize)) & mask;
        }
    }

    fn resize(&mut self, minused: usize) {
        let mut newsize = MINSIZE;
        while newsize <= minused {
            newsize <<= 1;
        }
        let old = std::mem::replace(&mut self.table, vec![None; newsize]);
        for (h, k) in old.into_iter().flatten() {
            Self::insert_clean(&mut self.table, h, k);
        }
    }

    pub fn len(&self) -> usize {
        self.fill
    }
    pub fn is_empty(&self) -> bool {
        self.fill == 0
    }

    /// set.add(key)
    pub fn add(&mut self, key: &str) {
        self.add_hashed(str_hash(key), key)
    }

    fn add_hashed(&mut self, hash: i64, key: &str) {
        let mask = self.mask();
        let mut i = (hash as u64 as usize) & mask;
        let mut perturb = hash as u64;
        loop {
            let probes = if i + LINEAR_PROBES <= mask { LINEAR_PROBES } else { 0 };
            for j in 0..=probes {
                match &self.table[i + j] {
                    None => {
                        self.table[i + j] = Some((hash, key.to_string()));
                        self.fill += 1;
                        if self.fill * 5 < mask * 3 {
                            return;
                        }
                        let used = self.fill;
                        self.resize(if used > 50000 { used * 2 } else { used * 4 });
                        return;
                    }
                    Some((h, k)) if *h == hash && k == key => return,
                    _ => {}
                }
            }
            perturb >>= PERTURB_SHIFT;
            i = (i.wrapping_mul(5).wrapping_add(1).wrapping_add(perturb as usize)) & mask;
        }
    }

    /// set.update(d) for a dict d with these keys (insertion order): one presize, then each key.
    pub fn update_dict<'k>(&mut self, keys: impl ExactSizeIterator<Item = &'k str>) {
        let n = keys.len();
        if (self.fill + n) * 5 >= self.mask() * 3 {
            self.resize((self.fill + n) * 2);
        }
        for k in keys {
            self.add(k);
        }
    }

    /// The iteration order.
    pub fn order(&self) -> Vec<String> {
        self.table.iter().flatten().map(|(_, k)| k.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn seed0() {
        // PYTHONHASHSEED=0 python -c "print(hash('eax'), hash('ecx'))", and two set orders
        assert_eq!(str_hash("eax"), 1162598143880940485);
        assert_eq!(str_hash("ecx"), 2311054045287089816);
        let mut s = PySet::default();
        for k in ["eax", "ecx", "edx", "ebx", "esi", "edi"] {
            s.add(k);
        }
        assert_eq!(s.order(), ["edx", "eax", "ebx", "edi", "ecx", "esi"]);
        let mut u = PySet::default();
        u.update_dict(["esi", "eax"].into_iter());
        u.update_dict(["edx", "edi", "ebx", "ecx"].into_iter());
        assert_eq!(u.order(), ["edx", "eax", "ebx", "edi", "ecx", "esi"]);
    }
}
