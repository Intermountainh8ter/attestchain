//! Rewind benchmark on synthetic SHA-256-linked logs with an anchor sequence.
//! An anchor is (count, head hash, tag); the tag is an unkeyed hash standing in
//! for a signature. A rewind truncates the log, appends honest records and
//! issues a fresh anchor over the result. A latest-anchor-only verifier checks
//! the chain and the newest anchor; history verifiers also compare against
//! anchors seen earlier.

use crate::sha256_hex;
use crate::tamper::Rng;
use crate::verifierbench::clopper_pearson;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug)]
pub struct Rec {
    pub prev: String,
    pub payload: String,
    pub hash: String,
}

#[derive(Clone, Debug)]
pub struct Anchor {
    pub count: usize,
    pub head: String,
    pub tag: String,
}

fn rec_hash(seq: usize, prev: &str, payload: &str) -> String {
    sha256_hex(format!("{seq}|{prev}|{payload}").as_bytes())
}

pub fn anchor_over(chain: &[Rec]) -> Anchor {
    let head = chain.last().map(|r| r.hash.clone()).unwrap_or_else(|| GENESIS.to_string());
    let tag = sha256_hex(format!("anchor|{}|{}", chain.len(), head).as_bytes());
    Anchor { count: chain.len(), head, tag }
}

pub fn append(rng: &mut Rng, chain: &mut Vec<Rec>) {
    let prev = chain.last().map(|r| r.hash.clone()).unwrap_or_else(|| GENESIS.to_string());
    let payload = sha256_hex(&rng.next().to_le_bytes());
    let hash = rec_hash(chain.len(), &prev, &payload);
    chain.push(Rec { prev, payload, hash });
}

pub fn chain_ok(chain: &[Rec], a: &Anchor) -> bool {
    let mut prev = GENESIS.to_string();
    for (i, r) in chain.iter().enumerate() {
        if r.prev != prev || r.hash != rec_hash(i, &r.prev, &r.payload) {
            return false;
        }
        prev = r.hash.clone();
    }
    let want = anchor_over(chain);
    a.count == want.count && a.head == want.head && a.tag == want.tag
}

#[derive(Clone, Copy, PartialEq)]
pub enum Verifier {
    LatestOnly,
    CountMonotonic,
    SeenMap,
}

/// `seen`: every anchor the verifier saw before (count -> head).
pub fn accepts(v: Verifier, chain: &[Rec], a: &Anchor, seen: &BTreeMap<usize, String>) -> bool {
    if !chain_ok(chain, a) {
        return false;
    }
    match v {
        Verifier::LatestOnly => true,
        Verifier::CountMonotonic => seen.keys().next_back().map_or(true, |&m| a.count >= m),
        Verifier::SeenMap => {
            let below = seen.keys().next_back().map_or(false, |&m| a.count < m);
            let conflict = seen.get(&a.count).map_or(false, |h| *h != a.head);
            !below && !conflict
        }
    }
}

const VERIFIERS: [(&str, Verifier); 3] = [
    ("latest_anchor_only", Verifier::LatestOnly),
    ("count_monotonic", Verifier::CountMonotonic),
    ("seen_count_to_head_map", Verifier::SeenMap),
];

/// Returns (rewound chain, new anchor) for a rewind of `n` records followed by `k` honest appends.
pub fn rewind(rng: &mut Rng, chain: &[Rec], n: usize, k: usize) -> (Vec<Rec>, Anchor) {
    let mut m = chain[..chain.len() - n].to_vec();
    for _ in 0..k {
        append(rng, &mut m);
    }
    let a = anchor_over(&m);
    (m, a)
}

fn cell(accepted: usize, n: usize) -> Value {
    let (lo, hi) = clopper_pearson(accepted, n);
    json!({
        "trials": n,
        "accepted": accepted,
        "accepted_share": if n == 0 { 0.0 } else { accepted as f64 / n as f64 },
        "ci95_exact": [lo, hi],
    })
}

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    let mut rng = Rng::new(seed);
    let mut acc = [[0usize; 3]; 3]; // scenario x verifier
    let mut trials = [0usize; 3];
    let mut clean = [0usize; 3];
    for _ in 0..chains {
        let mut chain = Vec::with_capacity(len + 8);
        let mut seen = BTreeMap::new();
        for _ in 0..len {
            append(&mut rng, &mut chain);
            let a = anchor_over(&chain);
            seen.insert(a.count, a.head);
        }
        let latest = anchor_over(&chain);
        let n = 1 + rng.below(4) as usize;
        for (vi, (_, v)) in VERIFIERS.iter().enumerate() {
            if !accepts(*v, &chain, &latest, &seen) {
                clean[vi] += 1;
            }
        }
        // scenario 0: below-count (one honest append); 1: equal-count-more-appends (n appends);
        // 2: exceeds old count (n + 1 appends).
        for (si, k) in [1usize, n, n + 1].into_iter().enumerate() {
            let (m, a) = rewind(&mut rng, &chain, n, k);
            trials[si] += 1;
            for (vi, (_, v)) in VERIFIERS.iter().enumerate() {
                if accepts(*v, &m, &a, &seen) {
                    acc[si][vi] += 1;
                }
            }
        }
    }
    let names = ["below_count_one_append", "back_to_old_count", "exceeds_old_count"];
    let mut out = serde_json::Map::new();
    // Headline fields: below-count scenario.
    for (vi, (vn, _)) in VERIFIERS.iter().enumerate() {
        out.insert(format!("{vn}_accepted_share"), cell(acc[0][vi], trials[0])["accepted_share"].clone());
    }
    let mut scen = serde_json::Map::new();
    for (si, sn) in names.iter().enumerate() {
        let mut o = serde_json::Map::new();
        for (vi, (vn, _)) in VERIFIERS.iter().enumerate() {
            o.insert(vn.to_string(), cell(acc[si][vi], trials[si]));
        }
        scen.insert(sn.to_string(), Value::Object(o));
    }
    out.insert("scenarios".to_string(), Value::Object(scen));
    let mut c = serde_json::Map::new();
    for (vi, (vn, _)) in VERIFIERS.iter().enumerate() {
        c.insert(vn.to_string(), cell(clean[vi], chains));
    }
    out.insert("clean_false_reject".to_string(), Value::Object(c));
    json!({ "seed": seed, "chains": chains, "len": len, "rewind": out })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Rng, Vec<Rec>, BTreeMap<usize, String>) {
        let mut rng = Rng::new(5);
        let mut c = Vec::new();
        let mut seen = BTreeMap::new();
        for _ in 0..10 {
            append(&mut rng, &mut c);
            let a = anchor_over(&c);
            seen.insert(a.count, a.head);
        }
        (rng, c, seen)
    }

    #[test]
    fn clean_accepted_by_all() {
        let (_, c, seen) = setup();
        let a = anchor_over(&c);
        for (_, v) in VERIFIERS {
            assert!(accepts(v, &c, &a, &seen));
        }
    }

    #[test]
    fn below_count_rewind() {
        let (mut rng, c, seen) = setup();
        let (m, a) = rewind(&mut rng, &c, 3, 1);
        assert!(accepts(Verifier::LatestOnly, &m, &a, &seen));
        assert!(!accepts(Verifier::CountMonotonic, &m, &a, &seen));
        assert!(!accepts(Verifier::SeenMap, &m, &a, &seen));
    }

    #[test]
    fn exceeding_rewind_passes_history() {
        let (mut rng, c, seen) = setup();
        let (m, a) = rewind(&mut rng, &c, 2, 3);
        assert!(accepts(Verifier::CountMonotonic, &m, &a, &seen));
        assert!(accepts(Verifier::SeenMap, &m, &a, &seen));
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 8), run(7, 20, 8));
    }
}
