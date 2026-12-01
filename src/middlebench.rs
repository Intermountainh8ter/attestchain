//! Middle-deletion benchmark on synthetic SHA-256-linked logs. Each record stores
//! its own sequence number, which is hashed with the previous hash and payload.
//! Three attacker models delete k interior records; three verifiers are compared.

use crate::sha256_hex;
use crate::tamper::Rng;
use crate::verifierbench::clopper_pearson;
use serde_json::{json, Value};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug)]
pub struct Rec {
    pub seq: usize,
    pub prev: String,
    pub payload: String,
    pub hash: String,
}

fn rec_hash(seq: usize, prev: &str, payload: &str) -> String {
    sha256_hex(format!("{seq}|{prev}|{payload}").as_bytes())
}

pub fn build(rng: &mut Rng, len: usize) -> Vec<Rec> {
    let mut c: Vec<Rec> = Vec::with_capacity(len);
    for i in 0..len {
        let prev = c.last().map(|r| r.hash.clone()).unwrap_or_else(|| GENESIS.to_string());
        let payload = sha256_hex(&rng.next().to_le_bytes());
        let hash = rec_hash(i, &prev, &payload);
        c.push(Rec { seq: i, prev, payload, hash });
    }
    c
}

#[derive(Clone, Copy, PartialEq)]
pub enum Attacker {
    StaleLinks,
    Recomputed,
    RecomputedRenumbered,
}

/// Deletes the records at `idx` (interior positions) and applies the attacker's repair.
pub fn delete_middle(chain: &[Rec], idx: &[usize], a: Attacker) -> Vec<Rec> {
    let mut out: Vec<Rec> = chain
        .iter()
        .enumerate()
        .filter(|(i, _)| !idx.contains(i))
        .map(|(_, r)| r.clone())
        .collect();
    if a == Attacker::StaleLinks {
        return out;
    }
    let mut prev = GENESIS.to_string();
    for (i, r) in out.iter_mut().enumerate() {
        if a == Attacker::RecomputedRenumbered {
            r.seq = i;
        }
        r.prev = prev.clone();
        r.hash = rec_hash(r.seq, &r.prev, &r.payload);
        prev = r.hash.clone();
    }
    out
}

/// Links and each record's hash (using its stored seq) are consistent.
pub fn chain_only(chain: &[Rec]) -> bool {
    let mut prev = GENESIS.to_string();
    for r in chain {
        if r.prev != prev || r.hash != rec_hash(r.seq, &r.prev, &r.payload) {
            return false;
        }
        prev = r.hash.clone();
    }
    true
}

pub fn seq_gap(chain: &[Rec]) -> bool {
    chain_only(chain) && chain.iter().enumerate().all(|(i, r)| r.seq == i)
}

pub fn external_count(chain: &[Rec], count: usize) -> bool {
    chain_only(chain) && chain.len() == count
}

fn cell(flagged: usize, n: usize) -> Value {
    let (lo, hi) = clopper_pearson(flagged, n);
    json!({
        "trials": n,
        "flagged": flagged,
        "flagged_share": if n == 0 { 0.0 } else { flagged as f64 / n as f64 },
        "ci95_exact": [lo, hi],
    })
}

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    let mut rng = Rng::new(seed);
    let atk = [
        ("stale", Attacker::StaleLinks),
        ("recomputed_no_renumber", Attacker::Recomputed),
        ("recomputed", Attacker::RecomputedRenumbered),
    ];
    let mut fl = [[0usize; 3]; 3]; // attacker x verifier (chain_only, seq_gap, external_count)
    let mut clean = [0usize; 3];
    for _ in 0..chains {
        let c = build(&mut rng, len);
        if !chain_only(&c) { clean[0] += 1; }
        if !seq_gap(&c) { clean[1] += 1; }
        if !external_count(&c, len) { clean[2] += 1; }
        // k distinct interior positions in 1..len-1 (each has a successor).
        let k = 1 + rng.below(4) as usize;
        let mut idx: Vec<usize> = Vec::new();
        while idx.len() < k {
            let p = 1 + rng.below((len - 2) as u64) as usize;
            if !idx.contains(&p) { idx.push(p); }
        }
        for (ai, (_, a)) in atk.iter().enumerate() {
            let m = delete_middle(&c, &idx, *a);
            if !chain_only(&m) { fl[ai][0] += 1; }
            if !seq_gap(&m) { fl[ai][1] += 1; }
            if !external_count(&m, len) { fl[ai][2] += 1; }
        }
    }
    let vn = ["chain_only", "sequence_gap", "external_count"];
    let mut out = serde_json::Map::new();
    for (ai, (an, _)) in atk.iter().enumerate() {
        let mut o = serde_json::Map::new();
        for (vi, v) in vn.iter().enumerate() {
            o.insert(v.to_string(), cell(fl[ai][vi], chains));
            out.insert(format!("{an}_{v}_flagged_share"), cell(fl[ai][vi], chains)["flagged_share"].clone());
        }
        out.insert(format!("by_attacker_{an}"), Value::Object(o));
    }
    let mut c = serde_json::Map::new();
    for (vi, v) in vn.iter().enumerate() {
        c.insert(v.to_string(), cell(clean[vi], chains));
    }
    out.insert("clean_false_flag".to_string(), Value::Object(c));
    json!({ "seed": seed, "chains": chains, "len": len, "middle_delete": out })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_passes() {
        let c = build(&mut Rng::new(3), 10);
        assert!(chain_only(&c) && seq_gap(&c) && external_count(&c, 10));
    }

    #[test]
    fn stale_links_flagged() {
        let c = build(&mut Rng::new(3), 10);
        let m = delete_middle(&c, &[4], Attacker::StaleLinks);
        assert!(!chain_only(&m));
    }

    #[test]
    fn recomputed_hits_gap_only() {
        let c = build(&mut Rng::new(3), 10);
        let m = delete_middle(&c, &[2, 5], Attacker::Recomputed);
        assert!(chain_only(&m) && !seq_gap(&m) && !external_count(&m, 10));
    }

    #[test]
    fn renumbered_hits_count_only() {
        let c = build(&mut Rng::new(3), 10);
        let m = delete_middle(&c, &[2, 5], Attacker::RecomputedRenumbered);
        assert!(chain_only(&m) && seq_gap(&m) && !external_count(&m, 10));
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 8), run(7, 20, 8));
    }
}
