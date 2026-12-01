//! Duplicate-record benchmark on synthetic hash-chained logs. One existing record is copied and
//! inserted at a seeded later position. Two attackers: naive (the copy keeps its old sequence
//! number, prev link and hash) and relinking (the copy and every later record are renumbered,
//! relinked and rehashed). Verifiers: link-only (prev link and record hash), contiguity (link-only
//! plus sequence numbers 0..n), and payload-uniqueness (contiguity plus no repeated payload).

use crate::sha256_hex;
use crate::tamper::Rng;
use serde_json::{json, Value};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone)]
pub struct Rec {
    pub seq: u64,
    pub payload: String,
    pub prev: String,
    pub hash: String,
}

fn rec_hash(seq: u64, payload: &str, prev: &str) -> String {
    sha256_hex(format!("{seq}|{payload}|{prev}").as_bytes())
}

/// Rebuild seq, prev and hash for a payload list.
pub fn link(payloads: &[String]) -> Vec<Rec> {
    let mut prev = GENESIS.to_string();
    let mut out = Vec::with_capacity(payloads.len());
    for (i, p) in payloads.iter().enumerate() {
        let hash = rec_hash(i as u64, p, &prev);
        out.push(Rec { seq: i as u64, payload: p.clone(), prev: prev.clone(), hash: hash.clone() });
        prev = hash;
    }
    out
}

pub fn build(rng: &mut Rng, len: usize) -> Vec<Rec> {
    let payloads: Vec<String> = (0..len).map(|_| sha256_hex(&rng.next().to_le_bytes())[..16].to_string()).collect();
    link(&payloads)
}

pub fn accept_link_only(c: &[Rec]) -> bool {
    let mut prev = GENESIS;
    for r in c {
        if r.prev != prev || r.hash != rec_hash(r.seq, &r.payload, &r.prev) {
            return false;
        }
        prev = &r.hash;
    }
    true
}

pub fn accept_contiguous(c: &[Rec]) -> bool {
    accept_link_only(c) && c.iter().enumerate().all(|(i, r)| r.seq == i as u64)
}

pub fn accept_unique(c: &[Rec]) -> bool {
    if !accept_contiguous(c) {
        return false;
    }
    let mut seen = std::collections::HashSet::new();
    c.iter().all(|r| seen.insert(r.payload.as_str()))
}

/// Naive copy of record `j` inserted at index `p` with its old fields.
pub fn naive_dup(c: &[Rec], j: usize, p: usize) -> Vec<Rec> {
    let mut v = c.to_vec();
    v.insert(p, c[j].clone());
    v
}

/// Copy of record `j`'s payload inserted at index `p`, everything relinked and renumbered.
pub fn relinked_dup(c: &[Rec], j: usize, p: usize) -> Vec<Rec> {
    let mut payloads: Vec<String> = c.iter().map(|r| r.payload.clone()).collect();
    payloads.insert(p, c[j].payload.clone());
    link(&payloads)
}

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    assert!(len >= 2, "len must be at least 2");
    let mut rng = Rng::new(seed);
    let (mut honest, mut n) = ([0usize; 3], 0usize);
    let (mut nv, mut rl) = ([0usize; 3], [0usize; 3]);
    for _ in 0..chains {
        let c = build(&mut rng, len);
        let j = rng.below(len as u64 - 1) as usize;
        let p = j + 1 + rng.below((len - j) as u64) as usize;
        n += 1;
        let vs: [fn(&[Rec]) -> bool; 3] = [accept_link_only, accept_contiguous, accept_unique];
        let (a, b) = (naive_dup(&c, j, p), relinked_dup(&c, j, p));
        for (i, f) in vs.iter().enumerate() {
            honest[i] += f(&c) as usize;
            nv[i] += f(&a) as usize;
            rl[i] += f(&b) as usize;
        }
    }
    let share = |x: usize| if n == 0 { 0.0 } else { x as f64 / n as f64 };
    json!({"seed": seed, "chains": chains, "len": len, "duplicate": {
        "chains_tested": n,
        "accepted_share_naive_link_only": share(nv[0]),
        "accepted_share_naive_contiguity": share(nv[1]),
        "accepted_share_naive_payload_unique": share(nv[2]),
        "accepted_share_relinked_link_only": share(rl[0]),
        "accepted_share_relinked_contiguity": share(rl[1]),
        "accepted_share_relinked_payload_unique": share(rl[2]),
        "false_reject_share_link_only": 1.0 - share(honest[0]),
        "false_reject_share_contiguity": 1.0 - share(honest[1]),
        "false_reject_share_payload_unique": 1.0 - share(honest[2]),
    }})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_rules() {
        let mut rng = Rng::new(3);
        let c = build(&mut rng, 8);
        assert!(accept_unique(&c));
        for j in 0..7 {
            for p in (j + 1)..=8 {
                let a = naive_dup(&c, j, p);
                assert!(!accept_link_only(&a));
                let b = relinked_dup(&c, j, p);
                assert!(accept_link_only(&b));
                assert!(accept_contiguous(&b));
                assert!(!accept_unique(&b));
            }
        }
    }

    #[test]
    fn run_shares() {
        let v = run(7, 20, 16);
        let s = &v["duplicate"];
        assert_eq!(s["accepted_share_naive_link_only"], 0.0);
        assert_eq!(s["accepted_share_relinked_link_only"], 1.0);
        assert_eq!(s["accepted_share_relinked_contiguity"], 1.0);
        assert_eq!(s["accepted_share_relinked_payload_unique"], 0.0);
        assert_eq!(s["false_reject_share_payload_unique"], 0.0);
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 16), run(7, 20, 16));
    }
}
