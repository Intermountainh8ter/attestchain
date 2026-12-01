//! Reorder benchmark on synthetic SHA-256-linked logs whose records carry a sequence number.
//! The attacker swaps k disjoint record pairs (each record keeps its own sequence number) and
//! recomputes every link from the first swapped position on. A link-only verifier is compared
//! with one that also checks contiguous sequence numbers.

use crate::sha256_hex;
use crate::tamper::Rng;
use crate::verifierbench::clopper_pearson;
use serde_json::{json, Value};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Numbers of swapped pairs per tampered chain.
pub const KS: [usize; 3] = [1, 2, 4];

#[derive(Clone, Debug)]
pub struct Rec {
    pub seq: u64,
    pub prev: String,
    pub payload: String,
    pub hash: String,
}

fn rec_hash(prev: &str, seq: u64, payload: &str) -> String {
    sha256_hex(format!("{prev}|{seq}|{payload}").as_bytes())
}

/// Honest chain of `len` records with seq 0..len.
pub fn build(rng: &mut Rng, len: usize) -> Vec<Rec> {
    let mut c: Vec<Rec> = Vec::with_capacity(len);
    for i in 0..len {
        let prev = c.last().map(|r| r.hash.clone()).unwrap_or_else(|| GENESIS.to_string());
        let payload = sha256_hex(&rng.next().to_le_bytes());
        let hash = rec_hash(&prev, i as u64, &payload);
        c.push(Rec { seq: i as u64, prev, payload, hash });
    }
    c
}

/// Swap `k` disjoint adjacent-or-distant pairs at seeded positions, then recompute all links.
pub fn swap_and_relink(chain: &[Rec], rng: &mut Rng, k: usize) -> Vec<Rec> {
    let n = chain.len();
    assert!(2 * k <= n, "need 2k <= len");
    let mut idx: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        idx.swap(i, rng.below(i as u64 + 1) as usize);
    }
    let mut o = chain.to_vec();
    for p in 0..k {
        o.swap(idx[2 * p], idx[2 * p + 1]);
    }
    let mut prev = GENESIS.to_string();
    for r in o.iter_mut() {
        r.prev = prev.clone();
        r.hash = rec_hash(&r.prev, r.seq, &r.payload);
        prev = r.hash.clone();
    }
    o
}

pub fn links_ok(c: &[Rec]) -> bool {
    let mut prev = GENESIS.to_string();
    for r in c {
        if r.prev != prev || r.hash != rec_hash(&r.prev, r.seq, &r.payload) {
            return false;
        }
        prev = r.hash.clone();
    }
    true
}

/// `check_seq`: also require seq == position.
pub fn verify(c: &[Rec], check_seq: bool) -> bool {
    links_ok(c) && (!check_seq || c.iter().enumerate().all(|(i, r)| r.seq == i as u64))
}

fn cell(k: usize, n: usize) -> Value {
    let (lo, hi) = clopper_pearson(k, n);
    json!({
        "trials": n,
        "rejected": k,
        "rejected_share": if n == 0 { 0.0 } else { k as f64 / n as f64 },
        "ci95_exact": [lo, hi],
    })
}

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    assert!(len >= 2 * KS[KS.len() - 1], "len too small for the largest k");
    let mut rng = Rng::new(seed);
    let mut honest = [0usize; 2];
    let mut sw = vec![[0usize; 2]; KS.len()];
    for _ in 0..chains {
        let c = build(&mut rng, len);
        for (vi, s) in [false, true].iter().enumerate() {
            if !verify(&c, *s) {
                honest[vi] += 1;
            }
        }
        for (ki, k) in KS.iter().enumerate() {
            let t = swap_and_relink(&c, &mut rng, *k);
            for (vi, s) in [false, true].iter().enumerate() {
                if !verify(&t, *s) {
                    sw[ki][vi] += 1;
                }
            }
        }
    }
    let mut out = serde_json::Map::new();
    let h0 = cell(honest[0], chains);
    let h1 = cell(honest[1], chains);
    out.insert("link_only_false_reject_share_honest".into(), h0["rejected_share"].clone());
    out.insert("seq_check_false_reject_share_honest".into(), h1["rejected_share"].clone());
    out.insert("by_case_honest".into(), json!({"link_only": h0, "seq_check": h1}));
    for (ki, k) in KS.iter().enumerate() {
        let a = cell(sw[ki][0], chains);
        let b = cell(sw[ki][1], chains);
        out.insert(format!("link_only_detected_share_swap_{k}"), a["rejected_share"].clone());
        out.insert(format!("seq_check_detected_share_swap_{k}"), b["rejected_share"].clone());
        out.insert(format!("by_case_swap_{k}"), json!({"link_only": a, "seq_check": b}));
    }
    let tot = chains * KS.len();
    let lo: usize = sw.iter().map(|r| r[0]).sum();
    let sq: usize = sw.iter().map(|r| r[1]).sum();
    out.insert("link_only_detected_share_recomputed".into(), cell(lo, tot)["rejected_share"].clone());
    out.insert("seq_check_detected_share_recomputed".into(), cell(sq, tot)["rejected_share"].clone());
    json!({"seed": seed, "chains": chains, "len": len, "ks": KS, "reorder": out})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honest_passes_both() {
        let c = build(&mut Rng::new(3), 16);
        assert!(verify(&c, false) && verify(&c, true));
    }

    #[test]
    fn relinked_swap_evades_link_only_but_not_seq() {
        let c = build(&mut Rng::new(3), 16);
        for k in KS {
            let t = swap_and_relink(&c, &mut Rng::new(4), k);
            assert!(verify(&t, false) && !verify(&t, true));
        }
    }

    #[test]
    fn swap_without_relink_breaks_links() {
        let mut c = build(&mut Rng::new(3), 16);
        c.swap(2, 9);
        assert!(!verify(&c, false));
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 16), run(7, 20, 16));
    }
}
