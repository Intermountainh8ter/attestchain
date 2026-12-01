//! Payload-edit benchmark on synthetic hash-chained logs. One record's payload is edited at every
//! position without recomputing any hash. Verifiers: successor-link-only (record i's recomputed
//! hash must equal record i+1's prev), successor-link plus a pinned head digest, and
//! recompute-own-hash (each stored hash must match its recomputed hash and prev link).

use crate::dupbench::{build, Rec};
use crate::sha256_hex;
use crate::tamper::Rng;
use serde_json::{json, Value};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn rec_hash(r: &Rec) -> String {
    sha256_hex(format!("{}|{}|{}", r.seq, r.payload, r.prev).as_bytes())
}

pub fn accept_successor_link(c: &[Rec]) -> bool {
    if c.first().map_or(false, |r| r.prev != GENESIS) {
        return false;
    }
    c.windows(2).all(|w| rec_hash(&w[0]) == w[1].prev)
}

pub fn accept_anchored(c: &[Rec], head: &str) -> bool {
    accept_successor_link(c) && c.last().map_or(true, |r| rec_hash(r) == head)
}

pub fn accept_recompute_own(c: &[Rec]) -> bool {
    let mut prev = GENESIS;
    for r in c {
        if r.prev != prev || r.hash != rec_hash(r) {
            return false;
        }
        prev = &r.hash;
    }
    true
}

/// Edit record `i`'s payload, leaving every stored hash and link untouched.
pub fn edit(c: &[Rec], i: usize, rng: &mut Rng) -> Vec<Rec> {
    let mut v = c.to_vec();
    v[i].payload = sha256_hex(&rng.next().to_le_bytes())[..16].to_string();
    v
}

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    assert!(len >= 2, "len must be at least 2");
    let mut rng = Rng::new(seed);
    let mut det = vec![[0usize; 3]; len];
    let mut honest = [0usize; 3];
    for _ in 0..chains {
        let c = build(&mut rng, len);
        let head = c.last().unwrap().hash.clone();
        honest[0] += accept_successor_link(&c) as usize;
        honest[1] += accept_anchored(&c, &head) as usize;
        honest[2] += accept_recompute_own(&c) as usize;
        for i in 0..len {
            let e = edit(&c, i, &mut rng);
            det[i][0] += !accept_successor_link(&e) as usize;
            det[i][1] += !accept_anchored(&e, &head) as usize;
            det[i][2] += !accept_recompute_own(&e) as usize;
        }
    }
    let share = |x: usize| if chains == 0 { 0.0 } else { x as f64 / chains as f64 };
    let col = |k: usize| -> Vec<f64> { det.iter().map(|d| share(d[k])).collect() };
    json!({"seed": seed, "chains": chains, "len": len, "position": {
        "chains_tested": chains,
        "detected_share_linkonly_by_position": col(0),
        "detected_share_anchored_by_position": col(1),
        "detected_share_recompute_by_position": col(2),
        "detected_share_linkonly_last": share(det[len - 1][0]),
        "detected_share_anchored_last": share(det[len - 1][1]),
        "detected_share_recompute_last": share(det[len - 1][2]),
        "false_reject_share_linkonly": 1.0 - share(honest[0]),
        "false_reject_share_anchored": 1.0 - share(honest[1]),
        "false_reject_share_recompute": 1.0 - share(honest[2]),
    }})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_rules() {
        let mut rng = Rng::new(3);
        let c = build(&mut rng, 8);
        let head = c[7].hash.clone();
        assert!(accept_successor_link(&c) && accept_anchored(&c, &head) && accept_recompute_own(&c));
        for i in 0..8 {
            let e = edit(&c, i, &mut rng);
            assert_eq!(accept_successor_link(&e), i == 7);
            assert!(!accept_anchored(&e, &head));
            assert!(!accept_recompute_own(&e));
        }
    }

    #[test]
    fn run_shares() {
        let v = run(7, 20, 16);
        let s = &v["position"];
        assert_eq!(s["detected_share_linkonly_last"], 0.0);
        assert_eq!(s["detected_share_anchored_last"], 1.0);
        assert_eq!(s["detected_share_linkonly_by_position"][0], 1.0);
        assert_eq!(s["false_reject_share_anchored"], 0.0);
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 16), run(7, 20, 16));
    }
}
