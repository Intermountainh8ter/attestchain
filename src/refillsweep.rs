//! Model-free refill sweep: the newest k records are removed and k fresh
//! valid-linked records appended; detection by anchor type.

use crate::tamper::{build_chain, checkpoint_of, record_hash, verify, Record, Rng, NOT_AFTER};
use serde_json::{json, Value};

pub const MAX_K: usize = 8;

/// Replace the newest `k` records with `k` fresh records that link correctly.
pub fn refill(rng: &mut Rng, log: &[Record], k: usize) -> Vec<Record> {
    let keep = log.len() - k;
    let mut out: Vec<Record> = log[..keep].to_vec();
    for i in keep..log.len() {
        let prev = out.last().map(|r| r.hash.clone()).unwrap_or_else(|| {
            "0000000000000000000000000000000000000000000000000000000000000000".to_string()
        });
        let payload = crate::sha256_hex(&rng.next().to_le_bytes());
        let hash = record_hash(i as u64, &prev, &payload, NOT_AFTER);
        out.push(Record { seq: i as u64, prev, payload, not_after: NOT_AFTER, hash });
    }
    out
}

fn length_anchor_ok(log: &[Record], anchor_len: usize) -> bool {
    verify(log, 0, None) && log.len() == anchor_len
}

fn head_anchor_ok(log: &[Record], head: &str) -> bool {
    verify(log, 0, None) && log.last().map(|r| r.hash.as_str()).unwrap_or("") == head
}

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    assert!(len > MAX_K);
    let mut rng = Rng::new(seed);
    let (mut chain_only, mut length, mut head, mut constant) = (0usize, 0usize, 0usize, 0usize);
    let mut trials = 0usize;
    let mut false_rejects = [0usize; 3];
    let mut head_by_k = vec![0usize; MAX_K];
    for _ in 0..chains {
        let log = build_chain(&mut rng, len);
        let cp = checkpoint_of(&log);
        if !verify(&log, 0, None) {
            false_rejects[0] += 1;
        }
        if !length_anchor_ok(&log, cp.len) {
            false_rejects[1] += 1;
        }
        if !head_anchor_ok(&log, &cp.head) {
            false_rejects[2] += 1;
        }
        for k in 1..=MAX_K {
            let t = refill(&mut rng, &log, k);
            trials += 1;
            constant += 0; // constant-accept never detects
            if !verify(&t, 0, None) {
                chain_only += 1;
            }
            if !length_anchor_ok(&t, cp.len) {
                length += 1;
            }
            if !head_anchor_ok(&t, &cp.head) {
                head += 1;
                head_by_k[k - 1] += 1;
            }
        }
    }
    let r = |n: usize| n as f64 / trials as f64;
    let per_k: serde_json::Map<String, Value> = head_by_k
        .iter()
        .enumerate()
        .map(|(i, &n)| ((i + 1).to_string(), json!(n as f64 / chains as f64)))
        .collect();
    json!({
        "seed": seed, "chains": chains, "len": len, "max_k": MAX_K,
        "refill": {
            "trials": trials,
            "detection_rate_by_anchor": {
                "chain_only": r(chain_only),
                "length_anchor": r(length),
                "head_hash_anchor": r(head),
                "constant_accept_baseline": r(constant),
            },
            "head_hash_detection_rate_by_k": Value::Object(per_k),
            "anchor_bytes": {"chain_only": 0, "length_anchor": 8, "head_hash_anchor": 32},
            "untampered_false_rejects": {
                "chain_only": false_rejects[0],
                "length_anchor": false_rejects[1],
                "head_hash_anchor": false_rejects[2],
            },
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refill_is_chain_valid_and_changes_head() {
        let mut rng = Rng::new(1);
        let log = build_chain(&mut rng, 16);
        let t = refill(&mut rng, &log, 3);
        assert!(verify(&t, 0, None));
        assert_eq!(t.len(), log.len());
        assert_ne!(t.last().unwrap().hash, log.last().unwrap().hash);
        assert_eq!(t[12].hash, log[12].hash);
    }
    #[test]
    fn rates_and_determinism() {
        let a = run(7, 50, 64);
        assert_eq!(a, run(7, 50, 64));
        let d = &a["refill"]["detection_rate_by_anchor"];
        assert_eq!(d["chain_only"], 0.0);
        assert_eq!(d["length_anchor"], 0.0);
        assert_eq!(d["head_hash_anchor"], 1.0);
        assert_eq!(d["constant_accept_baseline"], 0.0);
        let f = &a["refill"]["untampered_false_rejects"];
        assert_eq!(f["head_hash_anchor"], 0);
        assert_eq!(f["length_anchor"], 0);
    }
}
