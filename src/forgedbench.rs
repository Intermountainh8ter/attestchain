//! Stolen-key forgery benchmark on synthetic HMAC-tagged logs. A writer holding the signing key
//! inserts k forged records at a seeded position and re-tags every later link. Verifiers: keyed
//! (holds the same key), prefix anchor (index, plain hash held from the honest log) and an exact
//! (length, head hash) checkpoint taken after the last honest record.

use crate::keyedbench::{accept_anchor, accept_keyed, exact_interval, link};
use crate::tamper::Rng;
use serde_json::{json, Value};

const KS: [usize; 3] = [1, 5, 10];

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    assert!(len >= 2, "len must be at least 2");
    let mut rng = Rng::new(seed);
    let key: Vec<u8> = (0..32).map(|_| (rng.next() & 0xff) as u8).collect();
    let anchor_idx = len / 2;
    let mut det = [[0usize; 3]; 3]; // [k][keyed, anchor, checkpoint]
    let mut fr = [0usize; 3];
    for _ in 0..chains {
        let payloads: Vec<String> = (0..len)
            .map(|_| crate::sha256_hex(&rng.next().to_le_bytes())[..16].to_string())
            .collect();
        let c = link(&payloads, &key);
        let held = c[anchor_idx].plain;
        let (hlen, hhead) = (c.len(), c[len - 1].plain);
        let ck = |t: &[crate::keyedbench::Rec]| t.len() == hlen && t[hlen - 1].plain == hhead;
        fr[0] += !accept_keyed(&c, &key) as usize;
        fr[1] += !accept_anchor(&c, anchor_idx, &held) as usize;
        fr[2] += !ck(&c) as usize;
        let p = rng.below(len as u64 + 1) as usize;
        for (ki, &k) in KS.iter().enumerate() {
            let mut t = payloads.clone();
            for j in 0..k {
                t.insert(p + j, format!("forged-{}", crate::sha256_hex(&rng.next().to_le_bytes())[..8].to_string()));
            }
            let f = link(&t, &key);
            det[ki][0] += !accept_keyed(&f, &key) as usize;
            det[ki][1] += !accept_anchor(&f, anchor_idx, &held) as usize;
            det[ki][2] += !ck(&f) as usize;
        }
    }
    let n = chains;
    let share = |x: usize| if n == 0 { 0.0 } else { x as f64 / n as f64 };
    let mut o = json!({
        "chains_tested": n, "anchor_index": anchor_idx,
        "false_reject_share_keyed": share(fr[0]),
        "false_reject_share_prefix_anchor": share(fr[1]),
        "false_reject_share_checkpoint": share(fr[2]),
    });
    for (ki, &k) in KS.iter().enumerate() {
        for (vi, name) in ["keyed", "prefix_anchor", "checkpoint"].iter().enumerate() {
            o[format!("detected_share_k{k}_{name}")] = json!(share(det[ki][vi]));
            o[format!("detected_interval_k{k}_{name}")] = json!(exact_interval(det[ki][vi], n));
        }
    }
    json!({"seed": seed, "chains": chains, "len": len, "forged": o})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_hold() {
        let v = run(7, 60, 32);
        let f = &v["forged"];
        assert_eq!(f["detected_share_k10_keyed"], 0.0);
        assert_eq!(f["detected_share_k10_checkpoint"], 1.0);
        assert_eq!(f["detected_share_k1_checkpoint"], 1.0);
        assert_eq!(f["false_reject_share_keyed"], 0.0);
        assert_eq!(f["false_reject_share_prefix_anchor"], 0.0);
        assert_eq!(f["false_reject_share_checkpoint"], 0.0);
        let a = f["detected_share_k10_prefix_anchor"].as_f64().unwrap();
        assert!(a > 0.0 && a < 1.0);
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 32), run(7, 20, 32));
    }
}
