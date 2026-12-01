//! Self-rehash benchmark on synthetic SHA-256-linked logs. The attacker rewrites one record's
//! payload at every position in turn, recomputes that record's hash and every later link. A
//! link-only verifier is compared with one that also holds a pinned head digest taken before
//! the mutation.

use crate::reorderbench::{build, links_ok, Rec};
use crate::sha256_hex;
use crate::tamper::Rng;
use serde_json::{json, Value};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn rec_hash(prev: &str, seq: u64, payload: &str) -> String {
    sha256_hex(format!("{prev}|{seq}|{payload}").as_bytes())
}

/// Rewrite the payload at `pos` and recompute that hash and all later links.
pub fn rewrite_and_relink(chain: &[Rec], pos: usize, new_payload: String) -> Vec<Rec> {
    let mut o = chain.to_vec();
    o[pos].payload = new_payload;
    let mut prev = if pos == 0 { GENESIS.to_string() } else { o[pos - 1].hash.clone() };
    for r in o.iter_mut().skip(pos) {
        r.prev = prev.clone();
        r.hash = rec_hash(&r.prev, r.seq, &r.payload);
        prev = r.hash.clone();
    }
    o
}

/// `head`: pinned head digest; verifier also requires the final hash to equal it.
pub fn verify(c: &[Rec], head: Option<&str>) -> bool {
    links_ok(c) && head.map_or(true, |h| c.last().map(|r| r.hash.as_str()) == Some(h))
}

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    assert!(len >= 1, "len must be at least 1");
    let mut rng = Rng::new(seed);
    let mut honest = [0usize; 2];
    let mut det = vec![[0usize; 2]; len];
    for _ in 0..chains {
        let c = build(&mut rng, len);
        let head = c.last().unwrap().hash.clone();
        if !verify(&c, None) {
            honest[0] += 1;
        }
        if !verify(&c, Some(&head)) {
            honest[1] += 1;
        }
        for (p, d) in det.iter_mut().enumerate() {
            let t = rewrite_and_relink(&c, p, sha256_hex(&rng.next().to_le_bytes()));
            if !verify(&t, None) {
                d[0] += 1;
            }
            if !verify(&t, Some(&head)) {
                d[1] += 1;
            }
        }
    }
    let tot = chains * len;
    let lo: usize = det.iter().map(|d| d[0]).sum();
    let hd: usize = det.iter().map(|d| d[1]).sum();
    let share = |k: usize, n: usize| if n == 0 { 0.0 } else { k as f64 / n as f64 };
    let by_pos: Vec<Value> = det
        .iter()
        .enumerate()
        .map(|(p, d)| json!({"position": p, "trials": chains,
            "without_head_digest": share(d[0], chains), "with_head_digest": share(d[1], chains)}))
        .collect();
    json!({"seed": seed, "chains": chains, "len": len, "rehash": {
        "detected_share_without_head_digest": share(lo, tot),
        "detected_share_with_head_digest": share(hd, tot),
        "false_reject_share_honest_without_head_digest": share(honest[0], chains),
        "false_reject_share_honest_with_head_digest": share(honest[1], chains),
        "by_position": by_pos,
    }})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_evades_link_only_not_head() {
        let c = build(&mut Rng::new(3), 16);
        let head = c.last().unwrap().hash.clone();
        for p in 0..16 {
            let t = rewrite_and_relink(&c, p, "x".repeat(p + 1));
            assert!(verify(&t, None));
            assert!(!verify(&t, Some(&head)));
        }
    }

    #[test]
    fn honest_passes_both() {
        let c = build(&mut Rng::new(3), 16);
        let head = c.last().unwrap().hash.clone();
        assert!(verify(&c, None) && verify(&c, Some(&head)));
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 16), run(7, 20, 16));
    }
}
