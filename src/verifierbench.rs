//! Verifier-variant benchmark on synthetic SHA-256-linked record chains.
//! A stored-link-only verifier checks seq and `prev == previous stored hash`;
//! a recompute verifier also re-derives each hash from the record's bytes.
//! Three attacker models mutate one record's payload: edit only, edit plus
//! own-hash rewrite, edit plus rewrite of every downstream hash.

use crate::sha256_hex;
use crate::tamper::{build_chain, checkpoint_of, record_hash, Checkpoint, Record, Rng};
use serde_json::{json, Value};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn verify_stored_link_only(chain: &[Record]) -> bool {
    let mut prev = GENESIS.to_string();
    for (i, r) in chain.iter().enumerate() {
        if r.seq != i as u64 || r.prev != prev {
            return false;
        }
        prev = r.hash.clone();
    }
    true
}

pub fn verify_recompute(chain: &[Record], cp: Option<&Checkpoint>) -> bool {
    let mut prev = GENESIS.to_string();
    for (i, r) in chain.iter().enumerate() {
        if r.seq != i as u64
            || r.prev != prev
            || r.hash != record_hash(r.seq, &r.prev, &r.payload, r.not_after)
        {
            return false;
        }
        prev = r.hash.clone();
    }
    match cp {
        Some(c) => chain.len() == c.len && chain.last().map(|r| r.hash.as_str()) == Some(c.head.as_str()),
        None => true,
    }
}

#[derive(Clone, Copy)]
pub enum Attack {
    EditOnly,
    OwnHashRewrite,
    DownstreamRewrite,
}
pub const ATTACKS: [(&str, Attack); 3] = [
    ("edit_only", Attack::EditOnly),
    ("own_hash_rewrite", Attack::OwnHashRewrite),
    ("downstream_rewrite", Attack::DownstreamRewrite),
];

pub fn mutate(chain: &[Record], pos: usize, attack: Attack) -> Vec<Record> {
    let mut m = chain.to_vec();
    m[pos].payload = sha256_hex(format!("tampered|{}|{}", pos, m[pos].payload).as_bytes());
    match attack {
        Attack::EditOnly => {}
        Attack::OwnHashRewrite => {
            m[pos].hash = record_hash(m[pos].seq, &m[pos].prev, &m[pos].payload, m[pos].not_after);
        }
        Attack::DownstreamRewrite => {
            for i in pos..m.len() {
                if i > pos {
                    m[i].prev = m[i - 1].hash.clone();
                }
                m[i].hash = record_hash(m[i].seq, &m[i].prev, &m[i].payload, m[i].not_after);
            }
        }
    }
    m
}

/// Exact (Clopper-Pearson) 95% interval for k successes in n trials.
pub fn clopper_pearson(k: usize, n: usize) -> (f64, f64) {
    if n == 0 {
        return (0.0, 1.0);
    }
    // P(X >= k | p) and P(X <= k | p) via direct binomial sums in log space.
    let ln_choose = |n: usize, i: usize| -> f64 {
        (1..=i).map(|j| ((n - j + 1) as f64 / j as f64).ln()).sum()
    };
    let pmf = |i: usize, p: f64| -> f64 {
        if p <= 0.0 {
            return if i == 0 { 1.0 } else { 0.0 };
        }
        if p >= 1.0 {
            return if i == n { 1.0 } else { 0.0 };
        }
        (ln_choose(n, i) + i as f64 * p.ln() + (n - i) as f64 * (1.0 - p).ln()).exp()
    };
    let upper_tail = |p: f64| -> f64 { (k..=n).map(|i| pmf(i, p)).sum() };
    let lower_tail = |p: f64| -> f64 { (0..=k).map(|i| pmf(i, p)).sum() };
    let alpha = 0.025;
    let lo = if k == 0 {
        0.0
    } else {
        let (mut a, mut b) = (0.0, 1.0);
        for _ in 0..60 {
            let mid = (a + b) / 2.0;
            if upper_tail(mid) < alpha { a = mid } else { b = mid }
        }
        (a + b) / 2.0
    };
    let hi = if k == n {
        1.0
    } else {
        let (mut a, mut b) = (0.0, 1.0);
        for _ in 0..60 {
            let mid = (a + b) / 2.0;
            if lower_tail(mid) > alpha { a = mid } else { b = mid }
        }
        (a + b) / 2.0
    };
    (lo, hi)
}

fn cell(rejected: usize, n: usize) -> Value {
    let (lo, hi) = clopper_pearson(rejected, n);
    json!({
        "trials": n,
        "rejected": rejected,
        "rejected_share": if n == 0 { 0.0 } else { rejected as f64 / n as f64 },
        "ci95_exact": [lo, hi],
    })
}

type Verifier = Box<dyn Fn(&[Record], &Checkpoint) -> bool>;

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    let mut rng = Rng::new(seed);
    let verifiers: Vec<(&str, Verifier)> = vec![
        ("stored_link_only", Box::new(|c, _| verify_stored_link_only(c))),
        ("recompute", Box::new(|c, _| verify_recompute(c, None))),
        ("recompute_with_checkpoint", Box::new(|c, cp| verify_recompute(c, Some(cp)))),
    ];
    // Per verifier, per attack: pooled (position uniform), mid-chain, final.
    let mut counts = vec![vec![[0usize; 3]; ATTACKS.len()]; verifiers.len()];
    let mut totals = [0usize; 3]; // pooled, mid, final trial counts per attack
    let mut clean_rejects = vec![0usize; verifiers.len()];
    for _ in 0..chains {
        let chain = build_chain(&mut rng, len);
        let cp = checkpoint_of(&chain);
        for (vi, (_, v)) in verifiers.iter().enumerate() {
            if !v(&chain, &cp) {
                clean_rejects[vi] += 1;
            }
        }
        // Final-record and uniform-position mutation per chain per attack.
        let uniform_pos = rng.below(len as u64) as usize;
        let mid_pos = if len > 2 { 1 + rng.below((len - 2) as u64) as usize } else { 0 };
        let final_pos = len - 1;
        for (ai, (_, a)) in ATTACKS.iter().enumerate() {
            for (slot, pos) in [uniform_pos, mid_pos, final_pos].into_iter().enumerate() {
                let m = mutate(&chain, pos, *a);
                for (vi, (_, v)) in verifiers.iter().enumerate() {
                    if !v(&m, &cp) {
                        counts[vi][ai][slot] += 1;
                    }
                }
            }
        }
        totals[0] += 1;
        totals[1] += 1;
        totals[2] += 1;
    }
    let mut verifier_v = serde_json::Map::new();
    for (vi, (vname, _)) in verifiers.iter().enumerate() {
        let mut o = serde_json::Map::new();
        for (ai, (aname, _)) in ATTACKS.iter().enumerate() {
            let c = &counts[vi][ai];
            let mut cell_v = cell(c[0], totals[0]);
            cell_v["mid_chain"] = cell(c[1], totals[1]);
            cell_v["final_record"] = cell(c[2], totals[2]);
            o.insert(aname.to_string(), cell_v);
        }
        o.insert("clean_false_reject".to_string(), cell(clean_rejects[vi], chains));
        verifier_v.insert(vname.to_string(), Value::Object(o));
    }
    json!({ "seed": seed, "chains": chains, "len": len, "verifier": verifier_v })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain() -> Vec<Record> {
        build_chain(&mut Rng::new(1), 8)
    }

    #[test]
    fn clean_chain_accepted_by_all() {
        let c = chain();
        let cp = checkpoint_of(&c);
        assert!(verify_stored_link_only(&c));
        assert!(verify_recompute(&c, None));
        assert!(verify_recompute(&c, Some(&cp)));
    }

    #[test]
    fn edit_only_missed_by_link_only_caught_by_recompute() {
        let m = mutate(&chain(), 3, Attack::EditOnly);
        assert!(verify_stored_link_only(&m));
        assert!(!verify_recompute(&m, None));
    }

    #[test]
    fn own_hash_rewrite_depends_on_position() {
        let c = chain();
        assert!(!verify_stored_link_only(&mutate(&c, 3, Attack::OwnHashRewrite)));
        assert!(verify_stored_link_only(&mutate(&c, 7, Attack::OwnHashRewrite)));
        assert!(verify_recompute(&mutate(&c, 7, Attack::OwnHashRewrite), None));
    }

    #[test]
    fn downstream_rewrite_needs_checkpoint() {
        let c = chain();
        let cp = checkpoint_of(&c);
        let m = mutate(&c, 2, Attack::DownstreamRewrite);
        assert!(verify_stored_link_only(&m));
        assert!(verify_recompute(&m, None));
        assert!(!verify_recompute(&m, Some(&cp)));
    }

    #[test]
    fn interval_brackets_point() {
        let (lo, hi) = clopper_pearson(200, 200);
        assert!(lo > 0.98 && hi == 1.0);
        let (lo, hi) = clopper_pearson(0, 200);
        assert!(lo == 0.0 && hi < 0.02);
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 8), run(7, 20, 8));
    }
}
