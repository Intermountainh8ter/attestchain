//! Cross-chain splice benchmark on synthetic SHA-256-linked record chains.
//! Two valid chains (A, victim; B, donor) are built from seeded payloads. The
//! hash rule either excludes or includes a per-chain id. A recompute verifier
//! for chain A checks seq, back-links and each hash. Hashes are unkeyed, so an
//! attacker can rewrite hashes by the public rule; what differs is which chain
//! id the attacker has to use for the copied entry.

use crate::sha256_hex;
use crate::tamper::Rng;
use crate::verifierbench::clopper_pearson;
use serde_json::{json, Value};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug)]
pub struct SRecord {
    pub chain_id: String,
    pub seq: u64,
    pub prev: String,
    pub payload: String,
    pub hash: String,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Variant {
    Outside,
    Inside,
}

pub fn rec_hash(v: Variant, chain_id: &str, seq: u64, prev: &str, payload: &str) -> String {
    match v {
        Variant::Outside => sha256_hex(format!("{seq}|{prev}|{payload}").as_bytes()),
        Variant::Inside => sha256_hex(format!("{chain_id}|{seq}|{prev}|{payload}").as_bytes()),
    }
}

pub fn build(v: Variant, rng: &mut Rng, len: usize) -> Vec<SRecord> {
    let chain_id = sha256_hex(&rng.next().to_le_bytes());
    let mut out: Vec<SRecord> = Vec::with_capacity(len);
    for i in 0..len {
        let prev = out.last().map(|r| r.hash.clone()).unwrap_or_else(|| GENESIS.to_string());
        let payload = sha256_hex(&rng.next().to_le_bytes());
        let hash = rec_hash(v, &chain_id, i as u64, &prev, &payload);
        out.push(SRecord { chain_id: chain_id.clone(), seq: i as u64, prev, payload, hash });
    }
    out
}

/// Recompute verifier for the chain whose id is `expected_id`.
pub fn verify(v: Variant, chain: &[SRecord], expected_id: &str) -> bool {
    let mut prev = GENESIS.to_string();
    for (i, r) in chain.iter().enumerate() {
        if r.seq != i as u64
            || r.prev != prev
            || r.hash != rec_hash(v, expected_id, r.seq, &r.prev, &r.payload)
        {
            return false;
        }
        prev = r.hash.clone();
    }
    true
}

/// Rewrite prev and hash of records `from..` by the public rule, each with
/// the id given by `id_for` (the record's own stored id, or a forced id).
fn relink(v: Variant, m: &mut [SRecord], from: usize, force_id: Option<&str>) {
    for i in from..m.len() {
        m[i].prev = if i == 0 { GENESIS.to_string() } else { m[i - 1].hash.clone() };
        let id = force_id.map(|s| s.to_string()).unwrap_or_else(|| m[i].chain_id.clone());
        m[i].hash = rec_hash(v, &id, m[i].seq, &m[i].prev, &m[i].payload);
        if force_id.is_some() {
            m[i].chain_id = id;
        }
    }
}

#[derive(Clone, Copy)]
pub enum Attack {
    CrossChainEntry,
    CrossChainEntryAdaptive,
    TailAppend,
    VerbatimReplay,
}
pub const ATTACKS: [(&str, Attack); 4] = [
    ("cross_chain_entry", Attack::CrossChainEntry),
    ("cross_chain_entry_adaptive", Attack::CrossChainEntryAdaptive),
    ("tail_append", Attack::TailAppend),
    ("verbatim_replay", Attack::VerbatimReplay),
];

/// `pos` is the interior insertion position; `extra` is the tail length (1..=3).
pub fn splice(v: Variant, a: &[SRecord], b: &[SRecord], pos: usize, extra: usize, atk: Attack) -> Vec<SRecord> {
    let mut m = a.to_vec();
    match atk {
        Attack::CrossChainEntry => {
            m[pos] = b[pos].clone();
            relink(v, &mut m, pos, None);
        }
        Attack::CrossChainEntryAdaptive => {
            m[pos] = b[pos].clone();
            let id = a[0].chain_id.clone();
            relink(v, &mut m, pos, Some(&id));
        }
        Attack::TailAppend => {
            let start = m.len();
            for k in 0..extra {
                let mut r = b[k].clone();
                r.seq = (start + k) as u64;
                m.push(r);
            }
            relink(v, &mut m, start, None);
        }
        Attack::VerbatimReplay => {
            m[pos] = b[pos].clone();
        }
    }
    m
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

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    let variants = [("chain_id_outside_hash", Variant::Outside), ("chain_id_inside_hash", Variant::Inside)];
    let mut out = serde_json::Map::new();
    for (name, var) in variants {
        // Same seed per variant: identical payloads and positions.
        let mut rng = Rng::new(seed);
        let mut rej = [0usize; ATTACKS.len()];
        let mut clean = 0usize;
        for _ in 0..chains {
            let a = build(var, &mut rng, len);
            let b = build(var, &mut rng, len);
            let pos = 1 + rng.below((len - 2) as u64) as usize;
            let extra = 1 + rng.below(3) as usize;
            let aid = a[0].chain_id.clone();
            if !verify(var, &a, &aid) {
                clean += 1;
            }
            for (ai, (_, atk)) in ATTACKS.iter().enumerate() {
                let m = splice(var, &a, &b, pos, extra, *atk);
                if !verify(var, &m, &aid) {
                    rej[ai] += 1;
                }
            }
        }
        let mut o = serde_json::Map::new();
        for (ai, (aname, _)) in ATTACKS.iter().enumerate() {
            o.insert(aname.to_string(), cell(rej[ai], chains));
        }
        o.insert("clean_false_reject".to_string(), cell(clean, chains));
        out.insert(name.to_string(), Value::Object(o));
    }
    json!({ "seed": seed, "chains": chains, "len": len, "splice": out })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(v: Variant) -> (Vec<SRecord>, Vec<SRecord>) {
        let mut r = Rng::new(3);
        (build(v, &mut r, 8), build(v, &mut r, 8))
    }

    #[test]
    fn clean_chains_accepted() {
        for v in [Variant::Outside, Variant::Inside] {
            let (a, b) = pair(v);
            assert!(verify(v, &a, &a[0].chain_id));
            assert!(verify(v, &b, &b[0].chain_id));
        }
    }

    #[test]
    fn outside_accepts_cross_chain_entry() {
        let (a, b) = pair(Variant::Outside);
        let m = splice(Variant::Outside, &a, &b, 3, 1, Attack::CrossChainEntry);
        assert!(verify(Variant::Outside, &m, &a[0].chain_id));
    }

    #[test]
    fn inside_rejects_cross_chain_entry_but_not_adaptive() {
        let (a, b) = pair(Variant::Inside);
        let m = splice(Variant::Inside, &a, &b, 3, 1, Attack::CrossChainEntry);
        assert!(!verify(Variant::Inside, &m, &a[0].chain_id));
        let m = splice(Variant::Inside, &a, &b, 3, 1, Attack::CrossChainEntryAdaptive);
        assert!(verify(Variant::Inside, &m, &a[0].chain_id));
    }

    #[test]
    fn verbatim_replay_rejected_both() {
        for v in [Variant::Outside, Variant::Inside] {
            let (a, b) = pair(v);
            let m = splice(v, &a, &b, 3, 1, Attack::VerbatimReplay);
            assert!(!verify(v, &m, &a[0].chain_id));
        }
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 8), run(7, 20, 8));
    }
}
