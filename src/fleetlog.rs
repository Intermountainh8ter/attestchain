//! SIMULATED, model-free fleet audit-log cost: SHA-256 calls to append and
//! audit one agent's records in a single global hash chain versus per-agent
//! chains anchored by a Merkle root over the agents' head hashes.

use crate::tamper::Rng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Hash wrapper that counts every SHA-256 call.
struct Counter(u64);
impl Counter {
    fn h(&mut self, parts: &[&[u8]]) -> [u8; 32] {
        self.0 += 1;
        let mut s = Sha256::new();
        for p in parts {
            s.update(p);
        }
        s.finalize().into()
    }
}

fn merkle_levels(c: &mut Counter, leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let next = levels
            .last()
            .unwrap()
            .chunks(2)
            .map(|p| c.h(&[&p[0], &p[p.len() - 1]]))
            .collect();
        levels.push(next);
    }
    levels
}

fn proof(levels: &[Vec<[u8; 32]>], mut idx: usize) -> Vec<[u8; 32]> {
    let mut out = vec![];
    for l in &levels[..levels.len() - 1] {
        out.push(l[idx ^ 1]);
        idx /= 2;
    }
    out
}

/// One row for `n` agents (power of two) with `records` records each.
/// Returns (append_global, append_per_agent, audit_global, audit_per_agent, valid).
fn row(seed: u64, n: usize, records: usize) -> (f64, f64, u64, u64, bool) {
    let mut rng = Rng::new(seed ^ n as u64);
    let payloads: Vec<Vec<u64>> =
        (0..n).map(|_| (0..records).map(|_| rng.next()).collect()).collect();
    // Global log: records interleaved round-robin over agents.
    let mut app = Counter(0);
    let mut head = [0u8; 32];
    let mut global = vec![];
    for r in 0..records {
        for (a, p) in payloads.iter().enumerate() {
            head = app.h(&[&head, &(a as u64).to_le_bytes(), &p[r].to_le_bytes()]);
            global.push((a, p[r], head));
        }
    }
    let append_global = app.0 as f64 / (n * records) as f64;
    // Per-agent chains plus epoch Merkle root.
    let mut app2 = Counter(0);
    let mut chains: Vec<Vec<[u8; 32]>> = vec![];
    for (a, p) in payloads.iter().enumerate() {
        let mut hd = [0u8; 32];
        let mut ch = vec![];
        for x in p {
            hd = app2.h(&[&hd, &(a as u64).to_le_bytes(), &x.to_le_bytes()]);
            ch.push(hd);
        }
        chains.push(ch);
    }
    let append_per_agent = app2.0 as f64 / (n * records) as f64;
    let mut build = Counter(0);
    let leaves: Vec<[u8; 32]> = chains.iter().map(|c| c[records - 1]).collect();
    let leaf_hashes: Vec<[u8; 32]> = leaves.iter().map(|l| build.h(&[l])).collect();
    let levels = merkle_levels(&mut build, leaf_hashes);
    let root = levels.last().unwrap()[0];
    // Audit agent target: replay global chain from genesis, check own records.
    let target = (rng.below(n as u64)) as usize;
    let mut ag = Counter(0);
    let mut hd = [0u8; 32];
    let mut ok_g = true;
    for (i, (a, x, stored)) in global.iter().enumerate() {
        hd = ag.h(&[&hd, &(*a as u64).to_le_bytes(), &x.to_le_bytes()]);
        ok_g &= hd == *stored && (*a != target || *x == payloads[target][i / n]);
    }
    // Audit per-agent: replay own chain, hash head as leaf, walk proof.
    let mut ap = Counter(0);
    let mut hd = [0u8; 32];
    for x in &payloads[target] {
        hd = ap.h(&[&hd, &(target as u64).to_le_bytes(), &x.to_le_bytes()]);
    }
    let mut cur = ap.h(&[&hd]);
    let mut idx = target;
    for sib in proof(&levels, target) {
        cur = if idx % 2 == 0 { ap.h(&[&cur, &sib]) } else { ap.h(&[&sib, &cur]) };
        idx /= 2;
    }
    let ok_p = cur == root;
    (append_global, append_per_agent, ag.0, ap.0, ok_g && ok_p)
}

pub fn run(seed: u64, records: usize, max_agents: usize) -> Value {
    assert!(max_agents.is_power_of_two() && records > 0);
    let mut rows = vec![];
    let mut ratios = vec![];
    let mut all_valid = true;
    let mut n = 1;
    while n <= max_agents {
        let (ag, ap, hg, hp, ok) = row(seed, n, records);
        all_valid &= ok;
        let ratio = hg as f64 / hp as f64;
        ratios.push(ratio);
        rows.push(json!({
            "agents": n,
            "append_hashes_per_record_global": ag,
            "append_hashes_per_record_per_agent": ap,
            "audit_hashes_global": hg,
            "audit_hashes_per_agent": hp,
            "audit_hash_ratio": ratio,
            "valid_audit_verified": ok,
        }));
        n *= 2;
    }
    let strictly_increasing = ratios.windows(2).all(|w| w[1] > w[0]);
    json!({
        "overhead": {
            "records_per_agent": records,
            "rows": rows,
            "audit_hash_ratio_at_max_n": ratios.last().copied().unwrap_or(0.0),
            "ratio_strictly_increasing": strictly_increasing,
            "all_valid_audits_verified": all_valid,
            "constant_accept_baseline": {"audit_hashes": 0, "detects_tamper": false},
        },
        "note": "SIMULATED: counts SHA-256 calls on synthetic records; not a timing measurement of any provider.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn closed_form_at_64() {
        let v = run(7, 8, 64);
        let r = v["overhead"]["audit_hash_ratio_at_max_n"].as_f64().unwrap();
        assert!((r - 512.0 / (8.0 + 1.0 + 6.0)).abs() < 1e-9);
        assert_eq!(v["overhead"]["all_valid_audits_verified"], true);
        assert_eq!(v["overhead"]["ratio_strictly_increasing"], true);
    }
    #[test]
    fn append_is_one_hash() {
        let (a, b, _, _, ok) = row(7, 4, 5);
        assert_eq!((a, b), (1.0, 1.0));
        assert!(ok);
    }
}
