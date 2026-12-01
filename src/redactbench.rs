//! Redaction benchmark on synthetic hash-chained records with 6 fields each. One seeded field of
//! each record is removed. Verifiers compared: record hash over raw fields, record hash over
//! per-field commitments with the removed field's commitment kept as a placeholder, the same
//! with the placeholder omitted, and (reported separately) a placeholder swapped for a commitment
//! of different content, checked by a verifier that recomputes the record hash and one that only
//! re-derives commitments of retained fields.

use crate::sha256_hex;
use crate::tamper::Rng;
use serde_json::{json, Value};

pub const FIELDS: usize = 6;
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn commit(idx: usize, field: &str) -> String {
    sha256_hex(format!("{idx}|{field}").as_bytes())
}

fn raw_hash(prev: &str, fields: &[String]) -> String {
    sha256_hex(format!("{prev}|{}", fields.join("|")).as_bytes())
}

fn commit_hash(prev: &str, commits: &[String]) -> String {
    sha256_hex(format!("{prev}|{}", commits.join("|")).as_bytes())
}

/// One synthetic record: fields plus the two stored hashes.
pub struct Row {
    pub prev: String,
    pub fields: Vec<String>,
    pub raw: String,
    pub com: String,
}

pub fn build(rng: &mut Rng, len: usize) -> Vec<Row> {
    let mut prev = GENESIS.to_string();
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let fields: Vec<String> =
            (0..FIELDS).map(|_| sha256_hex(&rng.next().to_le_bytes())[..16].to_string()).collect();
        let commits: Vec<String> = fields.iter().enumerate().map(|(i, f)| commit(i, f)).collect();
        let raw = raw_hash(&prev, &fields);
        let com = commit_hash(&prev, &commits);
        out.push(Row { prev: prev.clone(), fields, raw, com: com.clone() });
        prev = com;
    }
    out
}

/// Raw-field verifier on a record with field `k` removed: only retained fields are available.
pub fn accept_raw(r: &Row, k: usize) -> bool {
    let kept: Vec<String> =
        r.fields.iter().enumerate().filter(|(i, _)| *i != k).map(|(_, f)| f.clone()).collect();
    raw_hash(&r.prev, &kept) == r.raw
}

/// Commitment verifier. `placeholder`: commitment presented for the removed slot, if any.
/// Recomputes commitments of retained fields and the record hash over all presented commitments.
pub fn accept_commit(r: &Row, k: usize, placeholder: Option<&str>) -> bool {
    let mut commits = Vec::new();
    for (i, f) in r.fields.iter().enumerate() {
        if i == k {
            if let Some(p) = placeholder {
                commits.push(p.to_string());
            }
        } else {
            commits.push(commit(i, f));
        }
    }
    commit_hash(&r.prev, &commits) == r.com
}

/// Verifier that checks only that retained fields match their own commitments (no record-hash
/// recomputation); a placeholder of any content passes.
pub fn accept_retained_only(r: &Row, k: usize, presented: &[Option<String>]) -> bool {
    r.fields.iter().enumerate().all(|(i, f)| i == k || presented[i].as_deref() == Some(&commit(i, f)))
}

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    assert!(len >= 1, "len must be at least 1");
    let mut rng = Rng::new(seed);
    let (mut n, mut raw, mut with_p, mut no_p, mut honest_raw, mut honest_com) = (0usize, 0, 0, 0, 0, 0);
    let (mut swap_rehash, mut swap_retained) = (0usize, 0usize);
    for _ in 0..chains {
        for r in build(&mut rng, len) {
            let k = (rng.next() % FIELDS as u64) as usize;
            n += 1;
            if raw_hash(&r.prev, &r.fields) == r.raw {
                honest_raw += 1;
            }
            let all: Vec<String> = r.fields.iter().enumerate().map(|(i, f)| commit(i, f)).collect();
            if commit_hash(&r.prev, &all) == r.com {
                honest_com += 1;
            }
            raw += accept_raw(&r, k) as usize;
            with_p += accept_commit(&r, k, Some(&all[k])) as usize;
            no_p += accept_commit(&r, k, None) as usize;
            let fake = commit(k, &format!("other-{}", rng.next()));
            swap_rehash += accept_commit(&r, k, Some(&fake)) as usize;
            let presented: Vec<Option<String>> =
                (0..FIELDS).map(|i| Some(if i == k { fake.clone() } else { all[i].clone() })).collect();
            swap_retained += accept_retained_only(&r, k, &presented) as usize;
        }
    }
    let share = |x: usize| if n == 0 { 0.0 } else { x as f64 / n as f64 };
    json!({"seed": seed, "chains": chains, "len": len, "fields": FIELDS, "redaction": {
        "records": n,
        "accepted_share_raw_fields": share(raw),
        "accepted_share_commitment_with_placeholder": share(with_p),
        "accepted_share_commitment_without_placeholder": share(no_p),
        "accepted_share_swapped_placeholder_recomputing_verifier": share(swap_rehash),
        "accepted_share_swapped_placeholder_retained_only_verifier": share(swap_retained),
        "honest_accepted_share_raw_fields": share(honest_raw),
        "honest_accepted_share_commitment": share(honest_com),
    }})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_rules() {
        let mut rng = Rng::new(3);
        for r in build(&mut rng, 8) {
            for k in 0..FIELDS {
                let c = commit(k, &r.fields[k]);
                assert!(!accept_raw(&r, k));
                assert!(accept_commit(&r, k, Some(&c)));
                assert!(!accept_commit(&r, k, None));
                assert!(!accept_commit(&r, k, Some(&commit(k, "other"))));
            }
        }
    }

    #[test]
    fn run_shares() {
        let v = run(7, 10, 16);
        let s = &v["redaction"];
        assert_eq!(s["accepted_share_raw_fields"], 0.0);
        assert_eq!(s["accepted_share_commitment_with_placeholder"], 1.0);
        assert_eq!(s["accepted_share_swapped_placeholder_retained_only_verifier"], 1.0);
        assert_eq!(s["honest_accepted_share_commitment"], 1.0);
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 16), run(7, 20, 16));
    }
}
