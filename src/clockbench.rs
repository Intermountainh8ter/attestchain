//! Clock-anomaly benchmark on synthetic SHA-256-linked logs whose records carry a timestamp.
//! Honest chains hold one seeded backward clock step; separate seeded backdating attacks append
//! a re-hashed record with an earlier timestamp. Three timestamp policies are compared.

use crate::sha256_hex;
use crate::tamper::Rng;
use crate::verifierbench::clopper_pearson;
use serde_json::{json, Value};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Seeded backward clock step on honest chains (seconds).
pub const STEP: u64 = 30;
/// Tolerance windows (seconds): one below the step, one above it.
pub const WINDOW_SMALL: u64 = 10;
pub const WINDOW_LARGE: u64 = 60;
/// Backdating shifts (seconds): within both windows, within the large only, beyond both.
pub const SHIFTS: [u64; 3] = [5, 30, 300];

#[derive(Clone, Debug)]
pub struct Rec {
    pub prev: String,
    pub payload: String,
    pub ts: u64,
    pub hash: String,
}

fn rec_hash(prev: &str, payload: &str, ts: u64) -> String {
    sha256_hex(format!("{prev}|{payload}|{ts}").as_bytes())
}

fn push(c: &mut Vec<Rec>, payload: String, ts: u64) {
    let prev = c.last().map(|r| r.hash.clone()).unwrap_or_else(|| GENESIS.to_string());
    let hash = rec_hash(&prev, &payload, ts);
    c.push(Rec { prev, payload, ts, hash });
}

/// Honest chain: timestamps advance 60..=120 s per record, except one backward step of `STEP`
/// at a seeded index in 1..len when `with_step`.
pub fn build(rng: &mut Rng, len: usize, with_step: bool) -> Vec<Rec> {
    let step_at = 1 + rng.below((len - 1) as u64) as usize;
    let mut c = Vec::with_capacity(len);
    let mut ts = 1_000_000u64;
    for i in 0..len {
        if i > 0 {
            if with_step && i == step_at {
                ts -= STEP;
            } else {
                ts += 60 + rng.below(61);
            }
        }
        let payload = sha256_hex(&rng.next().to_le_bytes());
        push(&mut c, payload, ts);
    }
    c
}

/// Attacker appends a correctly linked record stamped `shift` seconds before the last record.
pub fn backdate(chain: &[Rec], rng: &mut Rng, shift: u64) -> Vec<Rec> {
    let mut o = chain.to_vec();
    let ts = o.last().unwrap().ts - shift;
    let payload = sha256_hex(&rng.next().to_le_bytes());
    push(&mut o, payload, ts);
    o
}

pub fn links_ok(c: &[Rec]) -> bool {
    let mut prev = GENESIS.to_string();
    for r in c {
        if r.prev != prev || r.hash != rec_hash(&r.prev, &r.payload, r.ts) {
            return false;
        }
        prev = r.hash.clone();
    }
    true
}

/// `tolerance`: None = no timestamp check; Some(w) = each timestamp may fall at most `w` s
/// below the preceding one (Some(0) is strict monotonicity).
pub fn verify(c: &[Rec], tolerance: Option<u64>) -> bool {
    if !links_ok(c) {
        return false;
    }
    match tolerance {
        None => true,
        Some(w) => c.windows(2).all(|p| p[1].ts + w >= p[0].ts),
    }
}

const VERIFIERS: [(&str, Option<u64>); 4] = [
    ("no_check", None),
    ("strict", Some(0)),
    ("window_small", Some(WINDOW_SMALL)),
    ("window_large", Some(WINDOW_LARGE)),
];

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
    assert!(len >= 2, "need at least 2 records");
    let mut rng = Rng::new(seed);
    // rows: honest_step, honest_monotone, then one per shift
    let rows = 2 + SHIFTS.len();
    let mut rej = vec![[0usize; 4]; rows];
    for _ in 0..chains {
        let step = build(&mut rng, len, true);
        let mono = build(&mut rng, len, false);
        let mut cases = vec![step, mono.clone()];
        for s in SHIFTS {
            cases.push(backdate(&mono, &mut rng, s));
        }
        for (ri, c) in cases.iter().enumerate() {
            for (vi, (_, t)) in VERIFIERS.iter().enumerate() {
                if !verify(c, *t) {
                    rej[ri][vi] += 1;
                }
            }
        }
    }
    let names: Vec<String> = ["honest_step", "honest_monotone"]
        .iter()
        .map(|s| s.to_string())
        .chain(SHIFTS.iter().map(|s| format!("backdate_{s}s")))
        .collect();
    let mut out = serde_json::Map::new();
    for (ri, rn) in names.iter().enumerate() {
        let mut o = serde_json::Map::new();
        for (vi, (vn, _)) in VERIFIERS.iter().enumerate() {
            let c = cell(rej[ri][vi], chains);
            let key = if ri < 2 { format!("{vn}_false_alarm_share_{rn}") } else { format!("{vn}_detection_share_{rn}") };
            out.insert(key, c["rejected_share"].clone());
            o.insert(vn.to_string(), c);
        }
        out.insert(format!("by_case_{rn}"), Value::Object(o));
    }
    out.insert("strict_false_alarm_share_honest".to_string(), out["strict_false_alarm_share_honest_step"].clone());
    json!({
        "seed": seed, "chains": chains, "len": len,
        "step_s": STEP, "window_small_s": WINDOW_SMALL, "window_large_s": WINDOW_LARGE, "shifts_s": SHIFTS,
        "clock": out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honest_step_rejected_by_strict_only_below_step() {
        let c = build(&mut Rng::new(3), 16, true);
        assert!(verify(&c, None) && !verify(&c, Some(0)));
        assert!(!verify(&c, Some(WINDOW_SMALL)) && verify(&c, Some(WINDOW_LARGE)));
    }

    #[test]
    fn monotone_chain_passes_all() {
        let c = build(&mut Rng::new(3), 16, false);
        assert!(VERIFIERS.iter().all(|(_, t)| verify(&c, *t)));
    }

    #[test]
    fn backdating_within_window_evades() {
        let c = build(&mut Rng::new(3), 16, false);
        let b = backdate(&c, &mut Rng::new(4), 5);
        assert!(links_ok(&b) && verify(&b, Some(WINDOW_LARGE)) && !verify(&b, Some(0)));
        let far = backdate(&c, &mut Rng::new(4), 300);
        assert!(!verify(&far, Some(WINDOW_LARGE)));
    }

    #[test]
    fn tampered_timestamp_breaks_link() {
        let mut c = build(&mut Rng::new(3), 16, false);
        c[5].ts -= 1;
        assert!(!verify(&c, None));
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 16), run(7, 20, 16));
    }
}
