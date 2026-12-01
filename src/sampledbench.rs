//! Sampled-verification benchmark on synthetic SHA-256-linked logs. Middle records are deleted
//! without relinking; a verifier recomputes only a seeded random fraction of the link checks.
//! Compared with the full walk and an untampered null.

use crate::keyedbench::exact_interval;
use crate::tamper::Rng;
use serde_json::{json, Value};

const FRACTIONS: [(f64, &str); 4] = [(0.05, "0_05"), (0.10, "0_10"), (0.25, "0_25"), (0.50, "0_50")];
/// (name, k, contiguous)
const CASES: [(&str, usize, bool); 3] = [("k1", 1, true), ("k4_scattered", 4, false), ("k4_contiguous", 4, true)];

struct Log {
    payloads: Vec<String>,
    prevs: Vec<String>,
}

fn build(rng: &mut Rng, len: usize) -> Log {
    let payloads: Vec<String> = (0..len).map(|_| crate::sha256_hex(&rng.next().to_le_bytes())[..16].to_string()).collect();
    let mut prevs = vec![String::new()];
    for i in 1..len {
        prevs.push(crate::sha256_hex(format!("{}{}", prevs[i - 1], payloads[i - 1]).as_bytes()));
    }
    Log { payloads, prevs }
}

/// Link j (1..n) is intact iff stored prev of record j equals the hash recomputed from record j-1.
fn link_ok(l: &Log, j: usize) -> bool {
    l.prevs[j] == crate::sha256_hex(format!("{}{}", l.prevs[j - 1], l.payloads[j - 1]).as_bytes())
}

fn delete(l: &Log, gone: &[usize]) -> Log {
    let keep = |i: &usize| !gone.contains(i);
    let idx: Vec<usize> = (0..l.payloads.len()).filter(keep).collect();
    Log { payloads: idx.iter().map(|&i| l.payloads[i].clone()).collect(), prevs: idx.iter().map(|&i| l.prevs[i].clone()).collect() }
}

/// Seeded sample of `m` distinct link indices out of 1..n (partial Fisher-Yates).
fn sample(rng: &mut Rng, n: usize, m: usize) -> Vec<usize> {
    let mut v: Vec<usize> = (1..n).collect();
    let m = m.min(v.len());
    for i in 0..m {
        let j = i + rng.below((v.len() - i) as u64) as usize;
        v.swap(i, j);
    }
    v.truncate(m);
    v
}

fn pick_deletions(rng: &mut Rng, len: usize, k: usize, contiguous: bool) -> Vec<usize> {
    let mid = len - 2; // indices 1..=len-2
    if contiguous {
        let s = 1 + rng.below((mid - k + 1) as u64) as usize;
        (s..s + k).collect()
    } else {
        let mut v: Vec<usize> = (1..=mid).collect();
        for i in 0..k {
            let j = i + rng.below((v.len() - i) as u64) as usize;
            v.swap(i, j);
        }
        v.truncate(k);
        v
    }
}

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    assert!(len >= 8, "len must be at least 8");
    let mut rng = Rng::new(seed);
    let nf = FRACTIONS.len();
    let mut det = vec![vec![0usize; nf]; CASES.len()];
    let mut full = vec![0usize; CASES.len()];
    let mut null_full = 0usize;
    let mut null_sampled = vec![0usize; nf];
    for _ in 0..chains {
        let log = build(&mut rng, len);
        let n = log.payloads.len();
        null_full += (1..n).any(|j| !link_ok(&log, j)) as usize;
        for (fi, (f, _)) in FRACTIONS.iter().enumerate() {
            let m = (f * (n - 1) as f64).round() as usize;
            null_sampled[fi] += sample(&mut rng, n, m).iter().any(|&j| !link_ok(&log, j)) as usize;
        }
        for (ci, &(_, k, contig)) in CASES.iter().enumerate() {
            let t = delete(&log, &pick_deletions(&mut rng, len, k, contig));
            let tn = t.payloads.len();
            full[ci] += (1..tn).any(|j| !link_ok(&t, j)) as usize;
            for (fi, (f, _)) in FRACTIONS.iter().enumerate() {
                let m = (f * (tn - 1) as f64).round() as usize;
                det[ci][fi] += sample(&mut rng, tn, m).iter().any(|&j| !link_ok(&t, j)) as usize;
            }
        }
    }
    let share = |x: usize| if chains == 0 { 0.0 } else { x as f64 / chains as f64 };
    let mut o = json!({
        "chains_tested": chains,
        "false_alarm_share_full_walk": share(null_full),
    });
    for (fi, (_, name)) in FRACTIONS.iter().enumerate() {
        o[format!("false_alarm_share_fraction_{name}")] = json!(share(null_sampled[fi]));
    }
    for (ci, &(cn, _, _)) in CASES.iter().enumerate() {
        o[format!("detected_share_{cn}_full_walk")] = json!(share(full[ci]));
        for (fi, (_, name)) in FRACTIONS.iter().enumerate() {
            o[format!("detected_share_{cn}_fraction_{name}")] = json!(share(det[ci][fi]));
            o[format!("detected_interval_{cn}_fraction_{name}")] = json!(exact_interval(det[ci][fi], chains));
        }
    }
    json!({"seed": seed, "chains": chains, "len": len, "sampled": o})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_hold() {
        let v = run(7, 200, 32);
        let s = &v["sampled"];
        assert_eq!(s["false_alarm_share_full_walk"], 0.0);
        assert_eq!(s["false_alarm_share_fraction_0_10"], 0.0);
        assert_eq!(s["detected_share_k1_full_walk"], 1.0);
        assert_eq!(s["detected_share_k4_scattered_full_walk"], 1.0);
        assert_eq!(s["detected_share_k4_contiguous_full_walk"], 1.0);
        let a = s["detected_share_k1_fraction_0_10"].as_f64().unwrap();
        assert!(a > 0.0 && a < 0.4);
    }

    #[test]
    fn deletion_breaks_one_link() {
        let mut rng = Rng::new(1);
        let l = build(&mut rng, 16);
        let t = delete(&l, &[5, 6, 7]);
        let bad = (1..t.payloads.len()).filter(|&j| !link_ok(&t, j)).count();
        assert_eq!(bad, 1);
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 32), run(7, 20, 32));
    }
}
