//! Per-field single-byte mutation benchmark against the real `verify_chain`.
//! Synthetic bundles only (no vendor data). Each trial builds a clean bundle,
//! mutates exactly one byte of one quote field, and records whether
//! `verify_chain` returns Broken or PendingCertChain.

use crate::tamper::Rng;
use crate::{
    canonical_policy_bytes, sha256_hex, verify_chain, Policy, Quote, Vendor, Verdict,
};
use serde_json::{json, Value};

pub const BOUND: [&str; 5] = [
    "policy_sha256_hex",
    "measurement_hex",
    "input_sha256_hex",
    "output_sha256_hex",
    "nonce_hex",
];
pub const UNBOUND: [&str; 2] = ["vendor", "cert_chain"];

fn rand_hex(rng: &mut Rng, bytes: usize) -> String {
    (0..bytes).map(|_| format!("{:02x}", rng.below(256))).collect()
}

fn bundle(rng: &mut Rng) -> (Policy, Quote, String, Vec<u8>, Vec<u8>) {
    let mut policy = Policy {
        endpoint: format!("https://synthetic-{}.example", rng.below(1000)),
        vendor: Vendor::IntelTdx,
        measurement_hex: rand_hex(rng, 48),
        policy_sha256_hex: String::new(),
    };
    policy.policy_sha256_hex = sha256_hex(&canonical_policy_bytes(&policy));
    let input: Vec<u8> = (0..32).map(|_| rng.below(256) as u8).collect();
    let output: Vec<u8> = (0..32).map(|_| rng.below(256) as u8).collect();
    let nonce = rand_hex(rng, 16);
    let cert_chain: Vec<Vec<u8>> = (0..3)
        .map(|_| (0..32).map(|_| rng.below(256) as u8).collect())
        .collect();
    let quote = Quote {
        vendor: Vendor::IntelTdx,
        measurement_hex: policy.measurement_hex.clone(),
        policy_sha256_hex: policy.policy_sha256_hex.clone(),
        input_sha256_hex: sha256_hex(&input),
        output_sha256_hex: sha256_hex(&output),
        nonce_hex: nonce.clone(),
        cert_chain,
    };
    (policy, quote, nonce, input, output)
}

/// Replace one hex character with a different hex character.
fn flip_hex(s: &str, rng: &mut Rng) -> String {
    let mut b = s.as_bytes().to_vec();
    let i = rng.below(b.len() as u64) as usize;
    let old = (b[i] as char).to_digit(16).unwrap() as u64;
    let new = (old + 1 + rng.below(15)) % 16;
    b[i] = std::char::from_digit(new as u32, 16).unwrap() as u8;
    String::from_utf8(b).unwrap()
}

/// Mutate one byte of `field`; returns the mutated quote.
fn mutate(q: &Quote, field: &str, rng: &mut Rng) -> Quote {
    let mut m = q.clone();
    match field {
        "policy_sha256_hex" => m.policy_sha256_hex = flip_hex(&q.policy_sha256_hex, rng),
        "measurement_hex" => m.measurement_hex = flip_hex(&q.measurement_hex, rng),
        "input_sha256_hex" => m.input_sha256_hex = flip_hex(&q.input_sha256_hex, rng),
        "output_sha256_hex" => m.output_sha256_hex = flip_hex(&q.output_sha256_hex, rng),
        "nonce_hex" => m.nonce_hex = flip_hex(&q.nonce_hex, rng),
        "vendor" => {
            m.vendor = match q.vendor {
                Vendor::IntelTdx => Vendor::AmdSevSnp,
                Vendor::AmdSevSnp => Vendor::IntelTdx,
            }
        }
        "cert_chain" => {
            let c = rng.below(m.cert_chain.len() as u64) as usize;
            let i = rng.below(m.cert_chain[c].len() as u64) as usize;
            m.cert_chain[c][i] ^= 1 << rng.below(8);
        }
        _ => unreachable!(),
    }
    m
}

pub fn run(seed: u64, trials: usize) -> Value {
    let mut rng = Rng::new(seed);
    let mut fields = serde_json::Map::new();
    let (mut ub_acc, mut ub_n, mut b_rej, mut b_n) = (0usize, 0usize, 0usize, 0usize);
    let mut clean_false_reject = 0usize;
    for _ in 0..trials {
        let (p, q, n, i, o) = bundle(&mut rng);
        if verify_chain(&p, &q, &n, &i, &o).map(|r| r.verdict) != Ok(Verdict::PendingCertChain) {
            clean_false_reject += 1;
        }
    }
    for f in BOUND.iter().chain(UNBOUND.iter()) {
        let (mut rejected, mut accepted) = (0usize, 0usize);
        for _ in 0..trials {
            let (p, q, n, i, o) = bundle(&mut rng);
            let m = mutate(&q, f, &mut rng);
            match verify_chain(&p, &m, &n, &i, &o).map(|r| r.verdict) {
                Ok(Verdict::Broken) => rejected += 1,
                Ok(Verdict::PendingCertChain) => accepted += 1,
                _ => {}
            }
        }
        if BOUND.contains(f) {
            b_rej += rejected;
            b_n += trials;
        } else {
            ub_acc += accepted;
            ub_n += trials;
        }
        fields.insert(
            f.to_string(),
            json!({
                "bound": BOUND.contains(f),
                "trials": trials,
                "rejected_broken": rejected,
                "accepted_pending": accepted,
                "reject_rate": rejected as f64 / trials as f64,
                "accept_rate": accepted as f64 / trials as f64,
            }),
        );
    }
    let mut fields_v = json!({
        "unbound_field_accept_share": ub_acc as f64 / ub_n as f64,
        "bound_field_reject_rate": b_rej as f64 / b_n as f64,
        "mutated_fields_rejected_share_of_fields":
            BOUND.len() as f64 / (BOUND.len() + UNBOUND.len()) as f64,
        "clean_false_reject_rate": clean_false_reject as f64 / trials as f64,
    });
    fields_v["per_field"] = Value::Object(fields);
    json!({ "seed": seed, "trials_per_field": trials, "fields": fields_v })
}

/// UTC ISO timestamp from a unix-seconds value.
pub fn iso_utc(ts: u64) -> String {
    let (days, rem) = (ts / 86400, ts % 86400);
    let z = days as i64 + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_rejected_unbound_accepted() {
        let r = run(7, 50);
        let f = &r["fields"];
        assert_eq!(f["bound_field_reject_rate"], 1.0);
        assert_eq!(f["unbound_field_accept_share"], 1.0);
        assert_eq!(f["clean_false_reject_rate"], 0.0);
    }

    #[test]
    fn deterministic() {
        assert_eq!(run(3, 20), run(3, 20));
    }

    #[test]
    fn flip_changes_exactly_one_char() {
        let mut rng = Rng::new(1);
        let a = "abcdef0123";
        let b = flip_hex(a, &mut rng);
        assert_eq!(a.chars().zip(b.chars()).filter(|(x, y)| x != y).count(), 1);
    }
}
