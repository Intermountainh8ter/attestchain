//! Truncated-tag forgery benchmark on synthetic HMAC-tagged logs. The last record's body is
//! replaced and its stored tag set to random bytes; verifiers compare only the first b bits of
//! the stored tag against the recomputed one (b = 256 is the full-tag verifier).

use crate::keyedbench::{accept_keyed, exact_interval, hmac_sha256, link, msg};
use crate::tamper::Rng;
use serde_json::{json, Value};

const BITS: [usize; 6] = [1, 2, 4, 8, 12, 16];

fn prefix_eq(a: &[u8; 32], b: &[u8; 32], bits: usize) -> bool {
    let (full, rem) = (bits / 8, bits % 8);
    a[..full] == b[..full] && (rem == 0 || (a[full] ^ b[full]) >> (8 - rem) == 0)
}

/// Verifier comparing `bits` leading bits of each stored tag; chaining uses the recomputed tag.
fn accept_trunc(c: &[crate::keyedbench::Rec], key: &[u8], bits: usize) -> bool {
    let mut prev = [0u8; 32];
    for (i, r) in c.iter().enumerate() {
        let t = hmac_sha256(key, &msg(i, &r.payload, &prev));
        if !prefix_eq(&t, &r.tag, bits) {
            return false;
        }
        prev = t;
    }
    true
}

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    assert!(len >= 1, "len must be at least 1");
    let mut rng = Rng::new(seed);
    let key: Vec<u8> = (0..32).map(|_| (rng.next() & 0xff) as u8).collect();
    let mut acc = [0usize; BITS.len()];
    let (mut full_acc, mut fr) = (0usize, [0usize; BITS.len() + 1]);
    for _ in 0..chains {
        let payloads: Vec<String> = (0..len)
            .map(|_| crate::sha256_hex(&rng.next().to_le_bytes())[..16].to_string())
            .collect();
        let c = link(&payloads, &key);
        for (bi, &b) in BITS.iter().enumerate() {
            fr[bi] += !accept_trunc(&c, &key, b) as usize;
        }
        fr[BITS.len()] += !accept_keyed(&c, &key) as usize;
        let mut f = c.clone();
        let last = f.last_mut().unwrap();
        last.payload = format!("forged-{}", &crate::sha256_hex(&rng.next().to_le_bytes())[..8]);
        for j in (0..32).step_by(8) {
            last.tag[j..j + 8].copy_from_slice(&rng.next().to_le_bytes());
        }
        for (bi, &b) in BITS.iter().enumerate() {
            acc[bi] += accept_trunc(&f, &key, b) as usize;
        }
        full_acc += accept_keyed(&f, &key) as usize;
    }
    let n = chains;
    let share = |x: usize| if n == 0 { 0.0 } else { x as f64 / n as f64 };
    let mut o = json!({
        "chains_tested": n,
        "accepted_share_full_tag": share(full_acc),
        "false_reject_share_full_tag": share(fr[BITS.len()]),
    });
    for (bi, &b) in BITS.iter().enumerate() {
        o[format!("accepted_share_b{b}")] = json!(share(acc[bi]));
        o[format!("accepted_interval_b{b}")] = json!(exact_interval(acc[bi], n));
        o[format!("ideal_share_b{b}")] = json!(0.5f64.powi(b as i32));
        o[format!("false_reject_share_b{b}")] = json!(share(fr[bi]));
    }
    json!({"seed": seed, "chains": chains, "len": len, "tag": o})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_compare() {
        let a = [0u8; 32];
        let mut b = [0u8; 32];
        b[0] = 0b0000_0001;
        assert!(prefix_eq(&a, &b, 7));
        assert!(!prefix_eq(&a, &b, 8));
        b[0] = 0;
        b[1] = 1;
        assert!(prefix_eq(&a, &b, 8));
        assert!(!prefix_eq(&a, &b, 16));
    }

    #[test]
    fn rules_hold() {
        let v = run(7, 400, 8);
        let t = &v["tag"];
        assert_eq!(t["accepted_share_full_tag"], 0.0);
        assert_eq!(t["false_reject_share_full_tag"], 0.0);
        for b in BITS {
            assert_eq!(t[format!("false_reject_share_b{b}")], 0.0);
        }
        // b=1 accepts about half
        let s = t["accepted_share_b1"].as_f64().unwrap();
        assert!(s > 0.35 && s < 0.65);
        assert!(t["accepted_share_b16"].as_f64().unwrap() < 0.05);
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 50, 8), run(7, 50, 8));
    }
}
