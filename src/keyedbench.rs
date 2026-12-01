//! Keyed-vs-plain suffix-rewrite benchmark on synthetic hash-chained logs. A writer who lacks the
//! key rewrites one record's payload and recomputes every later link. Verifiers: plain link-only
//! (sha256 links), keyed (HMAC-SHA256 tags, key held by the verifier), and anchored (a hash held
//! from an earlier time, compared against the chain at the anchored index).

use crate::tamper::Rng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const GENESIS: [u8; 32] = [0u8; 32];

/// HMAC-SHA256 (RFC 2104) built on sha2.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(msg);
    let ih = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(ih);
    outer.finalize().into()
}

#[derive(Clone)]
pub struct Rec {
    pub payload: String,
    pub plain: [u8; 32],
    pub tag: [u8; 32],
}

pub fn msg(i: usize, payload: &str, prev: &[u8; 32]) -> Vec<u8> {
    let mut m = format!("{i}|{payload}|").into_bytes();
    m.extend_from_slice(prev);
    m
}

/// Link payloads with both plain sha256 and HMAC tags (the writer passes the key it believes).
pub fn link(payloads: &[String], key: &[u8]) -> Vec<Rec> {
    let (mut pp, mut pt) = (GENESIS, GENESIS);
    let mut out = Vec::with_capacity(payloads.len());
    for (i, p) in payloads.iter().enumerate() {
        let plain: [u8; 32] = Sha256::digest(msg(i, p, &pp)).into();
        let tag = hmac_sha256(key, &msg(i, p, &pt));
        out.push(Rec { payload: p.clone(), plain, tag });
        pp = plain;
        pt = tag;
    }
    out
}

pub fn accept_link_only(c: &[Rec]) -> bool {
    let mut prev = GENESIS;
    for (i, r) in c.iter().enumerate() {
        let h: [u8; 32] = Sha256::digest(msg(i, &r.payload, &prev)).into();
        if h != r.plain {
            return false;
        }
        prev = h;
    }
    true
}

pub fn accept_keyed(c: &[Rec], key: &[u8]) -> bool {
    let mut prev = GENESIS;
    for (i, r) in c.iter().enumerate() {
        let t = hmac_sha256(key, &msg(i, &r.payload, &prev));
        if t != r.tag {
            return false;
        }
        prev = t;
    }
    true
}

/// Link-only check plus comparison against a held (index, plain hash) anchor.
pub fn accept_anchor(c: &[Rec], idx: usize, held: &[u8; 32]) -> bool {
    accept_link_only(c) && c.get(idx).map_or(false, |r| &r.plain == held)
}

/// Exact (Clopper-Pearson) 95% interval for x successes in n trials.
pub fn exact_interval(x: usize, n: usize) -> [f64; 2] {
    if n == 0 {
        return [0.0, 1.0];
    }
    let cdf = |p: f64, k: usize| -> f64 {
        // P(X <= k) for Binomial(n, p)
        // pmf terms in log space: ln C(n,i) + i ln p + (n-i) ln(1-p)
        let (lp, lq) = (p.ln(), (1.0 - p).ln());
        let mut lc = 0.0f64;
        let mut s = 0.0f64;
        for i in 0..=k {
            if i > 0 {
                lc += ((n - i + 1) as f64).ln() - (i as f64).ln();
            }
            s += (lc + i as f64 * lp + (n - i) as f64 * lq).exp();
        }
        s.min(1.0)
    };
    let bisect = |f: &dyn Fn(f64) -> f64, target: f64, decreasing: bool| -> f64 {
        let (mut lo, mut hi) = (0.0f64, 1.0 - 1e-12);
        for _ in 0..100 {
            let mid = (lo + hi) / 2.0;
            if (f(mid) > target) == decreasing { lo = mid } else { hi = mid }
        }
        (lo + hi) / 2.0
    };
    let lower = if x == 0 { 0.0 } else {
        // smallest p with P(X >= x) >= 0.025, i.e. 1 - cdf(p, x-1) = 0.025 (increasing in p)
        bisect(&|p| cdf(p, x - 1), 0.975, true)
    };
    let upper = if x == n { 1.0 } else {
        // largest p with P(X <= x) >= 0.025 (cdf decreasing in p)
        bisect(&|p| cdf(p, x), 0.025, true)
    };
    [lower, upper]
}

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    assert!(len >= 2, "len must be at least 2");
    let mut rng = Rng::new(seed);
    let key: Vec<u8> = (0..32).map(|_| (rng.next() & 0xff) as u8).collect();
    let (mut n, mut honest_fr) = (0usize, [0usize; 4]);
    // detected counts: link-only, keyed, anchor at/after rewrite, anchor before rewrite
    let mut det = [0usize; 4];
    for _ in 0..chains {
        let payloads: Vec<String> = (0..len)
            .map(|_| crate::sha256_hex(&rng.next().to_le_bytes())[..16].to_string())
            .collect();
        let c = link(&payloads, &key);
        // rewrite position in 1..len so an earlier anchor always exists
        let p = 1 + rng.below(len as u64 - 1) as usize;
        let a_after = p + rng.below((len - p) as u64) as usize;
        let a_before = rng.below(p as u64) as usize;
        let mut tampered = payloads.clone();
        tampered[p] = format!("rewritten-{}", crate::sha256_hex(&rng.next().to_le_bytes())[..8].to_string());
        // writer lacks the key: recomputes links with its own guessed key
        let wkey: Vec<u8> = (0..32).map(|_| (rng.next() & 0xff) as u8).collect();
        let t = link(&tampered, &wkey);
        n += 1;
        let (ha, hb) = (c[a_after].plain, c[a_before].plain);
        honest_fr[0] += !accept_link_only(&c) as usize;
        honest_fr[1] += !accept_keyed(&c, &key) as usize;
        honest_fr[2] += !accept_anchor(&c, a_after, &ha) as usize;
        honest_fr[3] += !accept_anchor(&c, a_before, &hb) as usize;
        det[0] += !accept_link_only(&t) as usize;
        det[1] += !accept_keyed(&t, &key) as usize;
        det[2] += !accept_anchor(&t, a_after, &ha) as usize;
        det[3] += !accept_anchor(&t, a_before, &hb) as usize;
    }
    let share = |x: usize| if n == 0 { 0.0 } else { x as f64 / n as f64 };
    json!({"seed": seed, "chains": chains, "len": len, "suffix_rewrite": {
        "chains_tested": n,
        "detected_share_linkonly": share(det[0]),
        "detected_share_keyed": share(det[1]),
        "detected_share_anchor_at_or_after": share(det[2]),
        "detected_share_anchor_before": share(det[3]),
        "detected_interval_linkonly": exact_interval(det[0], n),
        "detected_interval_keyed": exact_interval(det[1], n),
        "detected_interval_anchor_at_or_after": exact_interval(det[2], n),
        "detected_interval_anchor_before": exact_interval(det[3], n),
        "false_reject_share_linkonly": share(honest_fr[0]),
        "false_reject_share_keyed": share(honest_fr[1]),
        "false_reject_share_anchor_at_or_after": share(honest_fr[2]),
        "false_reject_share_anchor_before": share(honest_fr[3]),
    }})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_rfc4231_case2() {
        let t = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(t),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn exact_interval_edges() {
        let [lo, hi] = exact_interval(0, 200);
        assert_eq!(lo, 0.0);
        assert!((hi - (1.0 - 0.025f64.powf(1.0 / 200.0))).abs() < 1e-6);
        let [lo, hi] = exact_interval(200, 200);
        assert_eq!(hi, 1.0);
        assert!((lo - 0.025f64.powf(1.0 / 200.0)).abs() < 1e-6);
        let [lo, hi] = exact_interval(100, 200);
        assert!(lo < 0.5 && hi > 0.5 && lo > 0.4 && hi < 0.6);
    }

    #[test]
    fn verifier_rules() {
        let mut rng = Rng::new(3);
        let key = b"k".to_vec();
        let payloads: Vec<String> = (0..8).map(|i| format!("p{}-{}", i, rng.next())).collect();
        let c = link(&payloads, &key);
        assert!(accept_link_only(&c) && accept_keyed(&c, &key));
        let mut tp = payloads.clone();
        tp[3] = "x".into();
        let t = link(&tp, b"other");
        assert!(accept_link_only(&t));
        assert!(!accept_keyed(&t, &key));
        assert!(!accept_anchor(&t, 5, &c[5].plain));
        assert!(accept_anchor(&t, 1, &c[1].plain));
    }

    #[test]
    fn run_shares() {
        let v = run(7, 30, 32);
        let s = &v["suffix_rewrite"];
        assert_eq!(s["detected_share_linkonly"], 0.0);
        assert_eq!(s["detected_share_keyed"], 1.0);
        assert_eq!(s["detected_share_anchor_at_or_after"], 1.0);
        assert_eq!(s["detected_share_anchor_before"], 0.0);
        assert_eq!(s["false_reject_share_keyed"], 0.0);
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 32), run(7, 20, 32));
    }
}
