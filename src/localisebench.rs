//! Localisation benchmark on synthetic hash-chained logs: when a verifier rejects a tampered log,
//! does the first failing index name the edited record k? Two tampers: a one-byte payload flip with
//! no recomputation, and a rewrite of record k with every later hash recomputed by a writer without
//! the key. Verifiers: successor-link-only (reports the record whose predecessor link fails, so
//! the last record is never checked), recompute-own-hash, head-anchored (recompute plus a held head
//! hash, reported at the head index) and keyed HMAC.

use crate::keyedbench::{exact_interval, hmac_sha256, link, msg, Rec};
use crate::tamper::Rng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const GENESIS: [u8; 32] = [0u8; 32];

fn h(i: usize, r: &Rec, prev: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(msg(i, &r.payload, prev)).into()
}

fn prev_of(c: &[Rec], i: usize) -> [u8; 32] {
    if i == 0 { GENESIS } else { c[i - 1].plain }
}

/// A writer without the key keeps records before k and rewrites payload k, recomputing every later
/// plain hash correctly and every later tag with `wrong`.
pub fn rewrite_from(c: &[Rec], k: usize, payload: String, wrong: &[u8]) -> Vec<Rec> {
    let mut out: Vec<Rec> = c[..k].to_vec();
    let (mut pp, mut pt) = if k == 0 { (GENESIS, GENESIS) } else { (c[k - 1].plain, c[k - 1].tag) };
    for i in k..c.len() {
        let p = if i == k { payload.clone() } else { c[i].payload.clone() };
        let plain: [u8; 32] = Sha256::digest(msg(i, &p, &pp)).into();
        let tag = hmac_sha256(wrong, &msg(i, &p, &pt));
        out.push(Rec { payload: p, plain, tag });
        pp = plain;
        pt = tag;
    }
    out
}

/// First record index whose predecessor link fails (record j fails if the recomputed hash of j-1
/// differs from the prev value record j carries). The final record's own hash is never checked.
pub fn first_fail_linkonly(c: &[Rec]) -> Option<usize> {
    (1..c.len()).find(|&j| h(j - 1, &c[j - 1], &prev_of(c, j - 1)) != c[j].plain_prev_marker(c, j))
}

trait PrevMarker {
    fn plain_prev_marker(&self, c: &[Rec], j: usize) -> [u8; 32];
}
impl PrevMarker for Rec {
    /// The prev value record j carries is the stored hash of record j-1.
    fn plain_prev_marker(&self, c: &[Rec], j: usize) -> [u8; 32] {
        c[j - 1].plain
    }
}

pub fn first_fail_recompute(c: &[Rec]) -> Option<usize> {
    (0..c.len()).find(|&i| h(i, &c[i], &prev_of(c, i)) != c[i].plain)
}

/// Recompute check, then a held head hash; a head mismatch is reported at the head index.
pub fn first_fail_anchored(c: &[Rec], held_head: &[u8; 32]) -> Option<usize> {
    first_fail_recompute(c).or_else(|| {
        let last = c.len() - 1;
        if &c[last].plain != held_head { Some(last) } else { None }
    })
}

pub fn first_fail_keyed(c: &[Rec], key: &[u8]) -> Option<usize> {
    (0..c.len()).find(|&i| {
        let prev = if i == 0 { GENESIS } else { c[i - 1].tag };
        hmac_sha256(key, &msg(i, &c[i].payload, &prev)) != c[i].tag
    })
}

#[derive(Default)]
struct Tally {
    detected: usize,
    named: usize,
}
impl Tally {
    fn add(&mut self, fail: Option<usize>, k: usize) {
        if let Some(i) = fail {
            self.detected += 1;
            if i == k { self.named += 1; }
        }
    }
}

fn share(x: usize, n: usize) -> f64 {
    if n == 0 { 0.0 } else { x as f64 / n as f64 }
}

fn mode_json(t: &Tally, n: usize) -> Value {
    json!({
        "detected_share": share(t.detected, n),
        "named_share": share(t.named, n),
        "named_interval_95": exact_interval(t.named, n),
    })
}

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    assert!(len >= 2, "len must be at least 2");
    let mut rng = Rng::new(seed);
    let key: Vec<u8> = (0..32).map(|_| (rng.next() & 0xff) as u8).collect();
    let wrong: Vec<u8> = (0..32).map(|_| (rng.next() & 0xff) as u8).collect();
    // flips: link-only, recompute, anchored, keyed ; rewrites: same order
    let mut flip: [Tally; 4] = Default::default();
    let mut rew: [Tally; 4] = Default::default();
    let mut honest_fr = [0usize; 4];
    for _ in 0..chains {
        let payloads: Vec<String> = (0..len)
            .map(|_| crate::sha256_hex(&rng.next().to_le_bytes())[..16].to_string())
            .collect();
        let c = link(&payloads, &key);
        let head = c[len - 1].plain;
        let ok = [
            first_fail_linkonly(&c),
            first_fail_recompute(&c),
            first_fail_anchored(&c, &head),
            first_fail_keyed(&c, &key),
        ];
        for (i, o) in ok.iter().enumerate() {
            if o.is_some() { honest_fr[i] += 1; }
        }
        // flip: any position, one payload byte changed, stored hashes untouched
        let k = rng.below(len as u64) as usize;
        let pos = rng.below(16) as usize;
        let mut fc = c.clone();
        let mut b = fc[k].payload.clone().into_bytes();
        b[pos] = if b[pos] == b'0' { b'1' } else { b'0' };
        fc[k].payload = String::from_utf8(b).unwrap();
        flip[0].add(first_fail_linkonly(&fc), k);
        flip[1].add(first_fail_recompute(&fc), k);
        flip[2].add(first_fail_anchored(&fc, &head), k);
        flip[3].add(first_fail_keyed(&fc, &key), k);
        // rewrite: position before the final record, later links recomputed with a wrong key
        let k = rng.below(len as u64 - 1) as usize;
        let np = format!("rewritten-{}", &crate::sha256_hex(&rng.next().to_le_bytes())[..8]);
        let rc = rewrite_from(&c, k, np, &wrong);
        rew[0].add(first_fail_linkonly(&rc), k);
        rew[1].add(first_fail_recompute(&rc), k);
        rew[2].add(first_fail_anchored(&rc, &head), k);
        rew[3].add(first_fail_keyed(&rc, &key), k);
    }
    let names = ["linkonly", "recompute", "anchored", "keyed"];
    let mut flip_obj = serde_json::Map::new();
    let mut rew_obj = serde_json::Map::new();
    let mut loc = serde_json::Map::new();
    for i in 0..4 {
        flip_obj.insert(names[i].into(), mode_json(&flip[i], chains));
        rew_obj.insert(names[i].into(), mode_json(&rew[i], chains));
        loc.insert(format!("named_share_flip_{}", names[i]), json!(share(flip[i].named, chains)));
        loc.insert(format!("named_share_rewrite_{}", names[i]), json!(share(rew[i].named, chains)));
        loc.insert(format!("false_reject_share_{}", names[i]), json!(share(honest_fr[i], chains)));
    }
    loc.insert("chains".into(), json!(chains));
    loc.insert("len".into(), json!(len));
    loc.insert("flip".into(), Value::Object(flip_obj));
    loc.insert("rewrite".into(), Value::Object(rew_obj));
    json!({ "localise": Value::Object(loc) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_only_names_successor_not_edited() {
        let key = b"k".to_vec();
        let p: Vec<String> = (0..6).map(|i| format!("p{i}")).collect();
        let c = link(&p, &key);
        assert_eq!(first_fail_linkonly(&c), None);
        let mut f = c.clone();
        f[2].payload = "x".into();
        assert_eq!(first_fail_linkonly(&f), Some(3));
        assert_eq!(first_fail_recompute(&f), Some(2));
        let mut last = c.clone();
        last[5].payload = "x".into();
        assert_eq!(first_fail_linkonly(&last), None);
        assert_eq!(first_fail_recompute(&last), Some(5));
    }

    #[test]
    fn rewrite_names() {
        let key = b"k".to_vec();
        let p: Vec<String> = (0..6).map(|i| format!("p{i}")).collect();
        let c = link(&p, &key);
        let r = rewrite_from(&c, 2, "y".into(), b"other");
        assert_eq!(first_fail_recompute(&r), None);
        assert_eq!(first_fail_anchored(&r, &c[5].plain), Some(5));
        assert_eq!(first_fail_keyed(&r, &key), Some(2));
    }

    #[test]
    fn run_shares() {
        let v = run(7, 40, 32);
        let l = &v["localise"];
        assert_eq!(l["named_share_flip_linkonly"], 0.0);
        assert_eq!(l["named_share_flip_recompute"], 1.0);
        assert_eq!(l["named_share_rewrite_anchored"], 0.0);
        assert_eq!(l["named_share_rewrite_keyed"], 1.0);
        assert_eq!(l["false_reject_share_keyed"], 0.0);
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 32), run(7, 20, 32));
    }
}
