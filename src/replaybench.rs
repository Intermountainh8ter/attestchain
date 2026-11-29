//! Model-free replay benchmark: synthetic nonce-bound receipts replayed under
//! three verifier nonce policies, against a constant-accept baseline.

use crate::tamper::Rng;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub const POLICIES: [&str; 3] = ["no_nonce", "per_session_nonce", "per_request_nonce"];

struct Receipt {
    nonce: u64,
    payload: u64,
    tag: [u8; 32],
}

fn tag_of(nonce: u64, payload: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(nonce.to_le_bytes());
    h.update(payload.to_le_bytes());
    h.finalize().into()
}

fn issue(nonce: u64, payload: u64) -> Receipt {
    Receipt { nonce, payload, tag: tag_of(nonce, payload) }
}

/// Verifier state for one session under one policy.
struct Verifier {
    policy: &'static str,
    session_nonce: u64,
    outstanding: HashSet<u64>,
}

impl Verifier {
    fn new(policy: &'static str, session_nonce: u64) -> Self {
        Verifier { policy, session_nonce, outstanding: HashSet::new() }
    }
    fn challenge(&mut self, nonce: u64) {
        self.outstanding.insert(nonce);
    }
    fn accept(&mut self, r: &Receipt) -> bool {
        if tag_of(r.nonce, r.payload) != r.tag {
            return false;
        }
        match self.policy {
            "no_nonce" => true,
            "per_session_nonce" => r.nonce == self.session_nonce,
            // single use: a challenge is consumed on first acceptance
            _ => self.outstanding.remove(&r.nonce),
        }
    }
}

pub fn run(seed: u64, receipts: usize) -> Value {
    let mut rng = Rng::new(seed);
    let mut replay = Map::new();
    let mut cross = Map::new();
    let mut fresh_rej = Map::new();
    let specs: Vec<(u64, u64, u64)> = (0..receipts).map(|_| (rng.next(), rng.next(), rng.next())).collect();
    for p in POLICIES {
        let (mut replayed, mut cross_acc, mut fr) = (0usize, 0usize, 0usize);
        for &(session, req_nonce, payload) in &specs {
            let mut v = Verifier::new(p, session);
            // per-session policy reuses the session nonce for every request
            let nonce = if p == "per_session_nonce" { session } else { req_nonce };
            v.challenge(nonce);
            let r = issue(nonce, payload);
            if !v.accept(&r) {
                fr += 1;
            }
            if v.accept(&r) {
                replayed += 1;
            }
            // replay into a different session with its own session nonce
            let mut other = Verifier::new(p, session ^ 1);
            other.challenge(req_nonce ^ 1);
            if other.accept(&r) {
                cross_acc += 1;
            }
        }
        replay.insert(p.to_string(), json!(replayed as f64 / receipts as f64));
        cross.insert(p.to_string(), json!(cross_acc as f64 / receipts as f64));
        fresh_rej.insert(p.to_string(), json!(fr as f64 / receipts as f64));
    }
    json!({
        "seed": seed, "receipts": receipts,
        "replay": {
            "accept_rate_by_policy": Value::Object(replay),
            "cross_session_accept_rate_by_policy": Value::Object(cross),
            "fresh_false_reject_rate_by_policy": Value::Object(fresh_rej),
            "constant_accept_baseline": {"replay_accept_rate": 1.0, "fresh_false_reject_rate": 0.0},
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policies_behave_as_specified() {
        let v = run(7, 200);
        let r = &v["replay"];
        assert_eq!(r["accept_rate_by_policy"]["no_nonce"], 1.0);
        assert_eq!(r["accept_rate_by_policy"]["per_session_nonce"], 1.0);
        assert_eq!(r["accept_rate_by_policy"]["per_request_nonce"], 0.0);
        assert_eq!(r["cross_session_accept_rate_by_policy"]["per_session_nonce"], 0.0);
        for p in POLICIES {
            assert_eq!(r["fresh_false_reject_rate_by_policy"][p], 0.0);
        }
    }
    #[test]
    fn deterministic() {
        assert_eq!(run(7, 50), run(7, 50));
    }
    #[test]
    fn tampered_tag_rejected() {
        let mut r = issue(1, 2);
        r.tag[0] ^= 1;
        assert!(!Verifier::new("no_nonce", 1).accept(&r));
    }
}
