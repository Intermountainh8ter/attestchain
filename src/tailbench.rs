//! Tail-state benchmark on synthetic SHA-256-linked, newline-framed logs. A
//! trim-then-verify verifier drops an unterminated final frame, verifies the
//! rest and labels the log crash, tamper or clean, with and without an
//! end-of-log marker record (count and head hash).

use crate::sha256_hex;
use crate::tamper::Rng;
use crate::verifierbench::clopper_pearson;
use serde_json::{json, Value};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Label {
    Crash,
    Tamper,
    Clean,
}

#[derive(Clone, Copy, PartialEq)]
pub enum State {
    Torn,
    Truncated,
    TruncatedReanchored,
    Unchanged,
}

fn rec_hash(seq: usize, prev: &str, payload: &str) -> String {
    sha256_hex(format!("{seq}|{prev}|{payload}").as_bytes())
}

/// Record lines (each without newline) and the head hash.
pub fn build(rng: &mut Rng, len: usize) -> (Vec<String>, String) {
    let mut lines = Vec::with_capacity(len);
    let mut prev = GENESIS.to_string();
    for i in 0..len {
        let payload = sha256_hex(&rng.next().to_le_bytes());
        let hash = rec_hash(i, &prev, &payload);
        lines.push(format!("{i}|{prev}|{payload}|{hash}"));
        prev = hash;
    }
    (lines, prev)
}

pub fn marker(count: usize, head: &str) -> String {
    format!("END|{count}|{head}")
}

pub fn serialize(lines: &[String], end: Option<String>) -> Vec<u8> {
    let mut s = String::new();
    for l in lines.iter().chain(end.iter()) {
        s.push_str(l);
        s.push('\n');
    }
    s.into_bytes()
}

/// Trim an unterminated final frame, verify the chain, optionally check the end marker.
pub fn verify(bytes: &[u8], marker_aware: bool) -> Label {
    let text = String::from_utf8_lossy(bytes);
    let terminated = text.is_empty() || text.ends_with('\n');
    let mut lines: Vec<&str> = text.split('\n').collect();
    let torn = !terminated;
    // split leaves a trailing "" for a terminated log, or the partial frame otherwise.
    lines.pop();
    let mut end: Option<&str> = None;
    if marker_aware {
        if let Some(l) = lines.last() {
            if l.starts_with("END|") {
                end = lines.pop();
            }
        }
    }
    let mut prev = GENESIS.to_string();
    for (i, l) in lines.iter().enumerate() {
        let f: Vec<&str> = l.split('|').collect();
        if f.len() != 4
            || f[0] != i.to_string()
            || f[1] != prev
            || f[3] != rec_hash(i, f[1], f[2])
        {
            return Label::Tamper;
        }
        prev = f[3].to_string();
    }
    if torn {
        return Label::Crash;
    }
    if marker_aware {
        match end {
            Some(e) if e == marker(lines.len(), &prev) => Label::Clean,
            _ => Label::Tamper,
        }
    } else {
        Label::Clean
    }
}

/// Applies a tail state; returns the bytes the verifier sees.
pub fn apply(rng: &mut Rng, lines: &[String], state: State, k: usize, with_marker: bool) -> Vec<u8> {
    let n = lines.len();
    let mk = |ls: &[String], head: &str| with_marker.then(|| marker(ls.len(), head));
    match state {
        State::Unchanged => {
            let head = lines[n - 1].rsplit('|').next().unwrap().to_string();
            serialize(lines, mk(lines, &head))
        }
        State::Torn => {
            // Crash during the final record's write: no marker, partial final frame.
            let mut b = serialize(&lines[..n - 1], None);
            let last = &lines[n - 1];
            let cut = 1 + rng.below((last.len() - 1) as u64) as usize;
            b.extend_from_slice(&last.as_bytes()[..cut]);
            b
        }
        State::Truncated => serialize(&lines[..n - k], None),
        State::TruncatedReanchored => {
            let kept = &lines[..n - k];
            let head = kept[kept.len() - 1].rsplit('|').next().unwrap().to_string();
            serialize(kept, mk(kept, &head))
        }
    }
}

fn cell(counts: [usize; 3], n: usize) -> Value {
    let sh = |c: usize| if n == 0 { 0.0 } else { c as f64 / n as f64 };
    let (lo, hi) = clopper_pearson(counts[1], n);
    json!({
        "trials": n,
        "crash": counts[0], "tamper": counts[1], "clean": counts[2],
        "crash_share": sh(counts[0]), "tamper_share": sh(counts[1]), "clean_share": sh(counts[2]),
        "tamper_ci95_exact": [lo, hi],
    })
}

pub fn run(seed: u64, chains: usize, len: usize) -> Value {
    let mut rng = Rng::new(seed);
    let states = [
        ("torn_final_frame", State::Torn),
        ("truncation", State::Truncated),
        ("truncation_reanchored", State::TruncatedReanchored),
        ("unchanged", State::Unchanged),
    ];
    let modes = [("no_marker", false), ("with_marker", true)];
    let mut cnt = [[[0usize; 3]; 2]; 4];
    for _ in 0..chains {
        let (lines, _) = build(&mut rng, len);
        let k = 1 + rng.below(4) as usize;
        for (si, (_, s)) in states.iter().enumerate() {
            for (mi, (_, m)) in modes.iter().enumerate() {
                let b = apply(&mut rng, &lines, *s, k, *m);
                let idx = match verify(&b, *m) {
                    Label::Crash => 0,
                    Label::Tamper => 1,
                    Label::Clean => 2,
                };
                cnt[si][mi][idx] += 1;
            }
        }
    }
    let mut out = serde_json::Map::new();
    for (si, (sn, _)) in states.iter().enumerate() {
        for (mi, (mn, _)) in modes.iter().enumerate() {
            let c = cell(cnt[si][mi], chains);
            for l in ["crash", "tamper", "clean"] {
                out.insert(format!("{sn}_{mn}_labelled_{l}_share"), c[format!("{l}_share")].clone());
            }
            out.insert(format!("by_state_{sn}_{mn}"), c);
        }
    }
    json!({ "seed": seed, "chains": chains, "len": len, "tail": out })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(m: bool) -> Vec<String> {
        let _ = m;
        build(&mut Rng::new(3), 10).0
    }

    #[test]
    fn unchanged_is_clean_both_modes() {
        let l = fixture(false);
        for m in [false, true] {
            let b = apply(&mut Rng::new(1), &l, State::Unchanged, 0, m);
            assert_eq!(verify(&b, m), Label::Clean);
        }
    }

    #[test]
    fn torn_is_crash_both_modes() {
        let l = fixture(false);
        for m in [false, true] {
            let b = apply(&mut Rng::new(1), &l, State::Torn, 0, m);
            assert_eq!(verify(&b, m), Label::Crash);
        }
    }

    #[test]
    fn truncation_clean_without_marker_tamper_with() {
        let l = fixture(false);
        let b = apply(&mut Rng::new(1), &l, State::Truncated, 2, false);
        assert_eq!(verify(&b, false), Label::Clean);
        let b = apply(&mut Rng::new(1), &l, State::Truncated, 2, true);
        assert_eq!(verify(&b, true), Label::Tamper);
    }

    #[test]
    fn reanchored_truncation_is_clean() {
        let l = fixture(false);
        let b = apply(&mut Rng::new(1), &l, State::TruncatedReanchored, 3, true);
        assert_eq!(verify(&b, true), Label::Clean);
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 8), run(7, 20, 8));
    }
}
