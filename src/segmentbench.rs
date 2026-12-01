//! Segment-deletion benchmark on synthetic SHA-256-linked logs rotated into segments. Each
//! segment carries an optional previous-tail header (hash of the prior segment's last record).
//! Whole-segment deletion and swap are compared across four verifiers.

use crate::sha256_hex;
use crate::tamper::Rng;
use crate::verifierbench::clopper_pearson;
use serde_json::{json, Value};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug)]
pub struct Rec {
    pub prev: String,
    pub payload: String,
    pub hash: String,
}

#[derive(Clone, Debug)]
pub struct Segment {
    pub header: Option<String>,
    pub recs: Vec<Rec>,
}

fn rec_hash(prev: &str, payload: &str) -> String {
    sha256_hex(format!("{prev}|{payload}").as_bytes())
}

fn tail(s: &Segment) -> &str {
    &s.recs.last().unwrap().hash
}

/// Builds `segments` segments of `seglen` records on one global chain, headers present.
pub fn build(rng: &mut Rng, segments: usize, seglen: usize) -> Vec<Segment> {
    let mut out: Vec<Segment> = Vec::with_capacity(segments);
    let mut prev = GENESIS.to_string();
    for _ in 0..segments {
        let header = Some(prev.clone());
        let mut recs = Vec::with_capacity(seglen);
        for _ in 0..seglen {
            let payload = sha256_hex(&rng.next().to_le_bytes());
            let hash = rec_hash(&prev, &payload);
            recs.push(Rec { prev: prev.clone(), payload, hash: hash.clone() });
            prev = hash;
        }
        out.push(Segment { header, recs });
    }
    out
}

/// Externally held manifest: segment count and each segment's tail hash.
pub fn manifest(segs: &[Segment]) -> Vec<String> {
    segs.iter().map(|s| tail(s).to_string()).collect()
}

pub fn delete_segment(segs: &[Segment], j: usize) -> Vec<Segment> {
    let mut o = segs.to_vec();
    o.remove(j);
    o
}

pub fn swap_segments(segs: &[Segment], a: usize, b: usize) -> Vec<Segment> {
    let mut o = segs.to_vec();
    o.swap(a, b);
    o
}

pub fn strip_header(segs: &mut [Segment], j: usize) {
    segs[j].header = None;
}

fn file_ok(s: &Segment) -> bool {
    if s.recs.is_empty() {
        return false;
    }
    if let Some(h) = &s.header {
        if *h != s.recs[0].prev {
            return false;
        }
    }
    let mut prev = s.recs[0].prev.clone();
    for r in &s.recs {
        if r.prev != prev || r.hash != rec_hash(&r.prev, &r.payload) {
            return false;
        }
        prev = r.hash.clone();
    }
    true
}

/// Each file checked alone; the first record's stored prev is taken as given.
pub fn per_file(segs: &[Segment]) -> bool {
    segs.iter().all(file_ok)
}

/// Header-linked: a present header must equal the prior segment's tail; a missing header is
/// tolerated (treated as a batch that is its own chain) when `strict` is false.
pub fn header_linked(segs: &[Segment], strict: bool) -> bool {
    if !per_file(segs) {
        return false;
    }
    for (i, s) in segs.iter().enumerate() {
        match (&s.header, i) {
            (Some(h), 0) => {
                if h != GENESIS {
                    return false;
                }
            }
            (Some(h), _) => {
                if h != tail(&segs[i - 1]) {
                    return false;
                }
            }
            (None, 0) => {}
            (None, _) => {
                if strict {
                    return false;
                }
            }
        }
    }
    true
}

pub fn manifest_ok(segs: &[Segment], m: &[String]) -> bool {
    per_file(segs) && segs.len() == m.len() && segs.iter().zip(m).all(|(s, t)| tail(s) == t)
}

fn cell(flagged: usize, n: usize) -> Value {
    let (lo, hi) = clopper_pearson(flagged, n);
    json!({
        "trials": n,
        "flagged": flagged,
        "flagged_share": if n == 0 { 0.0 } else { flagged as f64 / n as f64 },
        "ci95_exact": [lo, hi],
    })
}

const VERIFIERS: [&str; 4] = ["per_file", "header_tolerant", "header_strict", "manifest"];

fn flags(segs: &[Segment], m: &[String]) -> [bool; 4] {
    [
        !per_file(segs),
        !header_linked(segs, false),
        !header_linked(segs, true),
        !manifest_ok(segs, m),
    ]
}

pub fn run(seed: u64, chains: usize, segments: usize, seglen: usize) -> Value {
    assert!(segments >= 4 && seglen >= 1, "need at least 4 segments and 1 record per segment");
    let mut rng = Rng::new(seed);
    let scen = [
        "middle_drop_stripped_header",
        "middle_drop_header_kept",
        "middle_swap_header_kept",
        "middle_swap_stripped_header",
    ];
    let mut fl = [[0usize; 4]; 4];
    let mut clean = [0usize; 4];
    for _ in 0..chains {
        let c = build(&mut rng, segments, seglen);
        let m = manifest(&c);
        for (v, f) in flags(&c, &m).iter().enumerate() {
            if *f { clean[v] += 1; }
        }
        // Middle indices 1..=segments-2 (a successor and a predecessor exist).
        let nmid = (segments - 2) as u64;
        let j = 1 + rng.below(nmid) as usize;
        let mut d = delete_segment(&c, j);
        strip_header(&mut d, j); // successor now sits at index j
        let d_kept = delete_segment(&c, j);
        let a = 1 + rng.below(nmid) as usize;
        let mut b = 1 + rng.below(nmid - 1) as usize;
        if b >= a { b += 1; }
        let s_kept = swap_segments(&c, a, b);
        let mut s_strip = s_kept.clone();
        for i in 1..s_strip.len() {
            strip_header(&mut s_strip, i);
        }
        for (si, t) in [d, d_kept, s_kept, s_strip].iter().enumerate() {
            for (v, f) in flags(t, &m).iter().enumerate() {
                if *f { fl[si][v] += 1; }
            }
        }
    }
    let mut out = serde_json::Map::new();
    for (si, sn) in scen.iter().enumerate() {
        let mut o = serde_json::Map::new();
        for (vi, vn) in VERIFIERS.iter().enumerate() {
            let c = cell(fl[si][vi], chains);
            out.insert(format!("{sn}_{vn}_flagged_share"), c["flagged_share"].clone());
            o.insert(vn.to_string(), c);
        }
        out.insert(format!("by_scenario_{sn}"), Value::Object(o));
    }
    let mut c = serde_json::Map::new();
    for (vi, vn) in VERIFIERS.iter().enumerate() {
        c.insert(vn.to_string(), cell(clean[vi], chains));
    }
    out.insert("clean_false_flag".to_string(), Value::Object(c));
    json!({ "seed": seed, "chains": chains, "segments": segments, "seglen": seglen, "segment": out })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Vec<Segment>, Vec<String>) {
        let c = build(&mut Rng::new(3), 4, 5);
        let m = manifest(&c);
        (c, m)
    }

    #[test]
    fn clean_passes_all() {
        let (c, m) = fixture();
        assert!(per_file(&c) && header_linked(&c, false) && header_linked(&c, true) && manifest_ok(&c, &m));
    }

    #[test]
    fn stripped_drop_evades_per_file_and_tolerant() {
        let (c, m) = fixture();
        let mut d = delete_segment(&c, 1);
        strip_header(&mut d, 1);
        assert!(per_file(&d) && header_linked(&d, false));
        assert!(!header_linked(&d, true) && !manifest_ok(&d, &m));
    }

    #[test]
    fn kept_header_drop_caught_by_link() {
        let (c, _) = fixture();
        let d = delete_segment(&c, 2);
        assert!(per_file(&d) && !header_linked(&d, false));
    }

    #[test]
    fn swap_caught_by_link_not_per_file() {
        let (c, _) = fixture();
        let s = swap_segments(&c, 1, 2);
        assert!(per_file(&s) && !header_linked(&s, false));
    }

    #[test]
    fn run_is_deterministic() {
        assert_eq!(run(7, 20, 4, 8), run(7, 20, 4, 8));
    }
}
