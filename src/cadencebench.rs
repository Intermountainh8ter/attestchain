//! Model-free cadence sweep: share of tail cuts left undetected when
//! checkpoints are emitted on a wall-clock interval over Poisson arrivals.

use crate::tamper::Rng;
use serde_json::{json, Map, Value};

pub const LOG_SECONDS: f64 = 600.0;
pub const RATES: [u32; 3] = [1, 4, 16];
pub const INTERVALS: [u32; 4] = [15, 30, 60, 120];

fn unit(rng: &mut Rng) -> f64 {
    ((rng.next() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
}

/// Poisson arrival times in [0, LOG_SECONDS) at `rate` per second.
pub fn arrivals(rng: &mut Rng, rate: u32) -> Vec<f64> {
    let mut t = 0.0;
    let mut out = Vec::new();
    loop {
        t += -unit(rng).ln() / rate as f64;
        if t >= LOG_SECONDS {
            return out;
        }
        out.push(t);
    }
}

/// Time of the last checkpoint emitted before the log ends (0 if none).
pub fn last_checkpoint_time(interval: u32) -> f64 {
    let t = interval as f64;
    (((LOG_SECONDS - 1e-9) / t).floor() * t).max(0.0)
}

/// Analytic undetected share over uniform cut times: cuts at or after the last checkpoint.
pub fn analytic_share(interval: u32) -> f64 {
    (LOG_SECONDS - last_checkpoint_time(interval)) / LOG_SECONDS
}

/// Returns (undetected, effective cuts, cuts removing no record).
pub fn cell(seed: u64, chains: usize, rate: u32, interval: u32) -> (usize, usize, usize) {
    let mut rng = Rng::new(seed ^ ((rate as u64) << 32) ^ interval as u64);
    let last = last_checkpoint_time(interval);
    let (mut und, mut eff, mut empty) = (0, 0, 0);
    for _ in 0..chains {
        let log = arrivals(&mut rng, rate);
        let cut = unit(&mut rng) * LOG_SECONDS;
        let removed: Vec<f64> = log.into_iter().filter(|&a| a >= cut).collect();
        if removed.is_empty() {
            empty += 1;
            continue;
        }
        eff += 1;
        // a checkpoint at time kT covers records arrived before kT; the last one is at `last`
        if !removed.iter().any(|&a| a < last) {
            und += 1;
        }
    }
    (und, eff, empty)
}

pub fn run(seed: u64, chains: usize) -> Value {
    let mut cad = Map::new();
    let mut analytic = Map::new();
    let mut empty_cuts = Map::new();
    for r in RATES {
        for t in INTERVALS {
            let (u, e, z) = cell(seed, chains, r, t);
            let key = format!("rate{r}_t{t}");
            cad.insert(format!("undetected_share_{key}"), json!(u as f64 / e.max(1) as f64));
            empty_cuts.insert(key, json!(z));
        }
    }
    for t in INTERVALS {
        analytic.insert(format!("t{t}"), json!(analytic_share(t)));
    }
    cad.insert("analytic_share_by_interval".into(), Value::Object(analytic));
    cad.insert("cuts_removing_no_record_by_cell".into(), Value::Object(empty_cuts));
    json!({ "seed": seed, "chains": chains, "log_seconds": LOG_SECONDS, "cadence": Value::Object(cad) })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn analytic_values() {
        assert!((analytic_share(60) - 0.1).abs() < 1e-9);
        assert!((analytic_share(15) - 0.025).abs() < 1e-9);
        assert_eq!(last_checkpoint_time(60), 540.0);
    }
    #[test]
    fn deterministic_and_near_analytic() {
        let a = run(7, 300);
        assert_eq!(a, run(7, 300));
        let s = a["cadence"]["undetected_share_rate1_t60"].as_f64().unwrap();
        assert!(s > 0.02 && s < 0.25);
    }
}
