//! Model-free burst sweep: share of tail cuts left undetected by count-based
//! versus time-based checkpointing under Poisson and on/off bursty arrivals
//! at the same mean rate.

use crate::cadencebench::{arrivals, last_checkpoint_time, LOG_SECONDS};
use crate::tamper::Rng;
use serde_json::{json, Value};

pub const MEAN_RATE: u32 = 4;
pub const TIME_INTERVAL: u32 = 60;
pub const COUNT_EVERY: usize = 240;
pub const PERIOD: f64 = 60.0;
pub const DUTY: f64 = 0.1;

fn unit(rng: &mut Rng) -> f64 {
    ((rng.next() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
}

/// On/off arrivals: Poisson at MEAN_RATE/DUTY during the first DUTY*PERIOD
/// seconds of each period (shifted by a seeded phase), none otherwise.
pub fn bursty_arrivals(rng: &mut Rng) -> Vec<f64> {
    let on_rate = MEAN_RATE as f64 / DUTY;
    let phase = unit(rng) * PERIOD;
    let mut out = Vec::new();
    let mut t = 0.0;
    loop {
        t += -unit(rng).ln() / on_rate;
        // map "on-time" t onto wall clock: on-time per period is DUTY*PERIOD
        let on_len = DUTY * PERIOD;
        let k = (t / on_len).floor();
        let wall = k * PERIOD + (t - k * on_len) - phase;
        if wall >= LOG_SECONDS {
            return out;
        }
        if wall >= 0.0 {
            out.push(wall);
        }
    }
}

struct Stats {
    und_time: usize,
    und_count: usize,
    eff: usize,
    empty: usize,
    unc_time: Vec<f64>,
    unc_count: Vec<f64>,
}

fn std_dev(v: &[f64]) -> f64 {
    let n = v.len().max(1) as f64;
    let m = v.iter().sum::<f64>() / n;
    (v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / n).sqrt()
}

fn mean(v: &[f64]) -> f64 {
    v.iter().sum::<f64>() / v.len().max(1) as f64
}

fn arm(seed: u64, chains: usize, bursty: bool) -> Stats {
    let mut rng = Rng::new(seed ^ if bursty { 0xB0 } else { 0xA0 });
    let last = last_checkpoint_time(TIME_INTERVAL);
    let mut s = Stats { und_time: 0, und_count: 0, eff: 0, empty: 0, unc_time: vec![], unc_count: vec![] };
    for _ in 0..chains {
        let mut log = if bursty { bursty_arrivals(&mut rng) } else { arrivals(&mut rng, MEAN_RATE) };
        log.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let n = log.len();
        let covered_count = (n / COUNT_EVERY) * COUNT_EVERY;
        s.unc_time.push(log.iter().filter(|&&a| a >= last).count() as f64);
        s.unc_count.push((n - covered_count) as f64);
        let cut = unit(&mut rng) * LOG_SECONDS;
        let first_removed = log.iter().position(|&a| a >= cut);
        let Some(i) = first_removed else {
            s.empty += 1;
            continue;
        };
        s.eff += 1;
        // undetected iff no removed record is covered by the last checkpoint
        if !log[i..].iter().any(|&a| a < last) {
            s.und_time += 1;
        }
        if i >= covered_count {
            s.und_count += 1;
        }
    }
    s
}

pub fn run(seed: u64, chains: usize) -> Value {
    let p = arm(seed, chains, false);
    let b = arm(seed, chains, true);
    let share = |u: usize, e: usize| u as f64 / e.max(1) as f64;
    json!({
        "seed": seed, "chains": chains, "log_seconds": LOG_SECONDS,
        "mean_rate_per_s": MEAN_RATE, "time_interval_s": TIME_INTERVAL, "count_every": COUNT_EVERY,
        "burst_period_s": PERIOD, "burst_duty": DUTY,
        "bursty": {
            "undetected_share_time_policy": share(b.und_time, b.eff),
            "undetected_share_count_policy": share(b.und_count, b.eff),
            "mean_uncovered_time_policy": mean(&b.unc_time),
            "mean_uncovered_count_policy": mean(&b.unc_count),
            "std_uncovered_time_policy": std_dev(&b.unc_time),
            "std_uncovered_count_policy": std_dev(&b.unc_count),
            "cuts_removing_no_record": b.empty,
        },
        "poisson": {
            "undetected_share_time_policy": share(p.und_time, p.eff),
            "undetected_share_count_policy": share(p.und_count, p.eff),
            "mean_uncovered_time_policy": mean(&p.unc_time),
            "mean_uncovered_count_policy": mean(&p.unc_count),
            "std_uncovered_time_policy": std_dev(&p.unc_time),
            "std_uncovered_count_policy": std_dev(&p.unc_count),
            "cuts_removing_no_record": p.empty,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bursty_mean_rate_matches() {
        let mut rng = Rng::new(3);
        let n: usize = (0..50).map(|_| bursty_arrivals(&mut rng).len()).sum();
        let m = n as f64 / 50.0 / LOG_SECONDS;
        assert!(m > 3.0 && m < 5.0, "{m}");
    }
    #[test]
    fn deterministic() {
        assert_eq!(run(7, 100), run(7, 100));
    }
    #[test]
    fn shares_in_unit_interval() {
        let v = run(7, 200);
        let s = v["bursty"]["undetected_share_time_policy"].as_f64().unwrap();
        assert!((0.0..=1.0).contains(&s));
    }
}
