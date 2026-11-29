//! Query workloads. Real lookups are skewed (a few contacts, documents or records are asked for far more than the
//! rest), so the attack's workload is Zipf: id `k` (0-based) is queried with probability proportional to
//! `1 / (k + 1)^s`. The popularity order is public knowledge to the attacker.
#![expect(
    clippy::cast_precision_loss,
    reason = "statistics over counts far below 2^52"
)]

use rand::{Rng, RngExt};

/// A Zipf distribution over `0..n`.
#[derive(Clone, Debug)]
pub struct Zipf {
    cdf: Vec<f64>,
}

impl Zipf {
    /// Zipf over `0..n` with exponent `s`.
    #[must_use]
    pub fn new(n: u64, s: f64) -> Self {
        let weights: Vec<f64> = (1..=n).map(|k| (k as f64).powf(-s)).collect();
        let total: f64 = weights.iter().sum();
        let mut running = 0.0;
        let cdf = weights
            .into_iter()
            .map(|w| {
                running += w / total;
                running
            })
            .collect();
        Self { cdf }
    }

    /// The probability of id `k`.
    #[must_use]
    pub fn probability(&self, k: u64) -> f64 {
        let k = usize::try_from(k).unwrap_or(usize::MAX);
        let upper = self.cdf.get(k).copied().unwrap_or(0.0);
        let lower = k
            .checked_sub(1)
            .and_then(|i| self.cdf.get(i))
            .copied()
            .unwrap_or(0.0);
        upper - lower
    }

    /// Draws one id.
    pub fn sample(&self, rng: &mut impl Rng) -> u64 {
        let u: f64 = rng.random();
        let index = self
            .cdf
            .partition_point(|&c| c < u)
            .min(self.cdf.len().saturating_sub(1));
        index as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn probabilities_sum_to_one_and_samples_follow_them() {
        let zipf = Zipf::new(50, 1.0);
        let total: f64 = (0..50).map(|k| zipf.probability(k)).sum();
        assert!((total - 1.0).abs() < 1e-9);
        assert!(zipf.probability(0) > zipf.probability(1));
        let mut rng = StdRng::seed_from_u64(0);
        let draws = 100_000;
        let zeros = (0..draws).filter(|_| zipf.sample(&mut rng) == 0).count();
        let expected = zipf.probability(0) * f64::from(draws);
        assert!((zeros as f64 - expected).abs() < 4.0 * expected.sqrt());
    }
}
