pub(crate) const MIN_SAMPLES_FOR_P99: usize = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PercentileError {
    #[error("percentiles refuse an empty sample set")]
    Empty,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Quantiles {
    pub n: usize,
    pub p50: u64,
    pub p95: u64,
    pub p99: u64,
    pub max: u64,
}

impl Quantiles {
    pub fn of(samples: &[u64]) -> Result<Self, PercentileError> {
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let max = sorted.last().copied().ok_or(PercentileError::Empty)?;
        // Nearest rank, identical to `nearest_rank` in
        // tools/benchmark-campaign/evidence.py: the value at rank
        // ceil(percent * n / 100), so every quantile is an observed sample.
        let at = |percent: usize| -> u64 {
            let rank = (percent * sorted.len()).div_ceil(100);
            sorted[rank.saturating_sub(1)]
        };
        Ok(Self {
            n: sorted.len(),
            p50: at(50),
            p95: at(95),
            p99: at(99),
            max,
        })
    }

    #[must_use]
    pub const fn p99_supported(&self) -> bool {
        self.n >= MIN_SAMPLES_FOR_P99
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quantiles(samples: &[u64]) -> Quantiles {
        match Quantiles::of(samples) {
            Ok(quantiles) => quantiles,
            Err(error) => panic!("samples {samples:?} must quantify: {error}"),
        }
    }

    #[test]
    fn one_sample_is_every_quantile() {
        assert_eq!(
            quantiles(&[13]),
            Quantiles {
                n: 1,
                p50: 13,
                p95: 13,
                p99: 13,
                max: 13,
            }
        );
        assert!(!quantiles(&[13]).p99_supported());
    }

    #[test]
    fn two_samples_report_observed_values_only() {
        assert_eq!(
            quantiles(&[10, 20]),
            Quantiles {
                n: 2,
                p50: 10,
                p95: 20,
                p99: 20,
                max: 20,
            }
        );
    }

    #[test]
    fn seven_unsorted_samples_keep_exact_order_statistics() {
        assert_eq!(
            quantiles(&[7, 3, 1, 9, 5, 4, 8]),
            Quantiles {
                n: 7,
                p50: 5,
                p95: 9,
                p99: 9,
                max: 9,
            }
        );
    }

    #[test]
    fn one_hundred_ranks_quantify_and_cross_the_p99_gate() {
        let ranks: Vec<u64> = (1..=100).collect();
        assert_eq!(
            quantiles(&ranks),
            Quantiles {
                n: 100,
                p50: 50,
                p95: 95,
                p99: 99,
                max: 100,
            }
        );
        assert!(quantiles(&ranks).p99_supported());
        let short = quantiles(&ranks[..99]);
        assert_eq!(short.p99, 99);
        assert!(!short.p99_supported());
    }

    #[test]
    fn an_empty_sample_set_is_refused_not_zeroed() {
        assert_eq!(Quantiles::of(&[]), Err(PercentileError::Empty));
    }
}
