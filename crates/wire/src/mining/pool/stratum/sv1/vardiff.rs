use std::collections::VecDeque;
use std::time::{Duration, Instant};

use compact_str::format_compact;

use super::{Difficulty, DifficultyError, DifficultyPolicy, JobId, ShareTarget};

const MIN_WINDOW: Duration = Duration::from_secs(60);
const MIN_SHARES_PER_MINUTE: u128 = 4;
const MAX_SHARES_PER_MINUTE: u128 = 8;
const SCALE: u128 = 1_000_000_000_000_000_000;
const MAX_UNITS: u128 = 9_999_999_999_999_999_999 * SCALE;

fn quantum(units: u128) -> u128 {
    10_u128.pow((units / SCALE).max(1).ilog10())
}

impl Difficulty {
    fn from_units(units: u128) -> Result<Self, DifficultyError> {
        let whole = units / SCALE;
        let fraction = units % SCALE;
        if fraction == 0 {
            return Self::parse(&format_compact!("{whole}"));
        }
        let text = format_compact!("{whole}.{fraction:018}");
        Self::parse(text.trim_end_matches('0'))
    }

    pub(super) fn from_json_number(text: &str) -> Result<Self, DifficultyError> {
        let Some((base, exponent)) = text.split_once(['e', 'E']) else {
            return Self::parse(text);
        };
        let exponent: i32 = exponent.parse().map_err(|_| DifficultyError::Malformed)?;
        let (whole, fraction) = match base.split_once('.') {
            Some((whole, fraction)) => (whole, Some(fraction)),
            None => (base, None),
        };
        let canonical = !whole.is_empty()
            && (whole == "0" || !whole.starts_with('0'))
            && fraction.is_none_or(|fraction| !fraction.is_empty())
            && whole
                .bytes()
                .chain(fraction.unwrap_or_default().bytes())
                .all(|byte| byte.is_ascii_digit());
        if !canonical {
            return Err(DifficultyError::Malformed);
        }
        let digits = whole
            .bytes()
            .chain(fraction.unwrap_or_default().bytes())
            .try_fold(0_u128, |value, byte| {
                value
                    .checked_mul(10)
                    .and_then(|value| value.checked_add(u128::from(byte - b'0')))
            })
            .ok_or(DifficultyError::Malformed)?;
        let places = i64::try_from(fraction.unwrap_or_default().len())
            .map_err(|_| DifficultyError::Malformed)?;
        let adjustment = i64::from(exponent) + 18 - places;
        let power = u32::try_from(adjustment.unsigned_abs())
            .ok()
            .and_then(|power| 10_u128.checked_pow(power))
            .ok_or(DifficultyError::Malformed)?;
        let scaled = if adjustment >= 0 {
            digits
                .checked_mul(power)
                .ok_or(DifficultyError::Malformed)?
        } else {
            if !digits.is_multiple_of(power) {
                return Err(DifficultyError::Malformed);
            }
            digits / power
        };
        Self::from_units(scaled)
    }

    fn multiplied(&self, factor: u128) -> Result<Self, DifficultyError> {
        let units = self.units.saturating_mul(factor).min(MAX_UNITS);
        Self::from_units(units - units % quantum(units))
    }

    fn halved(&self) -> Result<Self, DifficultyError> {
        let half = self.units.div_ceil(2);
        Self::from_units(half.next_multiple_of(quantum(half)))
    }
}

impl DifficultyPolicy {
    pub fn adaptive(minimum: &str) -> Result<Self, DifficultyError> {
        let min = Difficulty::parse(minimum)?;
        Ok(Self {
            initial: min.clone(),
            max: min.multiplied(1024)?,
            min,
        })
    }

    fn adjusted(
        &self,
        current: &Difficulty,
        accepted: u64,
        elapsed: Duration,
    ) -> Option<Difficulty> {
        let sample = u128::from(accepted) * MIN_WINDOW.as_nanos();
        let next = if sample > MAX_SHARES_PER_MINUTE * elapsed.as_nanos() {
            if current.units == self.max.units {
                return None;
            }
            let doubled = current.multiplied(2).ok()?;
            if doubled.units > self.max.units {
                self.max.clone()
            } else {
                doubled
            }
        } else if sample < MIN_SHARES_PER_MINUTE * elapsed.as_nanos() {
            if current.units == self.min.units {
                return None;
            }
            let halved = current.halved().ok()?;
            if halved.units < self.min.units {
                self.min.clone()
            } else {
                halved
            }
        } else {
            return None;
        };
        Some(next)
    }
}

struct IssuedJob {
    id: JobId,
    target: ShareTarget,
    grace_until: Option<Instant>,
}

pub(super) struct VarDiff {
    current: Difficulty,
    announced: bool,
    suggestion: Option<Difficulty>,
    window_start: Option<Instant>,
    accepted: u64,
    jobs: VecDeque<IssuedJob>,
    max_jobs: usize,
}

impl VarDiff {
    pub(super) fn new(policy: &DifficultyPolicy, max_jobs: usize) -> Self {
        Self {
            current: policy.initial().clone(),
            announced: false,
            suggestion: None,
            window_start: None,
            accepted: 0,
            jobs: VecDeque::new(),
            max_jobs,
        }
    }

    pub(super) fn suggest(&mut self, policy: &DifficultyPolicy, difficulty: Difficulty) -> bool {
        if !policy.contains(&difficulty) {
            return false;
        }
        self.suggestion = (difficulty.units != self.current.units).then_some(difficulty);
        true
    }

    pub(super) fn accepted(&mut self) {
        self.accepted = self.accepted.saturating_add(1);
    }

    pub(super) fn poll(
        &mut self,
        policy: &DifficultyPolicy,
        now: Instant,
        grace: Duration,
        job: Option<JobId>,
    ) -> Option<&Difficulty> {
        match job {
            Some(id) if self.jobs.back().is_some_and(|last| id <= last.id) => return None,
            None if self.announced => return None,
            _ => {}
        }

        let elapsed = self
            .window_start
            .map(|start| now.saturating_duration_since(start));
        let mut next = self.suggestion.take();
        if next.is_none()
            && let Some(duration) = elapsed.filter(|d| *d >= MIN_WINDOW)
        {
            next = policy.adjusted(&self.current, self.accepted, duration);
            self.window_start = Some(now);
            self.accepted = 0;
        }
        let mut grace_until = None;
        if let Some(difficulty) = next {
            if difficulty.target > self.current.target && !grace.is_zero() {
                grace_until = Some(now + grace);
            }
            self.current = difficulty;
            self.announced = false;
            self.window_start = None;
            self.accepted = 0;
        }

        if let Some(id) = job {
            self.window_start.get_or_insert(now);
            if self.jobs.len() == self.max_jobs {
                self.jobs.pop_front();
            }
            self.jobs.push_back(IssuedJob {
                id,
                target: self.current.target,
                grace_until,
            });
        }
        let changed = !self.announced;
        self.announced = true;
        changed.then_some(&self.current)
    }

    pub(super) fn target(&self, id: JobId, now: Instant) -> Option<ShareTarget> {
        let index = self.jobs.binary_search_by_key(&id, |job| job.id).ok()?;
        let mut target = self.jobs[index].target;
        for later in self.jobs.range(index + 1..) {
            if later.grace_until.is_some_and(|until| now < until) {
                target = target.max(later.target);
            }
        }
        Some(target)
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "valid test fixtures must parse")]
mod tests {
    use super::*;
    use crate::mining::pool::stratum::sv1::{ClientRequest, Incoming, decode_line};

    const GRACE: Duration = Duration::from_secs(10);

    fn suggestion(text: &str) -> Option<Difficulty> {
        let line = format!(r#"{{"id":1,"method":"mining.suggest_difficulty","params":[{text}]}}"#);
        let Incoming::Request(request) = decode_line(line.as_bytes()).ok()? else {
            return None;
        };
        match ClientRequest::parse(&request).ok()? {
            ClientRequest::SuggestDifficulty(difficulty) => Some(difficulty),
            _ => None,
        }
    }

    #[test]
    fn suggestions_cannot_round_across_limits_or_bypass_saturated_targets() {
        let policy = DifficultyPolicy::adaptive("1.000000000000000001").expect("policy");
        let mut session = VarDiff::new(&policy, 2);
        assert!(policy.contains(&suggestion("1024.000000000000001").expect("upper edge")));
        for invalid in ["", "1,2", "null", "true", r#""1""#, "0", "-1", "1e-19"] {
            assert!(suggestion(invalid).is_none(), "{invalid}");
        }
        assert_eq!(
            DifficultyPolicy::new("0.00000000001", "0.0000000001", "1"),
            Err(DifficultyError::OutOfOrder)
        );
        let exact = suggestion("1.000000000000000001").expect("exact decimal");
        assert!(session.suggest(&policy, exact));
        assert_eq!(
            suggestion("0.000000000000000001e0")
                .expect("long exponent spelling")
                .as_str(),
            "0.000000000000000001"
        );
        assert_eq!(
            suggestion("0.0000000000000000001e1")
                .expect("shifted exponent spelling")
                .as_str(),
            "0.000000000000000001"
        );
        assert!(!session.suggest(&policy, suggestion("1").expect("decimal")));
        assert!(!session.suggest(
            &policy,
            suggestion("1024.000000000000002").expect("decimal")
        ));
        let tiny = DifficultyPolicy::adaptive("0.0000000001").expect("small policy");
        assert!(!tiny.contains(&suggestion("1e-11").expect("positive number")));
        assert!(tiny.contains(&suggestion("1e-10").expect("lower edge")));
        assert!(tiny.contains(&suggestion("0.0000001024").expect("upper edge")));
        assert!(!tiny.contains(&suggestion("0.0000001025").expect("above cap")));
    }

    #[test]
    fn automatic_changes_are_per_session_rate_limited_and_clamped() {
        let policy = DifficultyPolicy::new("3", "1", "10").expect("policy");
        let mut fast = VarDiff::new(&policy, 4);
        let mut slow = VarDiff::new(&policy, 4);
        let start = Instant::now();
        for session in [&mut fast, &mut slow] {
            assert_eq!(
                session
                    .poll(&policy, start, GRACE, None)
                    .map(Difficulty::as_str),
                Some("3")
            );
            assert!(
                session
                    .poll(&policy, start, GRACE, Some(JobId::new(1)))
                    .is_none()
            );
        }
        for (minute, raised, lowered) in [
            (1, Some("6"), Some("1.5")),
            (2, Some("10"), Some("1")),
            (3, None, None),
        ] {
            for _ in 0..100 {
                fast.accepted();
            }
            let before = start + Duration::from_secs(60 * minute - 1);
            let now = before + Duration::from_secs(1);
            let id = u32::try_from(2 * minute).expect("job id");
            for session in [&mut fast, &mut slow] {
                assert!(
                    session
                        .poll(&policy, before, GRACE, Some(JobId::new(id)))
                        .is_none()
                );
            }
            let job = Some(JobId::new(id + 1));
            assert_eq!(
                fast.poll(&policy, now, GRACE, job).map(Difficulty::as_str),
                raised
            );
            assert_eq!(
                slow.poll(&policy, now, GRACE, job).map(Difficulty::as_str),
                lowered
            );
        }
    }

    #[test]
    fn neutral_rate_uses_elapsed_time_and_fixed_policies_never_move() {
        let start = Instant::now();
        for (min, max, count) in [
            ("1", "8", 8),
            ("1", "8", 16),
            ("4", "4", 0),
            ("4", "4", 100),
        ] {
            let policy = DifficultyPolicy::new("4", min, max).expect("policy");
            let mut session = VarDiff::new(&policy, 2);
            session.poll(&policy, start, GRACE, Some(JobId::new(1)));
            for _ in 0..count {
                session.accepted();
            }
            let now = start + Duration::from_secs(120);
            assert!(
                session
                    .poll(&policy, now, GRACE, Some(JobId::new(2)))
                    .is_none()
            );
            assert_eq!(
                session.target(JobId::new(2), now),
                Some(policy.initial().target())
            );
        }
    }

    #[test]
    fn a_valid_hint_wins_at_the_window_boundary_and_starts_a_fresh_sample() {
        let policy = DifficultyPolicy::adaptive("2").expect("policy");
        let mut session = VarDiff::new(&policy, 3);
        let start = Instant::now();
        let [old, new, last] = [1, 2, 3].map(JobId::new);
        assert!(session.suggest(&policy, suggestion("32").expect("hint")));
        let first = session.poll(&policy, start, Duration::ZERO, Some(old));
        assert_eq!(first.map(Difficulty::as_str), Some("32"));
        for _ in 0..9 {
            session.accepted();
        }
        let later = start + Duration::from_secs(60);
        assert!(session.suggest(&policy, suggestion("4").expect("hint")));
        let next = session.poll(&policy, later, Duration::ZERO, Some(new));
        assert_eq!(next.map(Difficulty::as_str), Some("4"));
        assert_eq!(
            session.target(old, later),
            Some(suggestion("32").expect("issued").target())
        );
        let last = session.poll(&policy, later + Duration::from_secs(60), GRACE, Some(last));
        assert_eq!(last.map(Difficulty::as_str), Some("2"));
    }

    // POOL-03, POOL-05
    #[test]
    fn only_announced_jobs_receive_their_own_target_and_bounded_in_flight_grace() {
        let policy = DifficultyPolicy::adaptive("1").expect("policy");
        let mut session = VarDiff::new(&policy, 3);
        let start = Instant::now();
        let [first, second, third, fourth] = [1, 2, 3, 4].map(JobId::new);
        let [easy, medium, hard] =
            [1, 2, 8].map(|d| ShareTarget::from_pool_difficulty(d).expect("target"));
        session.poll(&policy, start, GRACE, Some(first));
        assert!(session.suggest(&policy, suggestion("8").expect("suggestion")));
        assert!(!session.suggest(&policy, suggestion("1025").expect("above cap")));
        assert!(session.poll(&policy, start, GRACE, None).is_none());
        assert!(session.poll(&policy, start, GRACE, Some(first)).is_none());
        assert_eq!(session.target(first, start), Some(easy));
        assert_eq!(session.target(second, start), None);
        let announced = session.poll(&policy, start, GRACE, Some(second));
        assert_eq!(announced.map(Difficulty::target), Some(hard));
        assert_eq!(session.target(second, start), Some(hard));
        assert_eq!(session.target(first, start + GRACE), Some(easy));
        assert!(session.suggest(&policy, suggestion("2").expect("suggestion")));
        let now = start + GRACE;
        session.poll(&policy, now, GRACE, Some(third));
        assert_eq!(session.target(first, now), Some(easy));
        assert_eq!(session.target(second, now), Some(medium));
        assert_eq!(session.target(second, now + GRACE), Some(hard));
        assert_eq!(session.target(third, now + GRACE), Some(medium));
        session.poll(&policy, now + GRACE, GRACE, Some(fourth));
        assert_eq!(session.target(first, now + GRACE), None);
        assert_eq!(session.target(second, now + GRACE), Some(hard));
    }

    // POOL-05
    #[test]
    fn jobless_poll_defers_automatic_retarget_and_grace_until_the_next_job() {
        let policy = DifficultyPolicy::new("8", "1", "32").expect("policy");
        let mut session = VarDiff::new(&policy, 3);
        let [old, new] = [1, 2].map(JobId::new);
        let [issued, easier] =
            [8, 4].map(|d| ShareTarget::from_pool_difficulty(d).expect("target"));
        let start = Instant::now();
        let boundary = start + Duration::from_secs(60);
        let next = boundary + GRACE + Duration::from_secs(1);
        let expires = next + GRACE;
        let last_in_grace = expires.checked_sub(Duration::from_nanos(1)).expect("grace");

        let first = session.poll(&policy, start, GRACE, Some(old));
        assert_eq!(first.map(Difficulty::target), Some(issued));
        assert!(session.poll(&policy, boundary, GRACE, None).is_none());
        assert_eq!(session.target(old, boundary), Some(issued));

        let change = session.poll(&policy, next, GRACE, Some(new));
        assert_eq!(change.map(Difficulty::target), Some(easier));
        assert_eq!(session.target(old, next), Some(easier));
        assert_eq!(session.target(old, last_in_grace), Some(easier));
        assert_eq!(session.target(old, expires), Some(issued));
        assert_eq!(session.target(new, expires), Some(easier));
    }

    // POOL-05
    #[test]
    fn lower_difficulty_grants_grace_to_all_in_flight_jobs_without_repricing_them() {
        let policy = DifficultyPolicy::new("8", "1", "32").expect("policy");
        let mut session = VarDiff::new(&policy, 3);
        let [first, second, third] = [1, 2, 3].map(JobId::new);
        let start = Instant::now();
        session.poll(&policy, start, GRACE, Some(first));
        assert!(session.suggest(&policy, suggestion("16").expect("hint")));
        session.poll(&policy, start, GRACE, Some(second));
        let now = start + GRACE;
        assert!(session.suggest(&policy, suggestion("4").expect("hint")));
        session.poll(&policy, now, GRACE, Some(third));
        for (job, issued) in [(first, 8), (second, 16), (third, 4)] {
            assert_eq!(
                session.target(job, now),
                ShareTarget::from_pool_difficulty(4).ok()
            );
            assert_eq!(
                session.target(job, now + GRACE),
                ShareTarget::from_pool_difficulty(issued).ok()
            );
        }
    }

    #[test]
    fn upper_limit_saturates_and_odd_halves_round_toward_the_issued_work() {
        let policy = DifficultyPolicy::adaptive("9000000000000000000").expect("policy");
        let mut session = VarDiff::new(&policy, 2);
        let start = Instant::now();
        session.poll(&policy, start, GRACE, Some(JobId::new(1)));
        for _ in 0..9 {
            session.accepted();
        }
        let later = start + Duration::from_secs(60);
        let raised = session.poll(&policy, later, GRACE, Some(JobId::new(2)));
        assert_eq!(raised.map(Difficulty::as_str), Some("9999999999999999999"));
        let policy = DifficultyPolicy::new("23.00000000000000001", "1", "100").expect("policy");
        let mut session = VarDiff::new(&policy, 2);
        session.poll(&policy, start, GRACE, Some(JobId::new(1)));
        let lowered = session.poll(&policy, later, GRACE, Some(JobId::new(2)));
        assert_eq!(
            lowered.map(Difficulty::as_str),
            Some("11.50000000000000001")
        );
    }
}
