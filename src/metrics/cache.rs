//! What caches report about themselves.
//!
//! | metric | labels | meaning |
//! |---|---|---|
//! | `cache_lookups_total` | `cache`, `result` | one per lookup, hit or miss |
//! | `cache_miss_load_seconds` | `cache`, `outcome` | what a miss cost to fill |
//!
//! The ratio has to be per cache: one global number averages a cache doing its
//! job with one that never hits. The entry gauge (`cache_entries`) is the
//! caller's, because only the caller can read its caches' sizes.
//!
//! A miss is never counted without its fill being timed: [`record_cache_miss`]
//! returns a running clock, [`MissLoad`], that records when dropped, so a fill
//! that leaves early through `?` is measured too. The outcome is a label, not
//! a filter: a fill that stored nothing can never become a hit, so it is never
//! a saving.
//!
//! `cache` is a `&'static str` the caller keeps as constants, so the label
//! matches between the increment, [`register_cache_metrics`] and its dashboard.

use std::time::Instant;

/// The label value on a fill that produced a value the cache now holds.
const OUTCOME_STORED: &str = "stored";
/// The label value on a fill that produced nothing to hold.
const OUTCOME_FAILED: &str = "failed";

/// Records one lookup against `cache`, hit or miss.
///
/// Private, and the two doors below are what call sites use. The reason is the
/// miss half: a `bool` parameter is an invitation to count a miss without
/// timing its fill. [`record_cache_miss`] hands back a
/// running clock the caller has to do something with; there is no way to spell
/// "a miss happened" that does not also start measuring what it cost.
fn record_cache_lookup(cache: &'static str, hit: bool) {
    ::metrics::counter!(
        "cache_lookups_total",
        "cache" => cache,
        "result" => if hit { "hit" } else { "miss" },
    )
    .increment(1);
}

/// Records a hit against `cache`.
///
/// Called at the lookup itself, not on the paths that follow it: a miss
/// counted only in the branch that goes on to build a value leaves a lookup
/// that is neither hit nor miss, and the ratio is wrong in the direction that
/// flatters it.
pub fn record_cache_hit(cache: &'static str) {
    record_cache_lookup(cache, true);
}

/// Records a miss against `cache` and starts the clock on its fill.
///
/// The returned [`MissLoad`] records `cache_miss_load_seconds` when it is
/// dropped, so the measurement covers every way out of the fill — including the
/// `?` that leaves early, which is the case a hand-written `elapsed()` at the
/// bottom of the happy path silently omits.
pub fn record_cache_miss(cache: &'static str) -> MissLoad {
    record_cache_lookup(cache, false);
    MissLoad {
        cache,
        start: Instant::now(),
        outcome: OUTCOME_FAILED,
    }
}

/// The clock on the work a miss has just committed its caller to.
///
/// # Why it records on drop
///
/// The fill is the thing being measured and the fill can fail: a query errors,
/// a provider refuses a token, a payload will not serialise. Every one of those
/// leaves through a `?` or an early `return`, and every one of them cost the
/// caller the time it took to find out. A timer read at the end of the success
/// path measures only the fills that worked, a flattering half.
///
/// # Why the outcome is a label and not a filter
///
/// A fill that stored nothing never becomes a hit, so it can never be a saving
/// — folding it into one number would inflate what the cache is worth by the
/// cost of every rejected token. The saving is computed from
/// `outcome="stored"`; `outcome="failed"` is kept beside it because a cache
/// whose misses mostly fail is not a cache with a poor hit rate, it is a door
/// being knocked on by people who do not have an account, and the two want
/// opposite responses.
#[must_use = "hold this across the fill: dropped immediately, it records a zero, \
              which reads as a cache with nothing to save"]
pub struct MissLoad {
    cache: &'static str,
    start: Instant,
    outcome: &'static str,
}

impl MissLoad {
    /// The fill produced a value and the cache is now holding it.
    ///
    /// Consumes the timer, which records at the end of this call. Anything that
    /// does not reach here — an error, an early return, a panic — records as
    /// `failed` instead, because that is what happened.
    pub fn stored(mut self) {
        self.outcome = OUTCOME_STORED;
    }
}

impl Drop for MissLoad {
    fn drop(&mut self) {
        ::metrics::histogram!(
            "cache_miss_load_seconds",
            "cache" => self.cache,
            "outcome" => self.outcome,
        )
        .record(self.start.elapsed().as_secs_f64());
    }
}

/// Publishes every cache series at zero, for every cache and every label value.
///
/// Call once, immediately after installing the recorder. `increment(0)` creates
/// the series without changing it; a counter that has never been touched is
/// *absent* from `/metrics`, and `rate()` over an absent series returns no data
/// rather than zero — so a cache with no traffic yet and a cache whose
/// instrumentation was never wired render as the same empty panel.
///
/// The histogram is registered the same way: a tool that reads a run as the
/// *difference* between two scrapes cannot report on a series that appears
/// only in the second. Registering every series (two results and two outcomes
/// per cache) means the first scrape names every cache.
pub fn register_cache_metrics(names: &[&'static str]) {
    for name in names {
        for hit in [true, false] {
            ::metrics::counter!(
                "cache_lookups_total",
                "cache" => *name,
                "result" => if hit { "hit" } else { "miss" },
            )
            .increment(0);
        }
        for outcome in [OUTCOME_STORED, OUTCOME_FAILED] {
            // Obtaining the handle is what creates the series. There is no
            // `record(0)` that would do it without also claiming a fill took no
            // time — a zero in the bottom bucket is an observation, and this
            // must not add one.
            let _ = ::metrics::histogram!(
                "cache_miss_load_seconds",
                "cache" => *name,
                "outcome" => outcome,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(body: impl FnOnce()) -> String {
        let recorder = crate::metrics::prometheus_builder().build_recorder();
        let handle = recorder.handle();
        ::metrics::with_local_recorder(&recorder, body);
        handle.render()
    }

    #[test]
    fn a_hit_and_a_timed_miss_are_counted_by_cache() {
        let rendered = render(|| {
            record_cache_hit("a");
            record_cache_miss("a").stored();
            drop(record_cache_miss("b"));
        });
        for line in [
            r#"cache_lookups_total{cache="a",result="hit"} 1"#,
            r#"cache_lookups_total{cache="a",result="miss"} 1"#,
            r#"cache_miss_load_seconds_count{cache="a",outcome="stored"} 1"#,
            r#"cache_miss_load_seconds_count{cache="b",outcome="failed"} 1"#,
        ] {
            assert!(rendered.contains(line), "missing {line}:\n{rendered}");
        }
    }

    #[test]
    fn registration_publishes_every_series_at_zero() {
        let rendered = render(|| register_cache_metrics(&["a", "b"]));
        for cache in ["a", "b"] {
            for result in ["hit", "miss"] {
                let line = format!(r#"cache_lookups_total{{cache="{cache}",result="{result}"}} 0"#);
                assert!(rendered.contains(&line), "missing {line}:\n{rendered}");
            }
            for outcome in ["stored", "failed"] {
                let line = format!(
                    r#"cache_miss_load_seconds_count{{cache="{cache}",outcome="{outcome}"}} 0"#
                );
                assert!(rendered.contains(&line), "missing {line}:\n{rendered}");
            }
        }
    }

    #[test]
    fn miss_load_buckets_are_the_documented_list() {
        let rendered = render(|| record_cache_miss("a").stored());
        let bounds: Vec<&str> = rendered
            .lines()
            .filter(|l| l.starts_with("cache_miss_load_seconds_bucket"))
            .filter_map(|l| l.split(r#"le=""#).nth(1)?.split('"').next())
            .collect();
        assert_eq!(
            bounds,
            [
                "0.0001", "0.00025", "0.0005", "0.00075", "0.001", "0.0015", "0.0025", "0.005",
                "0.01", "0.025", "0.05", "0.1", "0.25", "1", "+Inf"
            ]
        );
    }
}
