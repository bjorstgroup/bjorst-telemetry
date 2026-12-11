//! How long the database takes: `db_query_duration_seconds` and
//! `db_slow_queries_total`, read from the timing event sqlx already emits.
//!
//! | metric | labels | meaning |
//! |---|---|---|
//! | `db_query_duration_seconds` | `operation` | one observation per statement |
//! | `db_slow_queries_total` | `operation` | statements past sqlx's slow threshold (1 s) |
//!
//! A tracing layer, not a wrapper: sqlx's `QueryLogger` emits every statement
//! on target `sqlx::query` with an `elapsed_secs` field, so every query,
//! present and future, is covered without touching a call site.
//!
//! sqlx logs a normal statement at `DEBUG` and a slow one at `WARN`, and a
//! service runs at `info`, so this layer carries its own filter and must be
//! installed with [`crate::init_with`], which keeps the caller's `env_filter`
//! from gating it.
//!
//! `operation` is the statement's verb and nothing finer: sqlx's `summary` is
//! a distinct value per query, which would be about a thousand series. Any
//! verb not in [`OPERATIONS`] (`BEGIN`, `SET`, a `DO` block) folds into
//! `other`.

use ::metrics::{counter, histogram};
use tracing::{
    field::{Field, Visit},
    Event, Subscriber,
};
use tracing_subscriber::{filter::Targets, layer::Context, registry::LookupSpan, Layer};

/// The target sqlx publishes statement timings on.
const SQLX_QUERY_TARGET: &str = "sqlx::query";

/// The verbs kept as label values. Anything else — `BEGIN`, `COMMIT`, `SET`,
/// a `DO` block, the migrator's advisory locks — is folded into `other` rather
/// than allowed to invent a series, because the set of first words in a
/// codebase is not a set anybody has bounded.
const OPERATIONS: &[&str] = &["select", "insert", "update", "delete", "with"];

/// Records `db_query_duration_seconds` from the events sqlx already emits.
///
/// Install it through [`SqlxMetricsLayer::boxed_layer`], which attaches its
/// own filter; see the module documentation for why it cannot rely on the
/// process filter.
pub struct SqlxMetricsLayer;

impl SqlxMetricsLayer {
    /// The filter [`boxed_layer`](Self::boxed_layer) installs it with: `sqlx::query` at `DEBUG`,
    /// and nothing else.
    ///
    /// `DEBUG` rather than `TRACE` deliberately. It is the most verbose level
    /// sqlx uses for a statement (a slow one is `WARN`, which is *less*
    /// verbose and admitted by the same directive), and every level enabled
    /// beyond what is needed raises the global max-level hint for the whole
    /// process.
    #[must_use]
    pub(crate) fn filter() -> Targets {
        Targets::new().with_target(SQLX_QUERY_TARGET, tracing::Level::DEBUG)
    }

    /// The layer, filtered and boxed, ready for
    /// [`crate::init_with`].
    #[must_use]
    pub fn boxed_layer() -> crate::BoxedLayer {
        Box::new(Self.with_filter(Self::filter()))
    }
}

impl<S> Layer<S> for SqlxMetricsLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        // The filter should be the only thing that reaches here, but a layer
        // installed without one would otherwise record every event in the
        // process as a query. Cheap, and it makes the layer safe to attach
        // wrongly.
        if event.metadata().target() != SQLX_QUERY_TARGET {
            return;
        }

        let mut visitor = QueryEvent::default();
        event.record(&mut visitor);

        // No `elapsed_secs` means this is not the statement event — sqlx has
        // never emitted another on this target, but a future version might, and
        // recording a zero for it would drag the histogram down.
        let Some(seconds) = visitor.elapsed_secs else {
            return;
        };

        let operation = visitor.operation();
        histogram!("db_query_duration_seconds", "operation" => operation).record(seconds);

        // `slow_threshold` is present only on the event sqlx logs when a
        // statement passed `slow_statements_duration`. Counted separately from
        // the histogram's top bucket because the threshold is configuration and
        // the bucket bounds are not: they answer "how slow" and this answers
        // "how often did sqlx itself think this was worth a warning".
        if visitor.slow {
            counter!("db_slow_queries_total", "operation" => operation).increment(1);
        }
    }
}

/// Pulls the two fields worth having off a `sqlx::query` event.
#[derive(Default)]
struct QueryEvent {
    elapsed_secs: Option<f64>,
    summary: Option<String>,
    slow: bool,
}

impl QueryEvent {
    /// The statement's verb, lowercased, or `other`.
    ///
    /// sqlx's `summary` is the first four words of the SQL, so the verb is the
    /// first token of it. A statement whose verb is not one this API issues in
    /// volume is folded rather than labelled — see the module note on
    /// cardinality.
    fn operation(&self) -> &'static str {
        let Some(summary) = &self.summary else {
            return "other";
        };
        let first = summary
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();

        OPERATIONS
            .iter()
            .find(|known| **known == first)
            .copied()
            .unwrap_or("other")
    }
}

impl Visit for QueryEvent {
    fn record_f64(&mut self, field: &Field, value: f64) {
        if field.name() == "elapsed_secs" {
            self.elapsed_secs = Some(value);
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "summary" {
            self.summary = Some(value.to_owned());
        }
    }

    /// `summary` arrives as a `str` and `slow_threshold` as a `Debug` value, so
    /// both shapes have to be handled — a visitor that implements only
    /// `record_str` sees the summary but never learns the statement was slow.
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "summary" => self.summary = Some(format!("{value:?}")),
            "slow_threshold" => self.slow = true,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt as _;

    /// Emits `body` under a subscriber carrying this layer and a local
    /// recorder, and returns the rendered exposition.
    ///
    /// Local rather than global on both counts: `metrics::set_global_recorder`
    /// and `tracing`'s global subscriber may each be set once per process, and
    /// these tests run in the same one as every other.
    fn render_with_layer(body: impl FnOnce()) -> String {
        let recorder = crate::metrics::prometheus_builder().build_recorder();
        let handle = recorder.handle();
        let subscriber = tracing_subscriber::registry()
            .with(SqlxMetricsLayer.with_filter(SqlxMetricsLayer::filter()));

        ::metrics::with_local_recorder(&recorder, || {
            tracing::subscriber::with_default(subscriber, body);
        });

        handle.render()
    }

    #[test]
    fn a_statement_event_becomes_a_histogram_observation() {
        let rendered = render_with_layer(|| {
            tracing::debug!(
                target: "sqlx::query",
                summary = "SELECT id FROM students",
                elapsed_secs = 0.003_f64,
                "done"
            );
        });

        assert!(
            rendered.contains(r#"db_query_duration_seconds_count{operation="select"} 1"#),
            "expected one select observation, got:\n{rendered}"
        );
        // The bucket series is the whole point — see `prometheus_builder`.
        assert!(
            rendered
                .contains(r#"db_query_duration_seconds_bucket{operation="select",le="0.005"} 1"#),
            "expected a bucket series, got:\n{rendered}"
        );
    }

    #[test]
    fn a_slow_statement_is_also_counted() {
        let rendered = render_with_layer(|| {
            tracing::warn!(
                target: "sqlx::query",
                summary = "UPDATE invoices SET status",
                elapsed_secs = 2.5_f64,
                slow_threshold = ?std::time::Duration::from_secs(1),
                "slow statement: execution time exceeded alert threshold"
            );
        });

        assert!(
            rendered.contains(r#"db_slow_queries_total{operation="update"} 1"#),
            "expected a slow counter, got:\n{rendered}"
        );
    }

    /// The normal statement event carries no `slow_threshold`, and must not be
    /// counted as slow — otherwise the counter equals the query rate and the
    /// alert it feeds fires permanently.
    #[test]
    fn a_normal_statement_is_not_counted_as_slow() {
        let rendered = render_with_layer(|| {
            tracing::debug!(
                target: "sqlx::query",
                summary = "SELECT 1",
                elapsed_secs = 0.001_f64,
                "done"
            );
        });

        assert!(
            !rendered.contains("db_slow_queries_total"),
            "a normal statement produced a slow count:\n{rendered}"
        );
    }

    #[test]
    fn an_unrecognised_verb_folds_into_other() {
        let rendered = render_with_layer(|| {
            tracing::debug!(
                target: "sqlx::query",
                summary = "BEGIN",
                elapsed_secs = 0.000_1_f64,
                "done"
            );
        });

        assert!(
            rendered.contains(r#"db_query_duration_seconds_count{operation="other"} 1"#),
            "expected BEGIN to fold into `other`, got:\n{rendered}"
        );
    }

    /// The filter alone admits sqlx's statement events at `DEBUG` and `WARN`
    /// and nothing else; the in-layer target check below is the second guard.
    #[test]
    fn the_filter_admits_only_sqlx_query_at_debug() {
        use tracing::Level;
        let filter = SqlxMetricsLayer::filter();
        let enabled = |target: &str, level: Level| filter.would_enable(target, &level);
        assert!(enabled("sqlx::query", Level::DEBUG));
        assert!(enabled("sqlx::query", Level::WARN));
        assert!(!enabled("sqlx::query", Level::TRACE));
        assert!(!enabled("hyper::client", Level::DEBUG));
    }

    /// With no filter at all, a layer attached wrongly still records nothing
    /// for another target: the in-layer check.
    #[test]
    fn an_unfiltered_layer_ignores_other_targets() {
        let recorder = crate::metrics::prometheus_builder().build_recorder();
        let handle = recorder.handle();
        let subscriber = tracing_subscriber::registry().with(SqlxMetricsLayer);
        ::metrics::with_local_recorder(&recorder, || {
            tracing::subscriber::with_default(subscriber, || {
                tracing::debug!(target: "hyper::client", elapsed_secs = 9.0_f64, "connected");
            });
        });
        assert!(!handle.render().contains("db_query_duration_seconds"));
    }

    /// An event on another target must not be measured. The filter should stop
    /// it, and the target check inside `on_event` is the second line.
    #[test]
    fn events_from_elsewhere_are_ignored() {
        let rendered = render_with_layer(|| {
            tracing::debug!(target: "hyper::client", elapsed_secs = 9.0_f64, "connected");
        });

        assert!(
            !rendered.contains("db_query_duration_seconds"),
            "a non-sqlx event was recorded as a query:\n{rendered}"
        );
    }

    /// Without `elapsed_secs` there is nothing to record, and a zero would be a
    /// lie in the fastest bucket.
    #[test]
    fn an_event_without_a_duration_records_nothing() {
        let rendered = render_with_layer(|| {
            tracing::debug!(target: "sqlx::query", summary = "SELECT 1", "no timing here");
        });

        assert!(
            !rendered.contains("db_query_duration_seconds"),
            "an untimed event was recorded:\n{rendered}"
        );
    }

    #[test]
    fn db_buckets_are_the_documented_list() {
        let rendered = render_with_layer(|| {
            tracing::debug!(target: "sqlx::query", summary = "SELECT 1", elapsed_secs = 0.001_f64, "done");
        });
        let bounds: Vec<&str> = rendered
            .lines()
            .filter(|l| l.starts_with("db_query_duration_seconds_bucket"))
            .filter_map(|l| l.split(r#"le=""#).nth(1)?.split('"').next())
            .collect();
        assert_eq!(
            bounds,
            [
                "0.0005", "0.001", "0.0025", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25",
                "0.5", "1", "2.5", "5", "+Inf"
            ]
        );
    }
}
