//! Prometheus metrics plumbing for axum services (feature `metrics`).
//!
//! Metric names, labels and bucket bounds are part of the contract with
//! dashboards and alert rules; they are not options.
//!
//! | metric | labels | where |
//! |---|---|---|
//! | `http_request_duration_seconds` | `method`, `path`, `status` | [`track_http`] |
//! | `db_query_duration_seconds` | `operation` | [`SqlxMetricsLayer`] |
//! | `db_slow_queries_total` | `operation` | [`SqlxMetricsLayer`] |
//! | `cache_lookups_total` | `cache`, `result` | [`record_cache_hit`], [`record_cache_miss`] |
//! | `cache_miss_load_seconds` | `cache`, `outcome` | [`MissLoad`] |
//!
//! The caller installs the recorder (it owns the process-global) from
//! [`prometheus_builder`], then mounts [`metrics_route`].

mod cache;
mod http;
mod request_id;
mod sql;

pub use cache::{record_cache_hit, record_cache_miss, register_cache_metrics, MissLoad};
pub use http::{metrics_route, track_http, InvalidAllowEntry, MetricsAllowEntry};
pub use request_id::{drop_foreign_request_id, request_id_layers, REQUEST_ID_HEADER};
pub use sql::SqlxMetricsLayer;

use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};

/// Buckets for `http_request_duration_seconds`, in seconds: Prometheus's own,
/// with the 500 ms SLO inside the range.
const HTTP_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Buckets for `db_query_duration_seconds`: a decade below the HTTP set, up to
/// 5 s, past the 1 s at which sqlx calls a statement slow.
const DB_BUCKETS: &[f64] = &[
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

/// Buckets for `cache_miss_load_seconds`: dense from 100 us to 2.5 ms, around
/// the roughly one millisecond a shared cache's round trip would cost.
const CACHE_MISS_BUCKETS: &[f64] = &[
    0.0001, 0.00025, 0.0005, 0.00075, 0.001, 0.0015, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25,
    1.0,
];

/// The exporter with this crate's buckets set. Without them a histogram
/// renders as a summary and `histogram_quantile` over `_bucket` finds nothing.
/// Chain `set_buckets_for_metric` for a caller's own histograms, then
/// `install_recorder` or `build_recorder`.
pub fn prometheus_builder() -> PrometheusBuilder {
    PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Full("http_request_duration_seconds".to_owned()),
            HTTP_BUCKETS,
        )
        .expect("HTTP bucket bounds are a non-empty list")
        .set_buckets_for_metric(
            Matcher::Full("db_query_duration_seconds".to_owned()),
            DB_BUCKETS,
        )
        .expect("DB bucket bounds are a non-empty list")
        .set_buckets_for_metric(
            Matcher::Full("cache_miss_load_seconds".to_owned()),
            CACHE_MISS_BUCKETS,
        )
        .expect("cache miss bucket bounds are a non-empty list")
}
