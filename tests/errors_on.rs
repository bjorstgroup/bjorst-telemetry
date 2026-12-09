//! `init` with a DSN, end to end through the real transport. The DSN points at
//! a closed port on loopback, so the send fails at once and nothing leaves the
//! machine. Its own test binary because `init` installs the process-wide
//! subscriber and the Sentry client.
#![cfg(feature = "errors")]

use std::time::{Duration, Instant};

use bjorst_telemetry::{init, ErrorsConfig, LogFormat, TelemetryConfig};

#[test]
fn with_a_dsn_init_reports_and_the_guard_flushes_within_its_bound() {
    let guard = init(TelemetryConfig {
        service_name: "svc".into(),
        env_filter: "info".into(),
        log_format: LogFormat::Compact,
        otlp: None,
        errors: Some(ErrorsConfig {
            dsn: Some("http://public@127.0.0.1:9/1".into()),
            environment: "test".into(),
            ..Default::default()
        }),
    });
    assert!(sentry::Hub::current().client().is_some());

    tracing::warn!("a breadcrumb");
    tracing::error!("reported");
    assert!(
        sentry::last_event_id().is_some(),
        "the error was not captured"
    );

    let started = Instant::now();
    drop(guard);
    assert!(started.elapsed() < Duration::from_secs(3));
}
