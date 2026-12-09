//! `init_with_errors` with a DSN, end to end through the real transport. The
//! DSN points at a closed port on loopback, so the send fails at once and
//! nothing leaves the machine. Its own test binary because `init` installs the
//! process-wide subscriber and the Sentry client.
#![cfg(feature = "errors")]

use std::time::{Duration, Instant};

use bjorst_telemetry::{init_with_errors, ErrorsConfig, LogFormat, TelemetryConfig};

fn config() -> TelemetryConfig {
    TelemetryConfig {
        service_name: "svc".into(),
        env_filter: "info".into(),
        log_format: LogFormat::Compact,
        otlp: None,
    }
}

fn errors(dsn: &str) -> ErrorsConfig {
    ErrorsConfig {
        dsn: Some(dsn.into()),
        environment: "test".into(),
        ..Default::default()
    }
}

#[test]
fn with_a_dsn_init_reports_and_the_guard_flushes_within_its_bound() {
    let guard = init_with_errors(config(), errors("http://public@127.0.0.1:9/1"), Vec::new());
    assert!(sentry::Hub::current().client().is_some());

    tracing::error!("reported");
    assert!(
        sentry::last_event_id().is_some(),
        "the error was not captured"
    );

    // Item 8: a second init panics, and must not first bind a new client.
    let first = sentry::Hub::current().client().expect("client");
    let second = std::panic::catch_unwind(|| {
        init_with_errors(config(), errors("http://other@127.0.0.1:9/2"), Vec::new())
    });
    assert!(second.is_err(), "a second init did not panic");
    let bound = sentry::Hub::current().client().expect("client");
    assert!(
        std::sync::Arc::ptr_eq(&first, &bound),
        "the second init bound a new client"
    );

    let started = Instant::now();
    drop(guard);
    assert!(started.elapsed() < Duration::from_secs(3));
}
