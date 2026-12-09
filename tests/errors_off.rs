//! `init_with_errors` with a blank DSN. Its own test binary because `init`
//! installs the process-wide subscriber.
#![cfg(feature = "errors")]

use bjorst_telemetry::{init_with_errors, ErrorsConfig, LogFormat, TelemetryConfig};

#[test]
fn without_a_dsn_init_starts_no_client() {
    let guard = init_with_errors(
        TelemetryConfig {
            service_name: "svc".into(),
            env_filter: "info".into(),
            log_format: LogFormat::Compact,
            otlp: None,
        },
        ErrorsConfig {
            dsn: Some(" ".into()),
            environment: "test".into(),
            ..Default::default()
        },
        Vec::new(),
    );
    tracing::error!("logged, not reported");
    assert!(sentry::Hub::current().client().is_none());
    assert!(sentry::Hub::main().client().is_none());
    drop(guard);
}
