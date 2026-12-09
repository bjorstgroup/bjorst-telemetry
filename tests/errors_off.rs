//! `init` with error reporting configured but no DSN. Its own test binary
//! because `init` installs the process-wide subscriber.
#![cfg(feature = "errors")]

use bjorst_telemetry::{init, ErrorsConfig, LogFormat, TelemetryConfig};

#[test]
fn without_a_dsn_init_starts_no_client() {
    let guard = init(TelemetryConfig {
        service_name: "svc".into(),
        env_filter: "info".into(),
        log_format: LogFormat::Compact,
        otlp: None,
        errors: Some(ErrorsConfig {
            dsn: Some(" ".into()),
            environment: "test".into(),
            ..Default::default()
        }),
    });
    tracing::error!("logged, not reported");
    assert!(sentry::Hub::current().client().is_none());
    assert!(sentry::Hub::main().client().is_none());
    drop(guard);
}
