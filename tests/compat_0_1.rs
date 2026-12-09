//! A 0.1.0 call site, verbatim: it must compile and run unchanged under every
//! feature set. Its own test binary because `init_with` installs the
//! process-wide subscriber.

use bjorst_telemetry::{init_with, LogFormat, TelemetryConfig};

#[test]
fn a_0_1_0_call_site_compiles_and_runs_unchanged() {
    let guard = init_with(
        TelemetryConfig {
            service_name: "svc".into(),
            env_filter: "info".into(),
            log_format: LogFormat::Json,
            otlp: None,
        },
        Vec::new(),
    );
    tracing::info!("still logs");
    drop(guard);
}
