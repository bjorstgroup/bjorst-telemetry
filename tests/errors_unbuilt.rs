//! Built without the `errors` feature, a DSN earns one warning and nothing
//! else. Its own test binary because `init` installs the process-wide
//! subscriber.
#![cfg(not(feature = "errors"))]

use std::sync::{Arc, Mutex};

use bjorst_telemetry::{init_with_errors, BoxedLayer, ErrorsConfig, LogFormat, TelemetryConfig};
use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;

/// Records every warning's message.
struct Warnings(Arc<Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> Layer<S> for Warnings {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct Message(String);
        impl Visit for Message {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        if *event.metadata().level() == tracing::Level::WARN {
            let mut message = Message(String::new());
            event.record(&mut message);
            self.0.lock().expect("warnings").push(message.0);
        }
    }
}

#[test]
fn a_dsn_without_the_feature_logs_one_warning_and_carries_on() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let probe: BoxedLayer = Warnings(Arc::clone(&seen)).boxed();
    let guard = init_with_errors(
        TelemetryConfig {
            service_name: "svc".into(),
            env_filter: "info".into(),
            log_format: LogFormat::Compact,
            otlp: None,
        },
        ErrorsConfig {
            dsn: Some("https://key@errors.example/1".into()),
            ..Default::default()
        },
        vec![probe],
    );
    tracing::info!("the service still logs");
    assert_eq!(
        seen.lock().expect("warnings").as_slice(),
        ["built without the `errors` feature; errors are not reported"]
    );
    drop(guard);
}
