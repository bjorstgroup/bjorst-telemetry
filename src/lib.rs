//! Tracing + OpenTelemetry bootstrap shared across Bjorst axum services.
//!
//! A single [`init`] call wires a `tracing_subscriber` registry with:
//! - an `EnvFilter` (from a caller-supplied directive string),
//! - a stdout fmt layer ([`LogFormat`] — JSON, compact, or the default) that
//!   runs [`scrub`] over the message and every event and span field value,
//! - and, when [`TelemetryConfig::otlp`] is set, a batched OTLP span exporter.
//!
//! [`init_with`] takes additional layers, each carrying its own filter. See its
//! documentation for why the caller's `env_filter` cannot be allowed to reach
//! them.
//!
//! With the `metrics` feature, [`metrics`] holds the Prometheus plumbing an
//! axum service shares: request id, HTTP and SQL timing, the `/metrics` route
//! and cache counters.
//!
//! [`init_with_errors`] also starts error reporting to a Sentry-protocol host
//! when built with the `errors` feature, every event and breadcrumb scrubbed
//! of personal data first. [`scrub`], [`request_span`] and
//! [`with_request_scope`] need no feature.
//!
//! The crate is intentionally backend-agnostic. Axiom is just an OTLP endpoint
//! plus two headers, so callers that target Axiom pass the endpoint and headers
//! in [`OtlpConfig`]; no vendor logic lives here.
//!
//! ```no_run
//! use bjorst_telemetry::{init, LogFormat, OtlpConfig, TelemetryConfig};
//!
//! # async fn run() {
//! let _guard = init(TelemetryConfig {
//!     service_name: "my-api".into(),
//!     env_filter: "info,sqlx=warn".into(),
//!     log_format: LogFormat::Json,
//!     otlp: Some(OtlpConfig {
//!         endpoint: "https://api.axiom.co/v1/traces".into(),
//!         headers: vec![
//!             ("Authorization".into(), "Bearer xxx".into()),
//!             ("X-Axiom-Dataset".into(), "my-dataset".into()),
//!         ],
//!     }),
//! });
//! // ... run the server; `_guard` flushes spans on drop.
//! # }
//! ```

#[cfg(feature = "errors")]
mod errors;
#[cfg(feature = "metrics")]
pub mod metrics;
mod request;
mod scrub;
mod stdout;

pub use request::{request_span, with_request_scope};
pub use scrub::scrub;

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::{trace::SdkTracerProvider, Resource};
use tracing_subscriber::{
    fmt::{self, MakeWriter},
    layer::SubscriberExt,
    registry::LookupSpan,
    util::SubscriberInitExt,
    EnvFilter, Layer, Registry,
};

/// An extra layer for [`init_with`], erased so callers can pass a heterogeneous
/// list. Produce one with `my_layer.with_filter(…).boxed()`.
///
/// It is typed against [`Registry`] rather than the composed subscriber because
/// extra layers are installed directly onto the registry, beneath the fmt and
/// OTLP layers — see [`init_with`].
pub type BoxedLayer = Box<dyn Layer<Registry> + Send + Sync>;

/// Stdout log rendering for the fmt layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// Structured JSON, one object per line. Best for production log shippers.
    Json,
    /// Compact human-readable single line, target field omitted. Best for dev.
    Compact,
    /// The `tracing_subscriber` default full format.
    Default,
}

/// OTLP exporter target. `headers` is applied verbatim — supply auth headers
/// (e.g. Axiom `Authorization` + `X-Axiom-Dataset`) here, or leave it empty for
/// an unauthenticated collector.
#[derive(Debug, Clone)]
pub struct OtlpConfig {
    /// Full traces endpoint, e.g. `https://api.axiom.co/v1/traces` or
    /// `http://localhost:4318/v1/traces`.
    pub endpoint: String,
    /// Header pairs sent with every export request. May be empty.
    pub headers: Vec<(String, String)>,
}

/// Everything [`init`] needs. The caller resolves all env/vendor specifics and
/// passes plain values in.
#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    /// `service.name` resource attribute and tracer name.
    pub service_name: String,
    /// `EnvFilter` directive string, e.g. `"info,sqlx=warn,h2=warn"`. Falls back
    /// to `"info"` if it fails to parse.
    pub env_filter: String,
    /// Stdout rendering.
    pub log_format: LogFormat,
    /// When `Some`, spans are also exported over OTLP. When `None`, only the
    /// stdout layer is installed.
    pub otlp: Option<OtlpConfig>,
}

/// Error reporting for [`init_with_errors`]. A plain value, defined with or
/// without the `errors` feature, so a service builds it the same way either
/// way. Read `dsn` from `SENTRY_DSN` and `environment` from
/// `SENTRY_ENVIRONMENT` in the service.
#[derive(Clone)]
pub struct ErrorsConfig {
    /// `https://<key>@<host>/<project>`. `None` or blank: nothing is started,
    /// nothing is sent, and no panic hook is installed.
    pub dsn: Option<String>,
    /// Sent with every event. Blank: the SDK's own default (`SENTRY_ENVIRONMENT`,
    /// else `production`/`development` by build profile).
    pub environment: String,
    /// Sent with every event. `None`: `SENTRY_RELEASE`, if set.
    pub release: Option<String>,
    /// Fraction of events kept, clamped to `0.0..=1.0`. Default `1.0`.
    pub sample_rate: f32,
    /// Events past this many in one wall-clock minute are dropped until the
    /// minute rolls over. Panics have a cap of their own, the same number,
    /// counted apart. Counted before sampling. Breadcrumbs are not counted.
    /// Default 60; 0 sends nothing.
    pub max_events_per_minute: u32,
    /// Field keys, besides the defaults, whose values may appear in a report.
    ///
    /// A field logged with `error!`/`warn!`, an `extra`, a tag or a context
    /// value is sent only when it is a scalar under an allowed key: otherwise
    /// it becomes `[filtered]`. Strings are scrubbed; numbers must be under ten
    /// digits; objects and arrays are always filtered; booleans are kept under
    /// any key. Under the id keys (`request_id`, `tenant_id`, `user_id`,
    /// `job_id`, `trace_id`, `span_id`) a long hex id is kept, not read as a
    /// token. The defaults: `request_id, trace_id, span_id, tenant_id, user_id, method,
    /// path, route, status, status_code, code, kind, error_kind, queue, job,
    /// job_id, attempt, attempts, count, duration_ms, elapsed_ms, latency_ms,
    /// target, module, module_path, file, line, version, release,
    /// environment`. A key naming a credential, a session or an IP address
    /// stays filtered even when listed here.
    pub allowed_fields: Vec<String>,
}

impl Default for ErrorsConfig {
    fn default() -> Self {
        Self {
            dsn: None,
            environment: String::new(),
            release: None,
            sample_rate: 1.0,
            max_events_per_minute: 60,
            allowed_fields: Vec::new(),
        }
    }
}

/// The DSN carries the project key, so `Debug` says only whether one is set.
impl std::fmt::Debug for ErrorsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ErrorsConfig")
            .field("dsn", &self.dsn.as_ref().map(|_| "[set]"))
            .field("environment", &self.environment)
            .field("release", &self.release)
            .field("sample_rate", &self.sample_rate)
            .field("max_events_per_minute", &self.max_events_per_minute)
            .field("allowed_fields", &self.allowed_fields)
            .finish()
    }
}

impl ErrorsConfig {
    /// The DSN, unless absent or blank.
    fn dsn(&self) -> Option<&str> {
        self.dsn.as_deref().map(str::trim).filter(|d| !d.is_empty())
    }
}

/// Flushes the OTLP exporter on drop so the final span batch is not lost when
/// the process exits, and, when error reporting started, waits up to two
/// seconds for queued events to send. Holding it for the lifetime of the
/// program is enough; with neither configured the drop is a no-op.
#[must_use = "dropping the guard immediately shuts telemetry down"]
pub struct TelemetryGuard {
    provider: Option<SdkTracerProvider>,
    #[cfg(feature = "errors")]
    client: Option<sentry::ClientInitGuard>,
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        // Closes the client, bounded by its 2-second shutdown timeout.
        #[cfg(feature = "errors")]
        drop(self.client.take());
        // Since opentelemetry 0.28 the provider is shut down by its owner, not
        // through the global: this flushes the last batch and stops the
        // exporter's thread.
        if let Some(provider) = self.provider.take() {
            if let Err(err) = provider.shutdown() {
                eprintln!("telemetry shutdown: {err}");
            }
        }
    }
}

/// Parse `directive`, falling back to a bare `info` filter when it is invalid.
fn resolve_filter(directive: &str) -> EnvFilter {
    EnvFilter::try_new(directive).unwrap_or_else(|_| EnvFilter::new("info"))
}

/// The registry, the `extra` layers, and the filtered stdout layer — everything
/// [`init_with`] composes before the optional OTLP layer goes on top.
///
/// Separated out so it can be exercised under
/// [`tracing::subscriber::with_default`]. `init` installs a **global**
/// subscriber, which a process may do exactly once, so a test that called it
/// could never be joined by a second one; the interesting behaviour — which
/// layer sees which event — is all here.
///
/// The return type spells out `LookupSpan` because per-layer filtering needs
/// it: `Layer::with_filter` on the OTLP layer requires the subscriber beneath
/// to be one whose spans can be looked up, and an opaque `impl Subscriber`
/// loses that.
fn stdout_subscriber(
    cfg: &TelemetryConfig,
    extra: Vec<BoxedLayer>,
) -> impl tracing::Subscriber + for<'a> LookupSpan<'a> + Send + Sync {
    stdout_subscriber_to(cfg, extra, std::io::stdout)
}

/// [`stdout_subscriber`], writing to `writer`: a test reads back the lines.
fn stdout_subscriber_to<W>(
    cfg: &TelemetryConfig,
    extra: Vec<BoxedLayer>,
    writer: W,
) -> impl tracing::Subscriber + for<'a> LookupSpan<'a> + Send + Sync
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    // Every message and field value, on events and spans, is scrubbed as it
    // is recorded (`stdout.rs`), whatever the format: stdout is shipped on.
    let fmt_layer = match cfg.log_format {
        LogFormat::Json => fmt::layer()
            .fmt_fields(stdout::ScrubbedJsonFields)
            .event_format(stdout::ScrubbedJson)
            .with_writer(writer)
            .boxed(),
        LogFormat::Compact => fmt::layer()
            .compact()
            .with_target(false)
            .fmt_fields(stdout::ScrubbedFields)
            .with_writer(writer)
            .boxed(),
        LogFormat::Default => fmt::layer()
            .fmt_fields(stdout::ScrubbedFields)
            .with_writer(writer)
            .boxed(),
    }
    .with_filter(resolve_filter(&cfg.env_filter));

    // `extra` goes on first because a `BoxedLayer` is typed against `Registry`:
    // once fmt is layered on, the subscriber type is `Layered<_, Registry>` and
    // no `Layer<Registry>` fits it. Order carries no filtering meaning here —
    // every layer now decides for itself.
    //
    // An empty `Vec` of layers answers `Interest::never()` for every callsite, and the fmt
    // layer's per-layer filter does not override that: with no extra layer, nothing was logged.
    // `None` adds no layer at all.
    let extra = (!extra.is_empty()).then_some(extra);
    tracing_subscriber::registry().with(extra).with(fmt_layer)
}

/// Install the global subscriber per `cfg` and return a flush guard.
///
/// Must be called once, early. The OTLP batch exporter runs on a thread of its
/// own (opentelemetry 0.28+), with a blocking HTTP client, so no async runtime
/// is required. Panics if a global subscriber is already set —
/// matching fail-fast startup expectations of a binary's `main`.
pub fn init(cfg: TelemetryConfig) -> TelemetryGuard {
    init_with(cfg, Vec::new())
}

/// [`init`], plus `extra` layers that the caller's `env_filter` does not reach.
///
/// # Why the filter must not reach them
///
/// `env_filter` is what an operator sets `LOG_LEVEL` to, and it exists to
/// decide **what gets printed**. Installed the obvious way — as a layer on the
/// registry — it is not a printing decision at all: `Layered::enabled` is the
/// conjunction of every layer's, so a directive of `info` discards the event
/// for the whole subscriber and any layer added afterwards receives nothing.
///
/// That is fatal for a layer whose job is to *measure* rather than to print.
/// `sqlx` emits one event per statement carrying its own `elapsed_secs`, at
/// `DEBUG` — the level nobody runs a production API at — so a metrics layer
/// reading those events under a global `info` filter records zero for ever, and
/// looks exactly like a database that is never queried.
///
/// So the filter is applied **per layer**, to fmt and OTLP only, and `extra`
/// layers carry their own. Install them with their filter already attached:
///
/// ```no_run
/// # use tracing_subscriber::{filter::Targets, Layer};
/// # use tracing::level_filters::LevelFilter;
/// # fn make() -> bjorst_telemetry::BoxedLayer {
/// # let my_layer = tracing_subscriber::fmt::layer();
/// my_layer
///     .with_filter(Targets::new().with_target("sqlx::query", LevelFilter::DEBUG))
///     .boxed()
/// # }
/// ```
///
/// An unfiltered extra layer sees **every** event in the process, which is
/// rarely what is wanted and raises the global max-level hint to `TRACE`.
///
/// Existing `init` callers are unaffected: with no extra layers, a per-layer
/// filter on fmt (and on OTLP) admits and discards exactly what the global one
/// did.
pub fn init_with(cfg: TelemetryConfig, extra: Vec<BoxedLayer>) -> TelemetryGuard {
    init_with_errors(cfg, ErrorsConfig::default(), extra)
}

/// [`init_with`], plus error reporting per `errors`.
///
/// Built with the `errors` feature and given a DSN, it starts a Sentry-protocol
/// client before the subscriber: panics are captured, `error!` becomes a
/// scrubbed event, `warn!` inside [`with_request_scope`] a breadcrumb. Without
/// a DSN it is exactly [`init_with`]. Built without the feature, a DSN only
/// earns one warning in the log.
///
/// Panics, like [`init`], if a global subscriber is already set — and does so
/// before starting a client, so a second call leaves the first one bound.
pub fn init_with_errors(
    cfg: TelemetryConfig,
    errors: ErrorsConfig,
    extra: Vec<BoxedLayer>,
) -> TelemetryGuard {
    // Started before the subscriber so the first event already has a client,
    // but never when the subscriber cannot be installed: `init` panics then.
    #[cfg(feature = "errors")]
    let (client, invalid_dsn) = if tracing::dispatcher::has_been_set() {
        (None, false)
    } else {
        match errors::start(&errors) {
            errors::Started::On(client) => (Some(client), false),
            errors::Started::Off => (None, false),
            errors::Started::InvalidDsn => (None, true),
        }
    };
    #[cfg(feature = "errors")]
    let reporting = client.is_some();
    let guard = |provider| {
        // Logged once a subscriber exists; the DSN itself holds a key.
        #[cfg(feature = "errors")]
        if invalid_dsn {
            tracing::error!("the error-reporting DSN does not parse; error reporting disabled");
        }
        #[cfg(not(feature = "errors"))]
        if errors.dsn().is_some() {
            tracing::warn!("built without the `errors` feature; errors are not reported");
        }
        TelemetryGuard {
            provider,
            #[cfg(feature = "errors")]
            client,
        }
    };

    let base = stdout_subscriber(&cfg, extra);
    #[cfg(feature = "errors")]
    let base = base
        .with(reporting.then(errors::breadcrumb_layer))
        .with(reporting.then(errors::error_layer));

    let Some(otlp) = cfg.otlp else {
        base.init();
        return guard(None);
    };

    let mut builder = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint(&otlp.endpoint);
    if !otlp.headers.is_empty() {
        let headers: std::collections::HashMap<String, String> = otlp.headers.into_iter().collect();
        builder = builder.with_headers(headers);
    }

    let exporter = match builder.build() {
        Ok(exporter) => exporter,
        Err(err) => {
            // Degrade to stdout-only rather than crashing the service if the
            // exporter cannot be constructed.
            base.init();
            tracing::error!(error = %err, "OTLP exporter build failed; span export disabled");
            return guard(None);
        }
    };

    let provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(
            Resource::builder()
                .with_service_name(cfg.service_name.clone())
                .build(),
        )
        .build();

    opentelemetry::global::set_tracer_provider(provider.clone());
    let tracer = provider.tracer(cfg.service_name.clone());
    let otel_layer = tracing_opentelemetry::layer()
        .with_tracer(tracer)
        // A second parse of the same directive: `EnvFilter` is not `Clone`, and
        // two layers cannot share one.
        .with_filter(resolve_filter(&cfg.env_filter));

    base.with(otel_layer).init();

    guard(Some(provider))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tracing::level_filters::LevelFilter;
    use tracing_subscriber::filter::Targets;

    /// Records the target of every event it is shown. Stands in for a metrics
    /// layer: the question is only ever whether the event arrives.
    struct Probe(Arc<Mutex<Vec<String>>>);

    impl<S: tracing::Subscriber> Layer<S> for Probe {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            self.0
                .lock()
                .expect("probe mutex")
                .push(event.metadata().target().to_owned());
        }
    }

    fn cfg_at(level: &str) -> TelemetryConfig {
        TelemetryConfig {
            service_name: "svc".into(),
            env_filter: level.into(),
            log_format: LogFormat::Compact,
            otlp: None,
        }
    }

    /// With no extra layer (no Sentry, no metrics), an `info` event must still reach the stdout
    /// layer. An empty layer list used to veto every callsite, so services logged nothing.
    #[test]
    fn with_no_extra_layer_info_events_are_enabled() {
        let enabled = tracing::subscriber::with_default(
            stdout_subscriber(&cfg_at("info"), Vec::new()),
            || tracing::enabled!(tracing::Level::INFO),
        );
        assert!(
            enabled,
            "an info event reaches the stdout layer with no extra layers"
        );
    }

    /// The whole reason `init_with` exists. `sqlx` reports every statement's
    /// duration at DEBUG; an API runs at `info`. Under the old composition —
    /// `EnvFilter` as a layer on the registry — this event reached nothing, and
    /// a metrics layer subscribed to it recorded zero for ever while looking
    /// perfectly healthy.
    #[test]
    fn an_extra_layer_sees_debug_events_the_env_filter_excludes() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let probe = Probe(Arc::clone(&seen))
            .with_filter(Targets::new().with_target("sqlx::query", LevelFilter::DEBUG))
            .boxed();

        tracing::subscriber::with_default(
            stdout_subscriber(&cfg_at("info"), vec![probe]),
            || tracing::debug!(target: "sqlx::query", elapsed_secs = 0.5, "select 1"),
        );

        assert_eq!(
            seen.lock().expect("probe mutex").as_slice(),
            ["sqlx::query"]
        );
    }

    /// The corollary: an extra layer is not handed the whole process. Its own
    /// filter is the only thing narrowing it, so a filter that names one target
    /// must exclude the rest — otherwise every `debug!` in every dependency
    /// would be recorded as a query.
    #[test]
    fn an_extra_layers_own_filter_still_narrows_it() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let probe = Probe(Arc::clone(&seen))
            .with_filter(Targets::new().with_target("sqlx::query", LevelFilter::DEBUG))
            .boxed();

        tracing::subscriber::with_default(stdout_subscriber(&cfg_at("info"), vec![probe]), || {
            tracing::debug!(target: "hyper::client", "connecting");
            tracing::error!(target: "some::other", "boom");
        });

        assert!(seen.lock().expect("probe mutex").is_empty());
    }

    /// The composition this change replaced, kept as a test so the reason is
    /// not just a comment: with `EnvFilter` as a layer on the registry, the
    /// identical probe under the identical directive receives nothing.
    ///
    /// Written the obvious way, `registry().with(filter).with(probe)` is what
    /// anyone would reach for — which is exactly why it is worth pinning.
    #[test]
    fn a_global_env_filter_layer_starves_the_extra_layer() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let probe = Probe(Arc::clone(&seen))
            .with_filter(Targets::new().with_target("sqlx::query", LevelFilter::DEBUG))
            .boxed();

        let old_composition = tracing_subscriber::registry()
            .with(resolve_filter("info"))
            .with(vec![probe]);

        tracing::subscriber::with_default(old_composition, || {
            tracing::debug!(target: "sqlx::query", elapsed_secs = 0.5, "select 1");
        });

        assert!(
            seen.lock().expect("probe mutex").is_empty(),
            "a global EnvFilter layer used to admit this event; the whole change is unnecessary"
        );
    }

    /// `init` is `init_with` with nothing extra, and must compose to the same
    /// thing it always did: no extra layer, so nothing outside the filter is
    /// observed at all.
    #[test]
    fn no_extra_layers_composes_as_before() {
        tracing::subscriber::with_default(stdout_subscriber(&cfg_at("info"), Vec::new()), || {
            tracing::debug!(target: "sqlx::query", "select 1");
        });
    }

    #[test]
    fn valid_directive_is_used() {
        // A parseable directive should not fall back. EnvFilter has no public
        // equality, so we assert via its Display round-trip containing levels.
        let f = resolve_filter("warn,sqlx=error");
        let rendered = format!("{f}");
        assert!(rendered.contains("sqlx"));
    }

    #[test]
    fn invalid_directive_falls_back_to_info() {
        // An unrecognised level on a target is a hard parse error, unlike a bare
        // unknown token (which EnvFilter accepts as a target name).
        let f = resolve_filter("app=definitely_not_a_level");
        let rendered = format!("{f}");
        assert_eq!(rendered, "info");
    }

    /// The OTLP path, as a service calls it: inside a Tokio runtime (`main` is
    /// `#[tokio::main]`). Since opentelemetry 0.28 the batch exporter owns a
    /// thread and a *blocking* HTTP client, and a blocking client built or
    /// dropped on a runtime thread panics — so this installs the real global
    /// subscriber with an exporter pointed at a closed port, emits a span, and
    /// drops the guard, which flushes (failing to connect) and shuts down.
    ///
    /// It is the only test here that installs the global subscriber, which a
    /// process may do once; the others use `with_default`.
    #[tokio::test(flavor = "multi_thread")]
    async fn otlp_initialises_and_shuts_down_inside_a_runtime() {
        let guard = init(TelemetryConfig {
            service_name: "svc".into(),
            env_filter: "info".into(),
            log_format: LogFormat::Compact,
            otlp: Some(OtlpConfig {
                endpoint: "http://127.0.0.1:9/v1/traces".into(),
                headers: vec![("X-Test".into(), "1".into())],
            }),
        });
        assert!(guard.provider.is_some(), "the exporter did not build");
        tracing::info_span!("probe").in_scope(|| tracing::info!("inside"));
        drop(guard);
    }

    #[test]
    fn config_without_otlp_is_stdout_only() {
        let cfg = TelemetryConfig {
            service_name: "svc".into(),
            env_filter: "info".into(),
            log_format: LogFormat::Compact,
            otlp: None,
        };
        assert!(cfg.otlp.is_none());
        assert_eq!(cfg.log_format, LogFormat::Compact);
    }

    /// What the stdout tests plant. Each value is one a log line must not
    /// carry; [`LEAKS`] holds the part of each that would give it away.
    const EMAIL: &str = "ada.obi@example.com";
    const PHONE: &str = "+2348012345678";
    const PG_DETAIL: &str = "Key (email)=(a@b.c) already exists.";
    const URL: &str = "https://ada:hunter2@api.example.com/reset?token=8f3a9c1e2b7d&next=x";
    const BEARER: &str = "Bearer abcdEFGH1234ijklMNOP5678";
    const LEAKS: [&str; 6] = [
        "ada.obi",
        "8012345678",
        "a@b.c",
        "hunter2",
        "8f3a9c1e2b7d",
        "abcdEFGH1234ijklMNOP5678",
    ];
    /// Ids are how support finds a record: they must survive.
    const ID: &str = "550e8400-e29b-41d4-a716-446655440000";
    const TRICKY: &str = "quote \" brace } newline \n tab \t backslash \\ end";

    fn planted() -> String {
        format!("mail {EMAIL} call {PHONE} detail {PG_DETAIL} url {URL} auth {BEARER}")
    }

    /// Read through `Debug` only.
    #[derive(Debug)]
    struct Contact {
        #[allow(dead_code)]
        email: String,
    }

    /// An error whose message and source both carry planted text.
    #[derive(Debug)]
    struct Failure(std::io::Error);

    impl std::fmt::Display for Failure {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "insert failed for {EMAIL}")
        }
    }

    impl std::error::Error for Failure {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// One error event, written by the real stdout layer into a buffer, with
    /// the planted text in the message, a `%` field, a `?` field, an error
    /// chain, a span field set at creation and one recorded later.
    fn capture(log_format: LogFormat) -> String {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&buf);
        let cfg = TelemetryConfig {
            log_format,
            ..cfg_at("info")
        };
        let subscriber = stdout_subscriber_to(&cfg, Vec::new(), move || Sink(Arc::clone(&sink)));
        tracing::subscriber::with_default(subscriber, || {
            let plant = planted();
            let failure = Failure(std::io::Error::other(PG_DETAIL));
            let span = tracing::info_span!(
                "request",
                tenant_id = %ID,
                who = %plant,
                later = tracing::field::Empty,
            );
            let _entered = span.enter();
            span.record("later", plant.as_str());
            tracing::error!(
                record_id = %ID,
                count = 42u64,
                ok = true,
                display = %plant,
                debug = ?Contact { email: plant.clone() },
                hand = %scrub(&plant),
                tricky = TRICKY,
                error = &failure as &(dyn std::error::Error + 'static),
                "failed for {plant}"
            );
        });
        let bytes = std::mem::take(&mut *buf.lock().expect("sink"));
        String::from_utf8(bytes).expect("utf-8 output")
    }

    fn assert_no_leaks(out: &str) {
        for leak in LEAKS {
            assert!(!out.contains(leak), "{leak:?} reached stdout:\n{out}");
        }
    }

    /// Text formats colour field names; the assertions read the plain text.
    fn strip_ansi(text: &str) -> String {
        let mut plain = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find('\x1b') {
            plain.push_str(&rest[..at]);
            rest = &rest[at..];
            rest = rest.find('m').map_or("", |end| &rest[end + 1..]);
        }
        plain.push_str(rest);
        plain
    }

    fn json_line(out: &str) -> serde_json::Value {
        serde_json::from_str(out.trim_end()).expect("the line is JSON")
    }

    #[test]
    fn json_stdout_carries_no_planted_value() {
        assert_no_leaks(&capture(LogFormat::Json));
    }

    /// A value holding quotes, braces and a newline cannot break the line.
    #[test]
    fn json_stdout_is_one_valid_object_per_event() {
        let out = capture(LogFormat::Json);
        assert_eq!(out.lines().count(), 1, "one event, one line:\n{out}");
        let line = json_line(&out);
        assert_eq!(line["fields"]["tricky"], TRICKY, "{out}");
        assert_eq!(line["level"], "ERROR");
    }

    #[test]
    fn json_stdout_keeps_ids_numbers_and_booleans() {
        let out = capture(LogFormat::Json);
        let line = json_line(&out);
        assert_eq!(line["fields"]["count"], serde_json::json!(42), "{out}");
        assert_eq!(line["fields"]["ok"], serde_json::json!(true), "{out}");
        assert_eq!(line["fields"]["record_id"], ID, "{out}");
        assert_eq!(line["span"]["tenant_id"], ID, "{out}");
        assert_eq!(line["span"]["name"], "request", "{out}");
        assert_eq!(line["spans"][0]["tenant_id"], ID, "{out}");
    }

    /// The scrubber ran over each value; the value did not just go missing.
    #[test]
    fn json_stdout_shows_placeholders_where_values_were() {
        let line = json_line(&capture(LogFormat::Json));
        let scrubbed = scrub(&planted()).into_owned();
        assert!(scrubbed.contains("[email]") && scrubbed.contains("[filtered]"));
        assert_eq!(line["fields"]["message"], format!("failed for {scrubbed}"));
        assert_eq!(line["fields"]["display"], scrubbed);
        assert_eq!(line["span"]["who"], scrubbed);
        assert_eq!(line["span"]["later"], scrubbed);
        assert!(line["fields"]["debug"]
            .as_str()
            .is_some_and(|debug| debug.contains("[email]")));
        assert_eq!(line["fields"]["error"], "insert failed for [email]");
    }

    /// A call site that scrubs by hand is written exactly as it scrubbed.
    #[test]
    fn json_stdout_leaves_a_hand_scrubbed_value_as_it_was() {
        let line = json_line(&capture(LogFormat::Json));
        assert_eq!(line["fields"]["hand"], scrub(&planted()).into_owned());
    }

    #[test]
    fn text_stdout_carries_no_planted_value() {
        for format in [LogFormat::Compact, LogFormat::Default] {
            let out = strip_ansi(&capture(format));
            assert_no_leaks(&out);
            assert!(out.contains("failed for mail [email]"), "{out}");
            assert!(out.contains(ID), "the id was lost: {out}");
            assert!(out.contains("count=42"), "{out}");
            assert!(out.contains("ok=true"), "{out}");
            // The error's source chain is still written, scrubbed.
            assert!(out.contains("error.sources="), "{out}");
        }
    }

    /// Item 7: with error reporting on, an `info` env filter still leaves
    /// `debug!`/`trace!` statically disabled.
    #[cfg(feature = "errors")]
    #[test]
    fn error_reporting_keeps_the_static_max_level() {
        let subscriber = stdout_subscriber(&cfg_at("info"), Vec::new())
            .with(Some(errors::breadcrumb_layer()))
            .with(Some(errors::error_layer()));
        assert_eq!(
            tracing::Subscriber::max_level_hint(&subscriber),
            Some(LevelFilter::INFO)
        );
    }
}
