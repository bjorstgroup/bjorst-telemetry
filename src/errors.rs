//! Error reporting to a Sentry-protocol host, scrubbed of personal data.
//!
//! The scrubber is installed as both `before_send` and `before_breadcrumb` on
//! every client this module builds, and there is no option to turn it off.

use std::borrow::Cow;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sentry::integrations::tracing::{BreadcrumbLayer, ErrorLayer};
use sentry::protocol::{Breadcrumb, Context, Event, Map, Request, Stacktrace, User, Value};
use sentry::ClientOptions;
use tracing::Level;
use tracing_subscriber::filter::{filter_fn, LevelFilter};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::Layer;

use crate::scrub::scrub;

/// Where and how to report errors. Read `dsn` from `SENTRY_DSN` and
/// `environment` from `SENTRY_ENVIRONMENT` in the service.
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
    /// minute rolls over. Breadcrumbs are not counted. Default 60; 0 sends none.
    pub max_events_per_minute: u32,
}

impl Default for ErrorsConfig {
    fn default() -> Self {
        Self {
            dsn: None,
            environment: String::new(),
            release: None,
            sample_rate: 1.0,
            max_events_per_minute: 60,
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
            .finish()
    }
}

/// The outcome of [`start`]: a running client, or why there is none.
pub(crate) enum Started {
    Off,
    InvalidDsn,
    On(sentry::ClientInitGuard),
}

/// Start the client when `cfg` names a usable DSN. Never reads `SENTRY_DSN`
/// itself: `sentry::init` would, so it is not called without one.
pub(crate) fn start(cfg: Option<&ErrorsConfig>) -> Started {
    let Some(cfg) = cfg else {
        return Started::Off;
    };
    let Some(dsn) = cfg.dsn.as_deref().map(str::trim).filter(|d| !d.is_empty()) else {
        return Started::Off;
    };
    let Ok(dsn) = dsn.parse() else {
        return Started::InvalidDsn;
    };
    let mut options = client_options(cfg, unix_minute);
    options.dsn = Some(dsn);
    // Default integrations stay on: the panic hook, stack traces, OS/runtime
    // contexts. `contexts` also sets `server_name`, which the scrubber drops.
    Started::On(sentry::init(options))
}

fn unix_minute() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 60)
}

/// Everything but the DSN and transport, so tests can hand these options to
/// the captured-events client.
fn client_options(cfg: &ErrorsConfig, clock: fn() -> u64) -> ClientOptions {
    let cap = RateCap::new(cfg.max_events_per_minute);
    let sample_rate = if cfg.sample_rate.is_nan() {
        1.0
    } else {
        cfg.sample_rate.clamp(0.0, 1.0)
    };
    let mut options = ClientOptions::new()
        .send_default_pii(false)
        .sample_rate(sample_rate)
        .shutdown_timeout(Duration::from_secs(2))
        .maybe_release(cfg.release.clone())
        .before_send(move |event| cap.admit(clock()).then(|| scrub_event(event)))
        .before_breadcrumb(|crumb| Some(scrub_breadcrumb(crumb)));
    // Traces sampling is left `Disabled` rather than set to 0.0: an explicit
    // fixed rate still honours an upstream `sentry-trace: …-1` header and would
    // send that transaction. Traces go over OTLP.
    if !cfg.environment.trim().is_empty() {
        options = options.environment(cfg.environment.clone());
    }
    options
}

/// `warn!` and `info!` become breadcrumbs on the current hub's scope.
///
/// Two layers, not one `and_then` pair: per-layer filters inside an
/// `and_then` pair stopped the breadcrumb layer seeing anything (tested).
/// No span layer is installed, so no transactions are created.
pub(crate) fn breadcrumb_layer<S>() -> impl Layer<S> + Send + Sync
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    BreadcrumbLayer::new().with_filter(filter_fn(|m| {
        matches!(*m.level(), Level::WARN | Level::INFO)
    }))
}

/// `error!` becomes an event on the current hub.
pub(crate) fn error_layer<S>() -> impl Layer<S> + Send + Sync
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    ErrorLayer::new().with_filter(LevelFilter::ERROR)
}

/// A fixed-window count of events per minute.
struct RateCap {
    limit: u32,
    /// (minute, events admitted in it). Held only to compare and bump.
    window: Mutex<(u64, u32)>,
}

impl RateCap {
    fn new(limit: u32) -> Self {
        Self {
            limit,
            window: Mutex::new((0, 0)),
        }
    }

    fn admit(&self, minute: u64) -> bool {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        if window.0 != minute {
            *window = (minute, 0);
        }
        if window.1 >= self.limit {
            return false;
        }
        window.1 += 1;
        true
    }
}

const FILTERED: &str = "[filtered]";

/// Header and field names whose value is a credential, a session or an IP
/// address. Matched case-insensitively, with `_` read as `-`.
fn is_sensitive_name(name: &str) -> bool {
    const CONTAINS: [&str; 9] = [
        "auth",
        "cookie",
        "token",
        "secret",
        "passw",
        "api-key",
        "apikey",
        "session",
        "credential",
    ];
    const EXACT: [&str; 8] = [
        "x-forwarded-for",
        "forwarded",
        "x-real-ip",
        "x-client-ip",
        "true-client-ip",
        "cf-connecting-ip",
        "referer",
        "referrer",
    ];
    let name = name.to_ascii_lowercase().replace('_', "-");
    CONTAINS.iter().any(|part| name.contains(part)) || EXACT.contains(&name.as_str())
}

fn scrub_string(s: &mut String) {
    if let Cow::Owned(clean) = scrub(s) {
        *s = clean;
    }
}

fn scrub_opt(s: &mut Option<String>) {
    if let Some(s) = s {
        scrub_string(s);
    }
}

fn scrub_value(value: &mut Value) {
    match value {
        Value::String(s) => scrub_string(s),
        Value::Array(items) => items.iter_mut().for_each(scrub_value),
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                if is_sensitive_name(key) {
                    *value = Value::String(FILTERED.into());
                } else {
                    scrub_value(value);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn scrub_map(map: &mut Map<String, Value>) {
    for (key, value) in map.iter_mut() {
        if is_sensitive_name(key) {
            *value = Value::String(FILTERED.into());
        } else {
            scrub_value(value);
        }
    }
}

fn scrub_headers(headers: &mut Map<String, String>) {
    headers.retain(|name, _| !is_sensitive_name(name));
    headers.values_mut().for_each(scrub_string);
}

fn drop_vars(stacktrace: &mut Option<Stacktrace>) {
    if let Some(stacktrace) = stacktrace {
        stacktrace.frames.iter_mut().for_each(|f| f.vars.clear());
    }
}

/// Keeps the method, the URL path (scrubbed) and the non-sensitive headers.
fn scrub_request(request: &mut Request) {
    request.cookies = None;
    request.query_string = None;
    request.data = None;
    request.env.clear();
    scrub_headers(&mut request.headers);
    if let Some(url) = request.url.as_mut() {
        url.set_query(None);
        url.set_fragment(None);
        // Errors only for URLs that cannot carry credentials at all.
        let _ = url.set_username("");
        let _ = url.set_password(None);
        if let Cow::Owned(path) = scrub(url.path()) {
            url.set_path(&path);
        }
    }
}

fn scrub_context(context: &mut Context) {
    match context {
        Context::Other(map) => scrub_map(map),
        Context::Trace(trace) => scrub_map(&mut trace.data),
        Context::Response(response) => {
            response.cookies = None;
            response.data = None;
            scrub_headers(&mut response.headers);
        }
        Context::Otel(otel) => {
            scrub_map(&mut otel.attributes);
            scrub_map(&mut otel.resource);
            scrub_map(&mut otel.other);
        }
        Context::Device(c) => scrub_map(&mut c.other),
        Context::Os(c) => scrub_map(&mut c.other),
        Context::Runtime(c) => scrub_map(&mut c.other),
        Context::App(c) => scrub_map(&mut c.other),
        Context::Browser(c) => scrub_map(&mut c.other),
        Context::Gpu(c) => scrub_map(&mut c.other),
        // `Context` is non-exhaustive: a kind added later carries no
        // free-text this scrubber knows about, so it is dropped, not sent.
        _ => *context = Context::Other(Map::new()),
    }
}

fn scrub_breadcrumb(mut crumb: Breadcrumb) -> Breadcrumb {
    scrub_opt(&mut crumb.message);
    scrub_map(&mut crumb.data);
    crumb
}

/// The `before_send` scrubber. See the crate README for what is kept.
fn scrub_event(mut event: Event<'static>) -> Event<'static> {
    if let Some(request) = event.request.as_mut() {
        scrub_request(request);
    }
    event.user = event.user.take().and_then(|user| user.id).map(|id| User {
        id: Some(scrub(&id).into_owned()),
        ..Default::default()
    });
    event.server_name = None;

    scrub_opt(&mut event.message);
    scrub_opt(&mut event.transaction);
    scrub_opt(&mut event.culprit);
    if let Some(entry) = event.logentry.as_mut() {
        scrub_string(&mut entry.message);
        entry.params.iter_mut().for_each(scrub_value);
    }
    for exception in &mut event.exception.values {
        scrub_opt(&mut exception.value);
        if let Some(mechanism) = exception.mechanism.as_mut() {
            scrub_opt(&mut mechanism.description);
            scrub_map(&mut mechanism.data);
        }
        drop_vars(&mut exception.stacktrace);
        drop_vars(&mut exception.raw_stacktrace);
    }
    drop_vars(&mut event.stacktrace);
    for thread in &mut event.threads.values {
        drop_vars(&mut thread.stacktrace);
        drop_vars(&mut thread.raw_stacktrace);
    }
    // Already scrubbed on the way into the scope; a breadcrumb put there
    // directly would not have been.
    let breadcrumbs = std::mem::take(&mut event.breadcrumbs.values);
    event.breadcrumbs.values = breadcrumbs.into_iter().map(scrub_breadcrumb).collect();

    scrub_map(&mut event.extra);
    for (key, value) in event.tags.iter_mut() {
        if is_sensitive_name(key) {
            *value = FILTERED.into();
        } else {
            scrub_string(value);
        }
    }
    event.contexts.values_mut().for_each(scrub_context);
    event
}

/// What the other modules' tests need to run events through this module.
#[cfg(test)]
pub(crate) mod tests_support {
    use tracing_subscriber::layer::SubscriberExt;

    /// The production options, with a clock stopped at minute 0.
    pub(crate) fn options() -> super::ClientOptions {
        super::client_options(&super::ErrorsConfig::default(), || 0)
    }

    /// A registry carrying only the Sentry layers.
    pub(crate) fn subscriber() -> impl tracing::Subscriber + Send + Sync {
        tracing_subscriber::registry()
            .with(super::breadcrumb_layer())
            .with(super::error_layer())
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::options as test_options;
    use super::*;
    use sentry::protocol::{Exception, Frame, LogEntry, Mechanism, Url};
    use sentry::test::with_captured_events_options;
    use std::sync::atomic::{AtomicU64, Ordering};

    const EMAIL: &str = "ada.l+tag@mail.school.example.ng";
    const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";

    fn dirty_text() -> String {
        format!("pupil {EMAIL} sent {JWT} with Bearer sk_live_abc123 from +2348012345678")
    }

    fn assert_clean(s: &str) {
        for leaked in [EMAIL, JWT, "sk_live_abc123", "2348012345678"] {
            assert!(!s.contains(leaked), "{leaked:?} survived in {s:?}");
        }
    }

    fn dirty_breadcrumb() -> Breadcrumb {
        Breadcrumb {
            message: Some(dirty_text()),
            data: Map::from([
                ("detail".to_owned(), Value::String(dirty_text())),
                ("api_key".to_owned(), Value::String("k-123".into())),
            ]),
            ..Default::default()
        }
    }

    fn dirty_event() -> Event<'static> {
        let frame = Frame {
            function: Some("handler".into()),
            vars: Map::from([("password".to_owned(), Value::String("hunter2".into()))]),
            ..Default::default()
        };
        Event {
            message: Some(dirty_text()),
            logentry: Some(LogEntry {
                message: dirty_text(),
                params: vec![Value::String(EMAIL.into())],
            }),
            server_name: Some("web-1.internal".into()),
            request: Some(Request {
                url: Some(
                    Url::parse("https://user:pw@api.example.com/pupils/42?email=ada%40x.ng#frag")
                        .expect("url"),
                ),
                method: Some("POST".into()),
                data: Some(format!("{{\"email\":\"{EMAIL}\"}}")),
                query_string: Some("email=ada%40x.ng".into()),
                cookies: Some("sid=abc".into()),
                headers: Map::from([
                    ("Authorization".to_owned(), format!("Bearer {JWT}")),
                    ("cookie".to_owned(), "sid=abc".into()),
                    ("Set-Cookie".to_owned(), "sid=abc".into()),
                    ("X-Api-Key".to_owned(), "k-123".into()),
                    (
                        "Proxy-Authorization".to_owned(),
                        "Basic Zm9vOmJhcg==".into(),
                    ),
                    ("X-CSRF-Token".to_owned(), "t-123".into()),
                    ("X-Client-Secret".to_owned(), "s-123".into()),
                    ("X-Forwarded-For".to_owned(), "203.0.113.7".into()),
                    ("Accept".to_owned(), "application/json".into()),
                ]),
                env: Map::from([("REMOTE_ADDR".to_owned(), "203.0.113.7".into())]),
            }),
            user: Some(User {
                id: Some("user-7".into()),
                email: Some(EMAIL.into()),
                username: Some("ada".into()),
                ip_address: Some("203.0.113.7".parse().expect("ip")),
                other: Map::from([("name".to_owned(), Value::String("Ada".into()))]),
            }),
            exception: vec![Exception {
                ty: "Error".into(),
                value: Some(dirty_text()),
                mechanism: Some(Mechanism {
                    ty: "panic".into(),
                    description: Some(dirty_text()),
                    ..Default::default()
                }),
                stacktrace: Some(Stacktrace {
                    frames: vec![frame.clone()],
                    ..Default::default()
                }),
                ..Default::default()
            }]
            .into(),
            stacktrace: Some(Stacktrace {
                frames: vec![frame],
                ..Default::default()
            }),
            breadcrumbs: vec![dirty_breadcrumb()].into(),
            extra: Map::from([
                ("note".to_owned(), Value::String(dirty_text())),
                ("session_id".to_owned(), Value::String("s-123".into())),
            ]),
            tags: Map::from([
                ("contact".to_owned(), EMAIL.to_owned()),
                ("route".to_owned(), "/pupils/:id".to_owned()),
            ]),
            contexts: Map::from([(
                "Rust Tracing Fields".to_owned(),
                Context::Other(Map::from([(
                    "detail".to_owned(),
                    Value::Array(vec![Value::String(dirty_text())]),
                )])),
            )]),
            ..Default::default()
        }
    }

    /// One event through the real client pipeline, as Sentry would get it.
    fn captured(event: Event<'static>) -> Event<'static> {
        let mut events = with_captured_events_options(
            || {
                sentry::add_breadcrumb(dirty_breadcrumb());
                sentry::capture_event(event);
            },
            test_options(),
        );
        assert_eq!(events.len(), 1);
        events.remove(0)
    }

    #[test]
    fn message_strings_are_scrubbed() {
        let event = captured(dirty_event());
        assert_clean(event.message.as_deref().expect("message"));
        let entry = event.logentry.expect("logentry");
        assert_clean(&entry.message);
        assert_eq!(entry.params, vec![Value::String("[email]".into())]);
        assert_eq!(
            event.message.as_deref(),
            Some("pupil [email] sent [token] with [token] from [phone]")
        );
    }

    #[test]
    fn exception_strings_are_scrubbed_and_frame_vars_dropped() {
        let event = captured(dirty_event());
        let exception = &event.exception.values[0];
        assert_clean(exception.value.as_deref().expect("value"));
        let mechanism = exception.mechanism.as_ref().expect("mechanism");
        assert_clean(mechanism.description.as_deref().expect("description"));
        let frames = &exception.stacktrace.as_ref().expect("stacktrace").frames;
        assert!(frames[0].vars.is_empty());
        assert_eq!(frames[0].function.as_deref(), Some("handler"));
        assert!(event.stacktrace.expect("stacktrace").frames[0]
            .vars
            .is_empty());
    }

    #[test]
    fn request_keeps_method_path_and_ordinary_headers_only() {
        let request = captured(dirty_event()).request.expect("request");
        assert_eq!(request.method.as_deref(), Some("POST"));
        assert_eq!(
            request.url.as_ref().map(Url::as_str),
            Some("https://api.example.com/pupils/42")
        );
        assert_eq!(request.data, None);
        assert_eq!(request.query_string, None);
        assert_eq!(request.cookies, None);
        assert!(request.env.is_empty());
        let names: Vec<&str> = request.headers.keys().map(String::as_str).collect();
        assert_eq!(names, ["Accept"]);
    }

    #[test]
    fn authorization_header_is_removed() {
        let request = captured(dirty_event()).request.expect("request");
        assert!(!request.headers.contains_key("Authorization"));
    }

    #[test]
    fn user_is_reduced_to_its_id() {
        let event = captured(dirty_event());
        let user = event.user.expect("user");
        assert_eq!(user.id.as_deref(), Some("user-7"));
        assert_eq!(user.email, None);
        assert_eq!(user.username, None);
        assert_eq!(user.ip_address, None);
        assert!(user.other.is_empty());
        assert_eq!(event.server_name, None);
    }

    #[test]
    fn extra_tags_and_contexts_are_scrubbed() {
        let event = captured(dirty_event());
        assert_eq!(
            event.extra["note"],
            Value::String(scrub(&dirty_text()).into())
        );
        assert_eq!(event.extra["session_id"], Value::String(FILTERED.into()));
        assert_eq!(event.tags["contact"], "[email]");
        assert_eq!(event.tags["route"], "/pupils/:id");
        let Context::Other(fields) = &event.contexts["Rust Tracing Fields"] else {
            panic!("context kind changed");
        };
        let Value::Array(detail) = &fields["detail"] else {
            panic!("detail kind changed");
        };
        assert_clean(detail[0].as_str().expect("string"));
    }

    #[test]
    fn breadcrumbs_are_scrubbed() {
        let event = captured(dirty_event());
        // One carried on the event, one added through the scope.
        assert_eq!(event.breadcrumbs.values.len(), 2);
        for crumb in &event.breadcrumbs.values {
            assert_clean(crumb.message.as_deref().expect("message"));
            assert_clean(crumb.data["detail"].as_str().expect("string"));
            assert_eq!(crumb.data["api_key"], Value::String(FILTERED.into()));
        }
    }

    #[test]
    fn a_path_carrying_an_email_is_scrubbed() {
        let mut request = Request {
            url: Some(Url::parse("https://x.example/by-email/ada@example.com").expect("url")),
            ..Default::default()
        };
        scrub_request(&mut request);
        assert_eq!(
            request.url.as_ref().map(Url::path),
            Some("/by-email/[email]")
        );
    }

    #[test]
    fn traces_are_never_sampled_here() {
        let options = test_options();
        assert!(!options.send_default_pii);
        assert!(matches!(
            options.traces_sampling_strategy,
            sentry::TracesSamplingStrategy::Disabled
        ));
    }

    static NOW: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn the_cap_drops_events_past_the_limit_until_the_minute_rolls_over() {
        let cfg = ErrorsConfig {
            max_events_per_minute: 3,
            ..Default::default()
        };
        let events = with_captured_events_options(
            || {
                NOW.store(1_000, Ordering::SeqCst);
                for i in 0..5 {
                    sentry::capture_message(&format!("first minute {i}"), sentry::Level::Error);
                    sentry::add_breadcrumb(Breadcrumb::default()); // not counted
                }
                NOW.store(1_001, Ordering::SeqCst);
                for i in 0..2 {
                    sentry::capture_message(&format!("next minute {i}"), sentry::Level::Error);
                }
            },
            client_options(&cfg, || NOW.load(Ordering::SeqCst)),
        );
        let messages: Vec<&str> = events.iter().filter_map(|e| e.message.as_deref()).collect();
        assert_eq!(
            messages,
            [
                "first minute 0",
                "first minute 1",
                "first minute 2",
                "next minute 0",
                "next minute 1"
            ]
        );
    }

    #[test]
    fn no_dsn_starts_nothing() {
        for dsn in [None, Some(String::new()), Some("   ".into())] {
            let cfg = ErrorsConfig {
                dsn,
                ..Default::default()
            };
            assert!(matches!(start(Some(&cfg)), Started::Off));
        }
        assert!(matches!(start(None), Started::Off));
        assert!(sentry::Hub::current().client().is_none());
    }

    #[test]
    fn an_invalid_dsn_starts_nothing() {
        let cfg = ErrorsConfig {
            dsn: Some("not a dsn".into()),
            ..Default::default()
        };
        assert!(matches!(start(Some(&cfg)), Started::InvalidDsn));
        assert!(sentry::Hub::current().client().is_none());
    }

    #[test]
    fn debug_hides_the_dsn() {
        let cfg = ErrorsConfig {
            dsn: Some("https://secretkey@errors.example/1".into()),
            ..Default::default()
        };
        assert!(!format!("{cfg:?}").contains("secretkey"));
    }
}
