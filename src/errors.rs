//! Error reporting to a Sentry-protocol host, scrubbed of personal data.
//!
//! The scrubber is installed as both `before_send` and `before_breadcrumb` on
//! every client this module builds, and there is no option to turn it off.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sentry::integrations::tracing::{BreadcrumbLayer, ErrorLayer};
use sentry::protocol::{
    Breadcrumb, Context, DebugMeta, Event, Frame, Map, Request, Stacktrace, User, Value,
};
use sentry::ClientOptions;
use tracing::Level;
use tracing_subscriber::filter::{filter_fn, LevelFilter};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::Layer;

use crate::scrub::{scrub, scrub_id};
use crate::ErrorsConfig;

/// The outcome of [`start`]: a running client, or why there is none.
pub(crate) enum Started {
    Off,
    InvalidDsn,
    On(sentry::ClientInitGuard),
}

/// Start the client when `cfg` names a usable DSN. Never reads `SENTRY_DSN`
/// itself: `sentry::init` would, so it is not called without one.
pub(crate) fn start(cfg: &ErrorsConfig) -> Started {
    let Some(dsn) = cfg.dsn() else {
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
    // Panics count apart, so a burst of errors never crowds one out, but a
    // panic any request can trigger still cannot flood the host.
    let panic_cap = RateCap::new(cfg.max_events_per_minute);
    let policy = Arc::new(Policy::new(&cfg.allowed_fields));
    let crumb_policy = Arc::clone(&policy);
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
        // The caps run here, before the SDK samples: sampled-out events count.
        .before_send(move |event| {
            let cap = if is_panic(&event) { &panic_cap } else { &cap };
            cap.admit(clock()).then(|| scrub_event(event, &policy))
        })
        // Only inside `with_request_scope`: anywhere else the current hub is a
        // worker thread's, shared by every request that thread runs next.
        .before_breadcrumb(move |crumb| {
            crate::request::in_request().then(|| scrub_breadcrumb(crumb, &crumb_policy))
        });
    // Traces sampling is left `Disabled` rather than set to 0.0: an explicit
    // fixed rate still honours an upstream `sentry-trace: …-1` header and would
    // send that transaction. Traces go over OTLP.
    if !cfg.environment.trim().is_empty() {
        options = options.environment(cfg.environment.clone());
    }
    options
}

fn is_panic(event: &Event<'static>) -> bool {
    event
        .exception
        .values
        .iter()
        .any(|e| e.mechanism.as_ref().is_some_and(|m| m.ty == "panic"))
}

/// `warn!` becomes a breadcrumb on the current hub's scope (kept only inside
/// a request scope, see [`client_options`]).
///
/// Two layers, not one `and_then` pair: per-layer filters inside an
/// `and_then` pair stopped the breadcrumb layer seeing anything (tested). The
/// level hint keeps `debug!`/`trace!` callsites statically disabled when the
/// env filter disables them. No span layer: no transactions are created.
pub(crate) fn breadcrumb_layer<S>() -> impl Layer<S> + Send + Sync
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    BreadcrumbLayer::new().with_filter(
        filter_fn(|m| *m.level() == Level::WARN).with_max_level_hint(LevelFilter::WARN),
    )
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
        // Only a later minute opens a new window: a clock stepped back counts
        // against the current one.
        if minute > window.0 {
            *window = (minute, 0);
        }
        if window.1 >= self.limit {
            return false;
        }
        window.1 += 1;
        true
    }
}

/// Field keys whose values an error report may carry by default. See
/// [`ErrorsConfig::allowed_fields`](crate::ErrorsConfig::allowed_fields).
pub(crate) const DEFAULT_ALLOWED_FIELDS: [&str; 30] = [
    "request_id",
    "trace_id",
    "span_id",
    "tenant_id",
    "user_id",
    "method",
    "path",
    "route",
    "status",
    "status_code",
    "code",
    "kind",
    "error_kind",
    "queue",
    "job",
    "job_id",
    "attempt",
    "attempts",
    "count",
    "duration_ms",
    "elapsed_ms",
    "latency_ms",
    "target",
    "module",
    "module_path",
    "file",
    "line",
    "version",
    "release",
    "environment",
];

const FILTERED: &str = "[filtered]";

/// Keys whose value is an id: a long hex or base64url run there is the id, not
/// a secret, so it is kept (see [`crate::scrub::scrub_id`]).
const ID_FIELDS: [&str; 6] = [
    "request_id",
    "tenant_id",
    "user_id",
    "job_id",
    "trace_id",
    "span_id",
];

/// Scrub a value kept under `key`.
fn scrub_field(key: &str, s: &mut String) {
    let clean = if ID_FIELDS.contains(&key.to_ascii_lowercase().as_str()) {
        scrub_id(s)
    } else {
        scrub(s)
    };
    if let Cow::Owned(clean) = clean {
        *s = clean;
    }
}

/// Field keys whose values may leave the process: [`DEFAULT_ALLOWED_FIELDS`]
/// plus [`ErrorsConfig::allowed_fields`], never a sensitive name.
struct Policy {
    allowed: HashSet<String>,
}

impl Policy {
    fn new(extra: &[String]) -> Self {
        let allowed = DEFAULT_ALLOWED_FIELDS
            .iter()
            .map(|k| (*k).to_owned())
            .chain(extra.iter().map(|k| k.to_ascii_lowercase()))
            .collect();
        Self { allowed }
    }

    fn allows(&self, key: &str) -> bool {
        !is_sensitive_name(key) && self.allowed.contains(&key.to_ascii_lowercase())
    }
}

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
    const EXACT: [&str; 9] = [
        "x-forwarded-for",
        "forwarded",
        "x-real-ip",
        "x-client-ip",
        "true-client-ip",
        "cf-connecting-ip",
        "referer",
        "referrer",
        "sid",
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

/// For values without a key (log-entry parameters): text is scrubbed.
fn scrub_value(value: &mut Value) {
    match value {
        Value::String(s) => scrub_string(s),
        Value::Array(items) => items.iter_mut().for_each(scrub_value),
        Value::Object(map) => map.values_mut().for_each(scrub_value),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// A field value leaves only as a scalar: a boolean (or null) under any
/// non-sensitive key; a number of fewer than ten digits, or a string, only
/// under an allowed key, the string scrubbed. An object or an array becomes
/// `[filtered]` under every key: what it nests was never judged.
fn filter_field(key: &str, value: &mut Value, policy: &Policy) {
    let keep = match value {
        Value::Null | Value::Bool(_) => !is_sensitive_name(key),
        Value::Number(n) => {
            policy.allows(key) && n.to_string().bytes().filter(u8::is_ascii_digit).count() < 10
        }
        Value::String(s) => {
            let allowed = policy.allows(key);
            if allowed {
                scrub_field(key, s);
            }
            allowed
        }
        Value::Array(_) | Value::Object(_) => false,
    };
    if !keep {
        *value = Value::String(FILTERED.into());
    }
}

fn filter_fields(map: &mut Map<String, Value>, policy: &Policy) {
    for (key, value) in map.iter_mut() {
        filter_field(key, value, policy);
    }
}

fn scrub_headers(headers: &mut Map<String, String>) {
    headers.retain(|name, _| !is_sensitive_name(name));
    headers.values_mut().for_each(scrub_string);
}

/// Locals and source lines go; names and paths are scrubbed, which also turns
/// a home directory (`/Users/<name>/`) into `~/`.
fn scrub_frame(frame: &mut Frame) {
    frame.vars.clear();
    frame.pre_context.clear();
    frame.context_line = None;
    frame.post_context.clear();
    for field in [
        &mut frame.function,
        &mut frame.symbol,
        &mut frame.module,
        &mut frame.package,
        &mut frame.filename,
        &mut frame.abs_path,
    ] {
        scrub_opt(field);
    }
}

fn scrub_stacktrace(stacktrace: &mut Option<Stacktrace>) {
    if let Some(stacktrace) = stacktrace {
        stacktrace.frames.iter_mut().for_each(scrub_frame);
    }
}

/// `%XX` decoded, as lossy UTF-8. Borrowed when there is nothing to decode.
fn percent_decode(s: &str) -> Cow<'_, str> {
    if !s.contains('%') {
        return Cow::Borrowed(s);
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = b
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok());
        match (b[i], hex.and_then(|h| u8::from_str_radix(h, 16).ok())) {
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

/// Keeps the method, the URL path (checked decoded, scrubbed) and the
/// non-sensitive headers.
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
        let decoded = percent_decode(url.path()).into_owned();
        if let Cow::Owned(path) = scrub(&decoded) {
            url.set_path(&path);
        }
    }
}

fn scrub_context(context: &mut Context, policy: &Policy) {
    match context {
        Context::Other(map) => filter_fields(map, policy),
        Context::Trace(trace) => {
            scrub_opt(&mut trace.op);
            scrub_opt(&mut trace.description);
            filter_fields(&mut trace.data, policy);
        }
        Context::Response(response) => {
            response.cookies = None;
            response.data = None;
            scrub_headers(&mut response.headers);
        }
        Context::Otel(otel) => {
            filter_fields(&mut otel.attributes, policy);
            filter_fields(&mut otel.resource, policy);
            filter_fields(&mut otel.other, policy);
        }
        // A device name is often a person's ("Ada's MacBook").
        Context::Device(c) => {
            c.name = None;
            filter_fields(&mut c.other, policy);
        }
        // Machine facts (OS, runtime, app build, browser, GPU) are kept.
        Context::Os(c) => filter_fields(&mut c.other, policy),
        Context::Runtime(c) => filter_fields(&mut c.other, policy),
        Context::App(c) => filter_fields(&mut c.other, policy),
        Context::Browser(c) => filter_fields(&mut c.other, policy),
        Context::Gpu(c) => filter_fields(&mut c.other, policy),
        // `Context` is non-exhaustive: a kind added later carries no
        // free-text this scrubber knows about, so it is dropped, not sent.
        _ => *context = Context::Other(Map::new()),
    }
}

fn scrub_breadcrumb(mut crumb: Breadcrumb, policy: &Policy) -> Breadcrumb {
    scrub_string(&mut crumb.ty);
    scrub_opt(&mut crumb.category);
    scrub_opt(&mut crumb.message);
    filter_fields(&mut crumb.data, policy);
    crumb
}

/// The `before_send` scrubber: every field of `Event` (sentry 0.49.6), in
/// declaration order. See the crate README for what is kept.
fn scrub_event(mut event: Event<'static>, policy: &Policy) -> Event<'static> {
    // event_id, level: not text.
    event.fingerprint = event
        .fingerprint
        .iter()
        .map(|part| Cow::Owned(scrub(part).into_owned()))
        .collect::<Vec<_>>()
        .into();
    scrub_opt(&mut event.culprit);
    scrub_opt(&mut event.transaction);
    scrub_opt(&mut event.message);
    if let Some(entry) = event.logentry.as_mut() {
        scrub_string(&mut entry.message);
        entry.params.iter_mut().for_each(scrub_value);
    }
    scrub_opt(&mut event.logger);
    event.modules.values_mut().for_each(scrub_string);
    // platform, timestamp: SDK constants. release, dist, environment: the
    // operator's configuration.
    event.server_name = None;
    event.user = event.user.take().and_then(|user| user.id).map(|id| User {
        id: Some(scrub_id(&id).into_owned()),
        ..Default::default()
    });
    if let Some(request) = event.request.as_mut() {
        scrub_request(request);
    }
    event
        .contexts
        .values_mut()
        .for_each(|c| scrub_context(c, policy));
    // Already scrubbed on the way into the scope; a breadcrumb put on the
    // event directly would not have been.
    let breadcrumbs = std::mem::take(&mut event.breadcrumbs.values);
    event.breadcrumbs.values = breadcrumbs
        .into_iter()
        .map(|b| scrub_breadcrumb(b, policy))
        .collect();
    for exception in &mut event.exception.values {
        scrub_string(&mut exception.ty);
        scrub_opt(&mut exception.value);
        scrub_opt(&mut exception.module);
        scrub_stacktrace(&mut exception.stacktrace);
        scrub_stacktrace(&mut exception.raw_stacktrace);
        if let Some(mechanism) = exception.mechanism.as_mut() {
            scrub_string(&mut mechanism.ty);
            scrub_opt(&mut mechanism.description);
            mechanism.help_link = None;
            filter_fields(&mut mechanism.data, policy);
            // meta: errno and signal numbers.
        }
    }
    scrub_stacktrace(&mut event.stacktrace);
    event.template = None;
    for thread in &mut event.threads.values {
        scrub_opt(&mut thread.name);
        scrub_stacktrace(&mut thread.stacktrace);
        scrub_stacktrace(&mut thread.raw_stacktrace);
    }
    for (key, value) in event.tags.iter_mut() {
        if policy.allows(key) {
            scrub_field(key, value);
        } else {
            *value = FILTERED.into();
        }
    }
    filter_fields(&mut event.extra, policy);
    // Debug images name files on the build machine; nothing here symbolicates.
    event.debug_meta = Cow::Owned(DebugMeta::default());
    // sdk: the SDK's name, version and integrations.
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
    use crate::request::InRequest;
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
                let _in_request = InRequest::enter();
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
            Some("pupil [email] sent [token] with Bearer [token] from [phone]")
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
    fn extra_tags_and_contexts_keep_only_allowed_keys() {
        let event = captured(dirty_event());
        assert_eq!(event.extra["note"], Value::String(FILTERED.into()));
        assert_eq!(event.extra["session_id"], Value::String(FILTERED.into()));
        assert_eq!(event.tags["contact"], FILTERED);
        assert_eq!(event.tags["route"], "/pupils/:id");
        let Context::Other(fields) = &event.contexts["Rust Tracing Fields"] else {
            panic!("context kind changed");
        };
        assert_eq!(fields["detail"], Value::String(FILTERED.into()));
    }

    /// Item 1: the allowlist is extended by config, never past a sensitive key.
    #[test]
    fn configured_fields_extend_the_allowlist_but_not_past_secrets() {
        let cfg = ErrorsConfig {
            allowed_fields: vec!["Grade".into(), "password".into()],
            ..Default::default()
        };
        let events = with_captured_events_options(
            || {
                sentry::capture_event(Event {
                    extra: Map::from([
                        ("grade".to_owned(), "JSS2 ada@x.ng".into()),
                        ("password".to_owned(), "hunter2".into()),
                        ("name".to_owned(), "Ada Obi".into()),
                    ]),
                    ..Default::default()
                });
            },
            client_options(&cfg, || 0),
        );
        let extra = &events[0].extra;
        assert_eq!(extra["grade"], Value::from("JSS2 [email]"));
        assert_eq!(extra["password"], Value::from(FILTERED));
        assert_eq!(extra["name"], Value::from(FILTERED));
    }

    /// Item 8: `before_breadcrumb` itself, not only `before_send` behind it.
    #[test]
    fn the_breadcrumb_hook_scrubs_and_keeps_only_request_breadcrumbs() {
        let options = test_options();
        let hook = options.before_breadcrumb.as_ref().expect("hook");
        assert!(hook(dirty_breadcrumb()).is_none(), "kept outside a request");
        let _in_request = InRequest::enter();
        let crumb = hook(dirty_breadcrumb()).expect("kept inside a request");
        assert_clean(crumb.message.as_deref().expect("message"));
        assert_eq!(crumb.data["detail"], Value::String(FILTERED.into()));
        assert_eq!(crumb.data["api_key"], Value::String(FILTERED.into()));
    }

    #[test]
    fn breadcrumbs_are_scrubbed() {
        let event = captured(dirty_event());
        // One carried on the event, one added through the scope.
        assert_eq!(event.breadcrumbs.values.len(), 2);
        for crumb in &event.breadcrumbs.values {
            assert_clean(crumb.message.as_deref().expect("message"));
            assert_eq!(crumb.data["detail"], Value::String(FILTERED.into()));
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
            assert!(matches!(start(&cfg), Started::Off));
        }
        assert!(sentry::Hub::current().client().is_none());
    }

    #[test]
    fn an_invalid_dsn_starts_nothing() {
        let cfg = ErrorsConfig {
            dsn: Some("not a dsn".into()),
            ..Default::default()
        };
        assert!(matches!(start(&cfg), Started::InvalidDsn));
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

    fn json(event: &Event<'static>) -> String {
        sentry::protocol::value::to_value(event)
            .expect("event serialises")
            .to_string()
    }

    /// Item 1: a field value leaves only under an allowlisted key.
    #[test]
    fn field_values_leave_only_under_allowlisted_keys() {
        let event = captured(Event {
            message: Some("lookup failed".into()),
            extra: Map::from([
                ("name".to_owned(), "Ada Obi".into()),
                ("count".to_owned(), 3.into()),
            ]),
            breadcrumbs: vec![Breadcrumb {
                data: Map::from([
                    ("name".to_owned(), "Ada Obi".into()),
                    ("route".to_owned(), "/pupils/:id".into()),
                ]),
                ..Default::default()
            }]
            .into(),
            contexts: Map::from([
                (
                    "Rust Tracing Fields".to_owned(),
                    Context::Other(Map::from([
                        (
                            "pupil".to_owned(),
                            r#"Pupil { name: "Ada Obi", dob: 2015-03-02 }"#.into(),
                        ),
                        ("request_id".to_owned(), "r-1".into()),
                        ("big".to_owned(), 12_345_678_901_u64.into()),
                        ("ok".to_owned(), true.into()),
                    ])),
                ),
                (
                    "custom".to_owned(),
                    Context::Other(Map::from([("guardian".to_owned(), "Ada Obi".into())])),
                ),
            ]),
            ..Default::default()
        });
        let sent = json(&event);
        for leaked in ["Ada Obi", "2015-03-02", "12345678901"] {
            assert!(!sent.contains(leaked), "{leaked:?} was sent: {sent}");
        }
        assert_eq!(event.extra["count"], Value::from(3));
        let Context::Other(fields) = &event.contexts["Rust Tracing Fields"] else {
            panic!("context kind changed");
        };
        assert_eq!(fields["request_id"], Value::from("r-1"));
        assert_eq!(fields["ok"], Value::from(true));
        let kept_route = event
            .breadcrumbs
            .values
            .iter()
            .any(|b| b.data.get("route") == Some(&Value::from("/pupils/:id")));
        assert!(kept_route);
    }

    /// Item 2: a percent-encoded address in the request path.
    #[test]
    fn an_encoded_email_in_the_request_path_is_scrubbed() {
        let mut request = Request {
            url: Some(Url::parse("https://x.example/by-email/ada%40x.ng/edit").expect("url")),
            ..Default::default()
        };
        scrub_request(&mut request);
        let path = request.url.as_ref().map(Url::path).unwrap_or_default();
        assert!(!path.contains("ada"), "path still carries it: {path}");
    }

    /// Item 3: every string the event carries, and home directories in paths.
    #[test]
    fn every_string_on_the_event_is_scrubbed_and_home_dirs_are_hidden() {
        use sentry::protocol::{DeviceContext, TemplateInfo, Thread, TraceContext};
        let marker = "ada@x.ng";
        let frame = Frame {
            function: Some(format!("handler {marker}")),
            module: Some(marker.into()),
            filename: Some("/home/ada/src/app/main.rs".into()),
            abs_path: Some("/Users/ada.obi/src/app/main.rs".into()),
            package: Some(r"C:\Users\Ada\app.exe".into()),
            pre_context: vec![marker.into()],
            context_line: Some(marker.into()),
            post_context: vec![marker.into()],
            ..Default::default()
        };
        let event = captured(Event {
            fingerprint: Cow::Owned(vec![Cow::Owned(marker.to_owned())]),
            logger: Some(marker.into()),
            modules: Map::from([("app".to_owned(), marker.to_owned())]),
            exception: vec![Exception {
                ty: marker.into(),
                module: Some(marker.into()),
                mechanism: Some(Mechanism {
                    ty: marker.into(),
                    help_link: Some(
                        Url::parse("https://x.example/help?u=ada%40x.ng").expect("url"),
                    ),
                    data: Map::from([("who".to_owned(), marker.into())]),
                    ..Default::default()
                }),
                stacktrace: Some(Stacktrace {
                    frames: vec![frame.clone()],
                    ..Default::default()
                }),
                ..Default::default()
            }]
            .into(),
            threads: vec![Thread {
                name: Some(marker.into()),
                stacktrace: Some(Stacktrace {
                    frames: vec![frame],
                    ..Default::default()
                }),
                ..Default::default()
            }]
            .into(),
            template: Some(TemplateInfo {
                filename: Some("/home/ada/t.html".into()),
                context_line: Some(marker.into()),
                ..Default::default()
            }),
            breadcrumbs: vec![Breadcrumb {
                ty: marker.into(),
                category: Some(marker.into()),
                ..Default::default()
            }]
            .into(),
            contexts: Map::from([
                (
                    "device".to_owned(),
                    Context::Device(Box::new(DeviceContext {
                        name: Some("Ada's MacBook".into()),
                        ..Default::default()
                    })),
                ),
                (
                    "trace".to_owned(),
                    Context::Trace(Box::new(TraceContext {
                        description: Some(format!("GET /pupils?email={marker}")),
                        ..Default::default()
                    })),
                ),
            ]),
            ..Default::default()
        });
        let sent = json(&event);
        for leaked in [
            marker,
            "ada%40x.ng",
            "/home/ada",
            "/Users/ada",
            r"Users\\Ada",
            "Ada's MacBook",
        ] {
            assert!(!sent.contains(leaked), "{leaked:?} was sent: {sent}");
        }
        let frame = &event.exception.values[0]
            .stacktrace
            .as_ref()
            .expect("frames")
            .frames[0];
        assert_eq!(frame.abs_path.as_deref(), Some("~/src/app/main.rs"));
        assert_eq!(frame.filename.as_deref(), Some("~/src/app/main.rs"));
        assert_eq!(frame.package.as_deref(), Some("~/app.exe"));
    }

    /// Item 8: errors past the cap never crowd out a panic.
    #[test]
    fn errors_past_the_cap_never_crowd_out_a_panic() {
        let cfg = ErrorsConfig {
            max_events_per_minute: 1,
            ..Default::default()
        };
        let panic_event = || Event {
            exception: vec![Exception {
                ty: "panic".into(),
                mechanism: Some(Mechanism {
                    ty: "panic".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }]
            .into(),
            ..Default::default()
        };
        let events = with_captured_events_options(
            || {
                sentry::capture_message("uses the minute's one slot", sentry::Level::Error);
                sentry::capture_message("dropped", sentry::Level::Error);
                sentry::capture_event(panic_event());
            },
            client_options(&cfg, || 7),
        );
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].exception.values[0].ty, "panic");
    }

    /// Final pass, item 3: panics have a cap of their own, counted apart.
    #[test]
    fn panics_have_their_own_cap() {
        let cfg = ErrorsConfig {
            max_events_per_minute: 2,
            ..Default::default()
        };
        let panic_event = || Event {
            exception: vec![Exception {
                ty: "panic".into(),
                mechanism: Some(Mechanism {
                    ty: "panic".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }]
            .into(),
            ..Default::default()
        };
        let events = with_captured_events_options(
            || {
                for _ in 0..3 {
                    sentry::capture_message("error", sentry::Level::Error);
                }
                for _ in 0..3 {
                    sentry::capture_event(panic_event());
                }
            },
            client_options(&cfg, || 7),
        );
        let panics = events.iter().filter(|e| is_panic(e)).count();
        assert_eq!((events.len() - panics, panics), (2, 2));
    }

    /// Final pass, item 4: numbers and nested values, and ids left whole.
    #[test]
    fn numbers_and_nested_values_need_an_allowed_scalar_key() {
        let hex = "4bf92f3577b34da6a3ce929d0e0e4736";
        let event = captured(Event {
            extra: Map::from([
                ("dob".to_owned(), 20_140_302.into()),
                ("count".to_owned(), 3.into()),
                ("flag".to_owned(), true.into()),
                (
                    "route".to_owned(),
                    Value::Object(
                        [("name".to_owned(), "Ada Obi".into())]
                            .into_iter()
                            .collect(),
                    ),
                ),
                ("path".to_owned(), Value::Array(vec!["Ada Obi".into()])),
                ("trace_id".to_owned(), hex.into()),
                ("span_id".to_owned(), "00f067aa0ba902b7".into()),
                ("job_id".to_owned(), format!("{hex} ada@x.ng").into()),
            ]),
            tags: Map::from([("request_id".to_owned(), hex.to_owned())]),
            ..Default::default()
        });
        let sent = json(&event);
        for leaked in ["20140302", "Ada Obi", "ada@x.ng"] {
            assert!(!sent.contains(leaked), "{leaked:?} was sent: {sent}");
        }
        let extra = &event.extra;
        assert_eq!(extra["count"], Value::from(3));
        assert_eq!(extra["flag"], Value::from(true));
        assert_eq!(extra["route"], Value::from(FILTERED));
        assert_eq!(extra["path"], Value::from(FILTERED));
        assert_eq!(extra["trace_id"], Value::from(hex));
        assert_eq!(extra["span_id"], Value::from("00f067aa0ba902b7"));
        assert_eq!(extra["job_id"], Value::from(format!("{hex} [email]")));
        assert_eq!(event.tags["request_id"], hex);
    }

    static BACKWARDS: AtomicU64 = AtomicU64::new(0);

    /// Item 8: a clock stepping back does not reopen the window.
    #[test]
    fn a_clock_going_backwards_does_not_reset_the_window() {
        let cfg = ErrorsConfig {
            max_events_per_minute: 2,
            ..Default::default()
        };
        let events = with_captured_events_options(
            || {
                BACKWARDS.store(10, Ordering::SeqCst);
                sentry::capture_message("one", sentry::Level::Error);
                sentry::capture_message("two", sentry::Level::Error);
                BACKWARDS.store(9, Ordering::SeqCst);
                sentry::capture_message("after the step back", sentry::Level::Error);
            },
            client_options(&cfg, || BACKWARDS.load(Ordering::SeqCst)),
        );
        assert_eq!(events.len(), 2);
    }
}
