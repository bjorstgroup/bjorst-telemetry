# bjorst-telemetry

Tracing + OpenTelemetry bootstrap shared across Bjorst axum services.

A single `init` call installs a `tracing_subscriber` registry with an
`EnvFilter`, a stdout fmt layer, and — optionally — a batched OTLP span
exporter. The crate is backend-agnostic: Axiom is just an OTLP endpoint plus two
headers, so vendor specifics stay in the caller.

## Usage

```rust
use bjorst_telemetry::{init, LogFormat, OtlpConfig, TelemetryConfig};

#[tokio::main]
async fn main() {
    let _guard = init(TelemetryConfig {
        service_name: "my-api".into(),
        env_filter: "info,sqlx=warn,h2=warn".into(),
        log_format: LogFormat::Json,
        // None => stdout-only. Some(..) => also export spans over OTLP.
        otlp: Some(OtlpConfig {
            endpoint: "https://api.axiom.co/v1/traces".into(),
            headers: vec![
                ("Authorization".into(), format!("Bearer {token}")),
                ("X-Axiom-Dataset".into(), dataset),
            ],
        }),
    });

    // run the server; `_guard` flushes the final span batch on drop.
}
```

## Error reporting (feature `errors`)

```toml
bjorst-telemetry = { version = "0.2", features = ["errors"] }
```

Off by default. With the feature, `TelemetryConfig` gains
`errors: Option<ErrorsConfig>`; without it the struct is unchanged, so existing
callers compile as they are. When `errors` is `Some` with a DSN, `init` starts a
Sentry-protocol client (any compatible host): panics are captured,
`tracing::error!` becomes a reported event, and `warn!`/`info!` become
breadcrumbs attached to the next event. `debug!`/`trace!` are ignored. These two
layers carry their own level filter, so `env_filter` does not narrow them. No spans
or transactions are sent (traces go over OTLP), `send_default_pii` is off, and
the returned guard waits at most 2 seconds on drop for queued events.

With `dsn` `None` or blank nothing is started, nothing is sent, and no panic
hook is installed. An unparseable DSN logs one error (without the DSN) and
reporting stays off.

A service reads these from its environment and passes them in:

| Env | Field |
|---|---|
| `SENTRY_DSN` | `ErrorsConfig::dsn` |
| `SENTRY_ENVIRONMENT` | `ErrorsConfig::environment` |
| `SENTRY_RELEASE` (optional) | `ErrorsConfig::release` |

`sample_rate` (default 1.0) keeps that fraction of events.
`max_events_per_minute` (default 60) caps events per wall-clock minute: past
it, events are dropped until the minute rolls over. Breadcrumbs are not counted.
The cap is applied before sampling, so sampled-out events still count.

### What leaves the process

Every event and breadcrumb passes through a scrubber that cannot be switched off.

| Part | Removed | Kept |
|---|---|---|
| Request | cookies, query string, body, env (`REMOTE_ADDR`), URL credentials and fragment; headers whose name contains `auth`, `cookie`, `token`, `secret`, `passw`, `api-key`/`apikey`, `session` or `credential`, plus `X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `Referer` | method, URL path (scrubbed), other headers (values scrubbed) |
| User | email, username, IP address, every other field | `id` |
| `server_name` | always dropped | |
| Stack frames | local variables (`vars`) | function, file, line |
| Response context | cookies, body, the headers above | status, other headers |
| Any map (extra, breadcrumb data, contexts, tags) | the value under a key matching the header names above, replaced by `[filtered]` | other values, scrubbed |

"Scrubbed" means `bjorst_telemetry::scrub` runs over the string: message,
log entry, exception values, mechanism, breadcrumb messages and data, extra,
tag values, context strings, transaction, culprit. It replaces

- an e-mail address (plus-tags and subdomains included) with `[email]`;
- `Bearer <credential>` and anything JWT-shaped (three or more base64url
  segments whose header starts `ey`/`ew`) with `[token]`;
- 10 to 15 digits, optionally led by `+`, grouped by single spaces or hyphens,
  with `[phone]` (`+2348012345678`, `0801 234 5678`, `080-1234-5678`).

UUIDs, ISO timestamps, decimals, versions and numbers under ten digits are left
alone. A bare 10-to-15-digit number (a Unix timestamp, a large id) is redacted:
the rule errs towards hiding. `scrub` needs no feature and returns
`Cow::Borrowed` when nothing changed, so use it on fields you log yourself.

### Wiring an axum service

```rust
let _telemetry = init(TelemetryConfig {
    errors: Some(ErrorsConfig {
        dsn: std::env::var("SENTRY_DSN").ok(),
        environment: std::env::var("SENTRY_ENVIRONMENT").unwrap_or_default(),
        ..Default::default()
    }),
    ..base_config() // service_name, env_filter, log_format, otlp
});
let app = router
    .layer(middleware::from_fn(|req: Request, next: Next| async move {
        let (id, tenant, user) = request_identity(&req); // yours: header, session
        with_request_scope(&id, tenant.as_deref(), user.as_deref(), next.run(req)).await
    }))
    .layer(TraceLayer::new_for_http().make_span_with(|req: &Request| {
        request_span(&request_id(req), req.method().as_str(), req.uri().path())
    }));
```

Call `init` first in `main`, before the runtime runs anything that logs.

### Request scopes and async tasks

Sentry keeps its current hub per thread, and a tokio task moves between worker
threads, so a tag set with `sentry::configure_scope` in one request is seen by
whatever request that thread polls next. `with_request_scope` forks a hub
(`Hub::new_from_top(Hub::current())`) when it is called, sets the tags on it,
and installs it around every poll of the request's future (`bind_hub`). Tags,
user and breadcrumbs then stay with that request.

- Call `with_request_scope` in the request's own task (a middleware, as above).
- Call `set_request_scope` only inside it; outside one it tags the worker
  thread's hub, and every later event from that thread.
- A task the request spawns has no request scope unless you bind one:
  `tokio::spawn(work.bind_hub(sentry::Hub::current()))`.

Without the feature, `set_request_scope` is a no-op and `with_request_scope`
returns the future unchanged, so callers need no `cfg`.

### What this does not do

- It does not scrub structured log output going to stdout or OTLP. Run `scrub`
  over any field you log that may carry personal data.
- It cannot recognise a bare personal name, an address, or a phone number
  written with brackets (`(0801) 234 5678`) or dots.
- It does not strip query strings from URLs inside free text or map values, only
  from `request`; a URL in a log message keeps its query, with emails, tokens
  and phone numbers in it scrubbed.
- Attachments added to a scope, and transactions from a span layer you add
  yourself, do not pass through `before_send`. Add neither.

## Notes

- Call `init` once, early, inside a Tokio runtime (the OTLP batch exporter spawns
  on `runtime::Tokio`).
- If the OTLP exporter fails to build, the service degrades to stdout-only
  instead of crashing.
- Hold the returned `TelemetryGuard` for the lifetime of the process. Dropping it
  shuts telemetry down and flushes pending spans.

## License

MIT
