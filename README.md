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

Off by default. `TelemetryConfig` is unchanged from 0.1.0; error reporting is
configured through a separate `ErrorsConfig` passed to `init_with_errors`
(`init` and `init_with` call it with `ErrorsConfig::default()`, which reports
nothing). `ErrorsConfig` exists with or without the feature, so callers need no
`cfg`.

With the feature and a DSN, `init_with_errors` starts a Sentry-protocol client
(any compatible host):

- panics are captured;
- `tracing::error!` becomes a reported event;
- `tracing::warn!` inside a request scope becomes a breadcrumb on that
  request's next event. `info!`, `debug!` and `trace!` are never recorded, and
  the layers keep a static `WARN`/`ERROR` level hint, so they do not switch on
  `debug!`/`trace!` callsites that `env_filter` disabled.

No spans or transactions are sent (traces go over OTLP), `send_default_pii` is
off, and the returned guard waits at most 2 seconds on drop for queued events.

With `dsn` `None` or blank nothing is started, nothing is sent, and no panic
hook is installed. An unparseable DSN logs one error (without the DSN) and
reporting stays off. Built **without** the feature, a non-empty DSN logs one
warning, "built without the `errors` feature; errors are not reported".

A second `init*` call panics before it starts a client, so the first client
stays bound.

A service reads these from its environment and passes them in:

| Env | Field |
|---|---|
| `SENTRY_DSN` | `ErrorsConfig::dsn` |
| `SENTRY_ENVIRONMENT` | `ErrorsConfig::environment` |
| `SENTRY_RELEASE` (optional) | `ErrorsConfig::release` |

`sample_rate` (default 1.0) keeps that fraction of events.
`max_events_per_minute` (default 60) caps events per wall-clock minute: past
it, events are dropped until the minute rolls over. The cap is applied
**before** sampling, so sampled-out events still count. Panics are exempt and
always sent. Breadcrumbs are not counted. A clock that steps backwards does not
reset the window.

### What leaves the process

> **Warning: the formatted message text is sent.** `error!("no pupil {name}")`
> sends the message with `name` interpolated. The scrubber below removes
> addresses, tokens, phone numbers, IPs and URL queries from it, but it cannot
> recognise a name, a street address or any other free-form personal fact. A
> name interpolated into a message **will leave**. Log personal data as a
> field, not in the message: fields outside the allowlist are replaced.

Every event and breadcrumb passes through a scrubber that cannot be switched
off.

**Field values pass an allowlist.** In the tracing-fields context (the fields of
an `error!`/`warn!` call), breadcrumb data, `extra`, tags, trace and OTel
context data, the `other` maps of the device, OS, runtime, app, browser and GPU
contexts, and exception mechanism data, a value is kept only when:

- its key is on the allowlist (below, case-insensitive), or
- it is a boolean, or a number of fewer than 10 digits (any key).

Anything else becomes `[filtered]`. A kept string is still scrubbed. Arrays and
objects are checked element by element. Default list:

`request_id tenant_id user_id method path route status status_code code kind
error_kind queue job job_id attempt attempts count duration_ms elapsed_ms
latency_ms target module module_path file line version release environment`

`ErrorsConfig::allowed_fields` adds keys to it. It cannot admit a sensitive key:
a name containing `auth`, `cookie`, `token`, `secret`, `passw`, `api-key`,
`apikey`, `session` or `credential`, or exactly `sid`, `x-forwarded-for`,
`forwarded`, `x-real-ip`, `x-client-ip`, `true-client-ip`, `cf-connecting-ip`,
`referer` or `referrer`, is always `[filtered]`. Contexts of a kind the scrubber
does not know are emptied.

| Part | Removed | Kept |
|---|---|---|
| Request | cookies, query string, body, env (`REMOTE_ADDR`), URL credentials, query and fragment; headers with a sensitive name (above) | method, URL path (percent-decoded, then scrubbed), other headers (values scrubbed) |
| User | email, username, IP address, every other field | `id` |
| `server_name`, `template`, debug images | always dropped | |
| Device context | device name | other allowlisted fields |
| Exception mechanism | help link | type and description (scrubbed), allowlisted data |
| Stack frames | local variables, source context lines | function, symbol, module, package, file and path (scrubbed; a home-directory prefix becomes `~/`), line |
| Response context | cookies, body, sensitive headers | status, other headers |

Every other string on the event is scrubbed: message and log-entry parameters,
exception type, value and module, thread names, breadcrumb type, category and
message, fingerprint, culprit, transaction, logger, module versions, trace
operation and description. Release, dist and environment are sent as
configured.

"Scrubbed" means `bjorst_telemetry::scrub` runs over the string. It replaces

- a home-directory prefix (`/Users/x/`, `/home/x/`, `C:\Users\x\`) with `~/`;
- a URL's credentials (`user:pass@`) with nothing, and its query or fragment
  with `?[query]` / `#[fragment]`;
- the value after a sensitive key (`password=…`, `"token": "…"`,
  `Authorization: …`, `sid=…`) with `[filtered]`;
- `Bearer` plus 16 or more token characters, `Basic` credentials, JWTs (starting
  `eyJ`, padded or not), `sk_`/`pk_`/`rk_` + `live_`/`test_` keys, 32 or more hex
  digits and 40 or more mixed-case base64url characters with `[token]`;
- an e-mail address with `[email]`, whole: plus-tags, apostrophes, `&`,
  non-ASCII and quoted local parts, IDN domains, and `%40` for `@`;
- IPv4 and IPv6 addresses with `[ip]`;
- 10 to 15 digits (ASCII or Arabic-Indic), optionally led by `+`, grouped by
  spaces, hyphens, dots or brackets, `(0)` included, with `[phone]`
  (`+234 (0) 801 234 5678`, `0801.234.5678`, `(0801) 234-5678`).

UUIDs, ISO timestamps, decimals, versions, `a::b` paths and numbers under ten
digits are left alone. A bare 10-to-15-digit number (a Unix timestamp, a large
id) is redacted: the rule errs towards hiding. `scrub` is a single linear pass
(1 MB of adversarial input takes under 60 ms in a release build), needs no
feature, and returns `Cow::Borrowed` when nothing changed, so use it on fields
you log yourself.

### Wiring an axum service

```rust
let _telemetry = init_with_errors(
    base_config(), // service_name, env_filter, log_format, otlp
    ErrorsConfig {
        dsn: std::env::var("SENTRY_DSN").ok(),
        environment: std::env::var("SENTRY_ENVIRONMENT").unwrap_or_default(),
        ..Default::default()
    },
    Vec::new(),
);
let app = router
    .layer(middleware::from_fn(|req: Request, next: Next| async move {
        let (id, tenant, user) = request_identity(&req); // yours: header, session
        with_request_scope(&id, tenant.as_deref(), user.as_deref(), next.run(req)).await
    }))
    .layer(TraceLayer::new_for_http().make_span_with(|req: &Request| {
        request_span(&request_id(req), req.method().as_str(), req.uri().path())
    }));
```

Call it first in `main`, before the runtime runs anything that logs.

### Request scopes and async tasks

Sentry keeps its current hub per thread, and a tokio task moves between worker
threads, so anything set on a thread's hub is seen by whatever that thread polls
next. `with_request_scope` therefore builds a new hub from the client and a
fresh, **empty** scope (nothing is copied from the thread it was called on),
sets `request_id`, `tenant_id` and the user id on it, and installs it around
every poll of the request's future. Tags, user and breadcrumbs stay with that
request. There is no API to set request tags outside it.

- Call `with_request_scope` in the request's own task (a middleware, as above).
- A task the request spawns with `tokio::spawn` runs **outside** the scope: its
  errors are reported with no request tags and no breadcrumbs, and its warnings
  are not recorded. To give it the request's scope, wrap it:
  `tokio::spawn(with_request_scope(&id, tenant, user, work))`.

Without the feature `with_request_scope` returns the future unchanged.

### What this does not do

- It does not scrub structured log output going to stdout or OTLP. Run `scrub`
  over any field you log that may carry personal data.
- It cannot recognise a bare personal name or a street address, in a message,
  an exception value or an allowlisted string field.
- Short secrets (under 32 hex or 40 base64url characters) are only caught after
  a sensitive key or `Bearer`/`Basic`.
- Ids in URL paths (`/pupils/12345`) are kept; user, tenant and request ids are
  sent by design.
- Machine context (OS, runtime, app versions) is sent.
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
