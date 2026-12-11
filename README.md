# bjorst-telemetry

Tracing + OpenTelemetry bootstrap shared across Bjorst axum services.

A single `init` call installs a `tracing_subscriber` registry with an
`EnvFilter`, a stdout fmt layer that scrubs personal data from every value it
writes, and — optionally — a batched OTLP span exporter. The crate is backend-agnostic: Axiom is just an OTLP endpoint plus two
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

## Stdout is scrubbed

Since 0.3.0 every line the stdout layer writes has passed through `scrub`
(below), in every `LogFormat`: the message, every event field and every span
field, whether recorded with `%`, `?`, as a string, as an error (each error in
its source chain) or later with `Span::record`. Scrubbing is per value, as the
value is recorded, never over the finished line, so a JSON line stays valid
JSON whatever a value holds, and numbers and booleans keep their type. Field
names, the target, the level and span names are code and pass untouched.

`scrub` is idempotent: a call site that already wraps a value in `scrub` is
written exactly as it scrubbed it.

The JSON format keeps the shape of `tracing_subscriber`'s (`timestamp`,
`level`, `fields`, `target`, `span`, `spans`); event fields are now in name
order.

What the rules cannot recognise still reaches stdout: a name or a street
address in a message, a number logged as a number (a phone number as `u64`
is written as is), and anything under 32 hex or 40 base64url characters that
no key, scheme or URL marks as a secret.

## Metrics plumbing (feature `metrics`)

```toml
bjorst-telemetry = { version = "0.4", features = ["metrics"] }
```

Off by default. Everything is under `bjorst_telemetry::metrics`. The caller
installs the Prometheus recorder (it owns the process-global) and mounts the
pieces; nothing here knows a tenant, a route table or an app state.

| Item | What it does |
|---|---|
| `prometheus_builder()` | `PrometheusBuilder` with this crate's histogram buckets set (without them histograms render as summaries and `histogram_quantile` finds nothing). Chain `set_buckets_for_metric` for your own histograms, then `install_recorder()`. |
| `request_id_layers(router)` | Every request leaves with an `x-request-id`: the caller's if it is a hyphenated non-nil UUID (rewritten in lower case), else a fresh v4; echoed on the response. Layers added to `router` before the call run after it and see the id. `REQUEST_ID_HEADER` is exported. |
| `track_http` | `route_layer(from_fn(track_http))` records `http_request_duration_seconds{method,path,status}`; `path` is the matched route template, else `<unmatched>` (a raw path is never a label), `method` is one of the nine standard methods else `OTHER` (so a caller cannot mint series; Gakuin's own copy recorded any method string, a deliberate difference), `status` is `2xx`..`5xx` or `other`. `route_layer` is the intended mounting; with `.layer` every path is `<unmatched>`. |
| `metrics_route(allowlist, handle)` | `GET /metrics`. 403 unless the peer address is on the allowlist and the request carries none of `x-forwarded-for`, `x-forwarded-host`, `x-real-ip`, `forwarded` (a proxy's public callers all share its private address). An empty allowlist admits nobody. Needs `into_make_service_with_connect_info::<SocketAddr>()`. |
| `MetricsAllowEntry::parse_list("127.0.0.1,172.18.0.0/16")` | Allowlist entries: an address means itself, a CIDR block means its range; v4 never matches v6. A malformed entry is an `InvalidAllowEntry` error, never skipped. |
| `SqlxMetricsLayer::boxed_layer()` | For `init_with`: `db_query_duration_seconds{operation}` and `db_slow_queries_total{operation}` from sqlx's own timing events (`operation` is the verb, else `other`). |
| `record_cache_hit(cache)`, `record_cache_miss(cache)`, `register_cache_metrics(names)` | `cache_lookups_total{cache,result}` and `cache_miss_load_seconds{cache,outcome}`. A miss returns a `MissLoad` timer that records when dropped; call `.stored()` on it when the fill stored a value. Register your cache names once after installing the recorder so every series exists at zero. |

Metric names, labels and buckets are a contract with dashboards and alert
rules. Not in the crate: gauges that read the caller's own pools and caches
(`cache_entries`, `db_pool_*`), job metrics, and the names of the caller's caches.

## Error reporting (feature `errors`)

```toml
bjorst-telemetry = { version = "0.3", features = ["errors"] }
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
**before** sampling, so sampled-out events still count. Panics have a cap of
their own, the same number per minute, counted apart: a burst of errors never
crowds out a panic, and a panic any request can trigger still cannot flood the
host. Breadcrumbs are not counted. A clock that steps backwards does not reset
the window.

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

- it is a string, or a number of fewer than 10 digits, under a key on the
  allowlist (below, case-insensitive); or
- it is a boolean (any key that is not sensitive).

Anything else becomes `[filtered]`, including every object and array, under
any key. A kept string is still scrubbed. Default list:

`request_id trace_id span_id tenant_id user_id method path route status
status_code code kind error_kind queue job job_id attempt attempts count
duration_ms elapsed_ms latency_ms target module module_path file line version
release environment`

Under the id keys (`request_id`, `tenant_id`, `user_id`, `job_id`, `trace_id`,
`span_id`), and on the user id, a long hex or base64url run is the id and is
kept; e-mail addresses, phone numbers and the other rules still apply.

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
- a URL's credentials (`user:pass@`, up to the URL's last `@`, so a password
  holding `/ ? # @ :` goes whole) with nothing, and its query or fragment with
  `?[query]` / `#[fragment]`;
- in a URL's path, the first segment holding a run of 20 or more letters and
  digits that mixes upper case, lower case and digits (a capability URL, such
  as a push endpoint `https://fcm.googleapis.com/fcm/send/<id>:<token>`), and
  the rest of the path after it, with `[token]`; a UUID, a slug or a route
  name never matches;
- the values of a Postgres error detail, keeping the columns:
  `Key (full_name, dob)=([filtered]) already exists.`,
  `Failing row contains ([filtered]).`;
- the value after a sensitive key with `[filtered]`: always in `password=…`,
  `sid=…` and `"token": "…"`; in `Authorization: …` and `Cookie: …` to the end
  of the line; in any other `key: value` only when the value looks like a
  token (8 or more characters with no blank, not a plain lower-case word
  followed by more words), so `invalid token: signature expired` survives;
- `Bearer` plus 16 or more token characters, `Basic` credentials, JWTs (starting
  `eyJ`, padded or not), `sk_`/`pk_`/`rk_` + `live_`/`test_` keys, 32 or more hex
  digits and 40 or more mixed-case base64url characters with `[token]`;
- an e-mail address with `[email]`, whole: plus-tags, apostrophes, `&`,
  non-ASCII and quoted local parts, IDN domains, and `%40` or `%2540` for `@`;
- IPv4 and IPv6 addresses with `[ip]`;
- 10 to 15 digits (ASCII or Arabic-Indic), optionally led by `+`, grouped by
  spaces, hyphens, dots or brackets, `(0)` included, with `[phone]`
  (`+234 (0) 801 234 5678`, `0801.234.5678`, `(0801) 234-5678`,
  `guardian_08012345678`).

UUIDs, ISO timestamps, decimals, three-part versions, `a::b` paths and numbers
under ten digits are left alone. The rules err towards hiding: a bare
10-to-15-digit number (a Unix timestamp, a large id) becomes `[phone]`, a
four-part version (`1.2.3.4`) becomes `[ip]`, and a hex id of 32 or more digits
in free text becomes `[token]`. `scrub` is a single linear pass (1 MB of
adversarial input takes under 70 ms in a release build), needs no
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

### What can still leave

- Names and other free text in a message or an exception's text. The scrubber
  knows the shapes above, not a name or a street address.
- Personal values a service puts under an allowlisted key, such as `path` or
  `kind`: they are scrubbed for the shapes above and nothing more. Never put a
  name in a route path.
- Ids in URL paths (`/pupils/12345`), and the user, tenant and request ids,
  which are sent by design.
- Short secrets: under 32 hex or 40 base64url characters they are caught only
  after a sensitive key, `Bearer` or `Basic`.
- Postgres error details lose their values as described above; any other
  database message is only scrubbed.
- Machine context (OS, runtime, app versions), release and environment.

Hex ids in free text become `[token]`, so a trace id written into a message is
lost: put trace ids in fields (`trace_id`), not in messages.

Stdout is scrubbed (above); OTLP span attributes are not: run `scrub` over
any span field that may carry personal data if spans are exported. Attachments added to a scope, and
transactions from a span layer you add yourself, do not pass through
`before_send`; add neither.

## Notes

- Call `init` once, early. The OTLP batch exporter runs on a thread of its own,
  so no async runtime is needed.
- If the OTLP exporter fails to build, the service degrades to stdout-only
  instead of crashing.
- Hold the returned `TelemetryGuard` for the lifetime of the process. Dropping it
  shuts telemetry down and flushes pending spans.

## License

MIT
