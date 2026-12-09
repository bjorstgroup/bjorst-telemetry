//! Per-request context: a tracing span for every log line, and, with the
//! `errors` feature, a Sentry scope that cannot leak into another request.

use std::future::Future;

use crate::scrub::scrub;

/// An `info` span named `request` carrying `request_id`, `method` and `path`,
/// so every log line inside it carries the request id. A query string, if one
/// was passed in `path`, is cut off and the rest is [`scrub`]bed.
///
/// Built for `tower_http::trace::TraceLayer::make_span_with`.
pub fn request_span(request_id: &str, method: &str, path: &str) -> tracing::Span {
    let path = path.split('?').next().unwrap_or_default();
    let path = scrub(path);
    tracing::info_span!("request", request_id, method, path = %path)
}

/// Set tags `request_id` and `tenant_id`, and the user id (nothing else about
/// the user), on the current Sentry scope.
///
/// Call it only inside [`with_request_scope`]: outside one, the current scope
/// is the worker thread's, and the tags stay on every later event from that
/// thread, whichever request raises it.
#[cfg(feature = "errors")]
pub fn set_request_scope(request_id: &str, tenant_id: Option<&str>, user_id: Option<&str>) {
    sentry::configure_scope(|scope| apply(scope, request_id, tenant_id, user_id));
}

/// Without the `errors` feature there is no scope: a no-op, so callers need no
/// `cfg`.
#[cfg(not(feature = "errors"))]
pub fn set_request_scope(_request_id: &str, _tenant_id: Option<&str>, _user_id: Option<&str>) {}

/// Run `fut` on a Sentry hub of its own, forked from the current one, with
/// [`set_request_scope`]'s tags already set.
///
/// Sentry's current hub is per thread, and a tokio task moves between worker
/// threads: a tag set on the thread's hub is seen by whatever task that thread
/// polls next. The returned future installs its own hub around every poll, so
/// tags, user and breadcrumbs stay with this request.
///
/// The hub is forked when this function is *called*, not when the future is
/// first polled: call it in the request's own task (a middleware), and bind
/// `sentry::Hub::current()` to any task the request spawns, or that task
/// reports without the request's tags.
///
/// Without the `errors` feature it returns `fut` unchanged.
pub fn with_request_scope<F: Future>(
    request_id: &str,
    tenant_id: Option<&str>,
    user_id: Option<&str>,
    fut: F,
) -> impl Future<Output = F::Output> {
    #[cfg(feature = "errors")]
    {
        use sentry::{Hub, SentryFutureExt};
        let hub = Hub::new_from_top(Hub::current());
        hub.configure_scope(|scope| apply(scope, request_id, tenant_id, user_id));
        fut.bind_hub(hub)
    }
    #[cfg(not(feature = "errors"))]
    {
        let _ = (request_id, tenant_id, user_id);
        fut
    }
}

#[cfg(feature = "errors")]
fn apply(
    scope: &mut sentry::Scope,
    request_id: &str,
    tenant_id: Option<&str>,
    user_id: Option<&str>,
) {
    scope.set_tag("request_id", request_id);
    match tenant_id {
        Some(tenant_id) => scope.set_tag("tenant_id", tenant_id),
        None => scope.remove_tag("tenant_id"),
    }
    scope.set_user(user_id.map(|id| sentry::User {
        id: Some(id.to_owned()),
        ..Default::default()
    }));
}

#[cfg(all(test, feature = "errors"))]
mod tests {
    use super::*;
    use crate::errors::tests_support::{options, subscriber};
    use sentry::protocol::Event;
    use sentry::test::with_captured_events_options;

    fn tag<'a>(event: &'a Event<'static>, name: &str) -> Option<&'a str> {
        event.tags.get(name).map(String::as_str)
    }

    #[test]
    fn an_error_log_in_a_request_becomes_one_scoped_scrubbed_event() {
        let events = with_captured_events_options(
            || {
                tracing::subscriber::with_default(subscriber(), || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .expect("runtime");
                    runtime.block_on(with_request_scope(
                        "req-1",
                        Some("tenant-a"),
                        Some("user-7"),
                        async {
                            let span = request_span("req-1", "GET", "/pupils/42?email=a@b.ng");
                            let _entered = span.enter();
                            tracing::error!("could not mail parent ada@example.com");
                        },
                    ));
                });
            },
            options(),
        );
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(tag(event, "request_id"), Some("req-1"));
        assert_eq!(tag(event, "tenant_id"), Some("tenant-a"));
        let user = event.user.as_ref().expect("user");
        assert_eq!(user.id.as_deref(), Some("user-7"));
        assert_eq!(
            event.message.as_deref(),
            Some("could not mail parent [email]")
        );
    }

    #[test]
    fn a_warning_is_a_breadcrumb_not_an_event() {
        let events = with_captured_events_options(
            || {
                tracing::subscriber::with_default(subscriber(), || {
                    tracing::warn!("slow query for ada@example.com");
                    tracing::info!("cache miss");
                    tracing::debug!("not recorded at all");
                    tracing::error!("then it failed");
                });
            },
            options(),
        );
        assert_eq!(events.len(), 1);
        let crumbs: Vec<&str> = events[0]
            .breadcrumbs
            .values
            .iter()
            .filter_map(|b| b.message.as_deref())
            .collect();
        assert_eq!(crumbs, ["slow query for [email]", "cache miss"]);
    }

    #[test]
    fn concurrent_requests_never_see_each_others_tags() {
        let mut events = with_captured_events_options(
            || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .build()
                    .expect("runtime");
                runtime.block_on(async {
                    let (a_set, a_wait) = tokio::sync::oneshot::channel::<()>();
                    let (b_set, b_wait) = tokio::sync::oneshot::channel::<()>();
                    // Each task sets its scope, then waits until the other has
                    // set its own before reporting: both scopes are live at once.
                    let a = tokio::spawn(with_request_scope(
                        "req-a",
                        Some("t-a"),
                        Some("u-a"),
                        async move {
                            let _ = a_set.send(());
                            let _ = b_wait.await;
                            sentry::capture_message("from a", sentry::Level::Error);
                        },
                    ));
                    let b = tokio::spawn(with_request_scope("req-b", None, None, async move {
                        let _ = b_set.send(());
                        let _ = a_wait.await;
                        sentry::capture_message("from b", sentry::Level::Error);
                    }));
                    a.await.expect("task a");
                    b.await.expect("task b");
                });
                sentry::capture_message("outside", sentry::Level::Error);
            },
            options(),
        );
        events.sort_by(|x, y| x.message.cmp(&y.message));
        let seen: Vec<_> = events
            .iter()
            .map(|e| {
                (
                    e.message.as_deref().unwrap_or_default(),
                    tag(e, "request_id"),
                    tag(e, "tenant_id"),
                    e.user.as_ref().and_then(|u| u.id.as_deref()),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                ("from a", Some("req-a"), Some("t-a"), Some("u-a")),
                ("from b", Some("req-b"), None, None),
                ("outside", None, None, None),
            ]
        );
    }
}
