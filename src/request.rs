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

/// Run `fut` with a Sentry scope of its own: tags `request_id` and
/// `tenant_id`, the user id (nothing else about the user), and the request's
/// breadcrumbs.
///
/// Sentry's current hub is per thread, and a tokio task moves between worker
/// threads, so anything put on a thread's hub is seen by whatever task that
/// thread polls next. The returned future installs a hub of its own around
/// every poll. That hub starts from an **empty** scope with the current client:
/// nothing on the worker thread's hub — another request's breadcrumbs, tags
/// set elsewhere — is carried into this request.
///
/// Breadcrumbs (`warn!`) are recorded only inside such a scope. A task the
/// request spawns runs outside it: its errors are still reported, with no
/// request's tags and no breadcrumbs, and its warnings are not recorded. To
/// give it this request's scope, wrap it too:
/// `tokio::spawn(with_request_scope(id, tenant, user, work))`.
///
/// The hub is built when this function is *called*, not when the future is
/// first polled: call it in the request's own task (a middleware).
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
        use sentry::{Hub, Scope};
        use std::sync::Arc;
        let hub = Arc::new(Hub::new(
            Hub::current().client(),
            Arc::new(Scope::default()),
        ));
        hub.configure_scope(|scope| apply(scope, request_id, tenant_id, user_id));
        async move {
            let mut fut = std::pin::pin!(fut);
            std::future::poll_fn(move |cx| {
                let _in_request = InRequest::enter();
                Hub::run(Arc::clone(&hub), || fut.as_mut().poll(cx))
            })
            .await
        }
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
    if let Some(tenant_id) = tenant_id {
        scope.set_tag("tenant_id", tenant_id);
    }
    scope.set_user(user_id.map(|id| sentry::User {
        id: Some(id.to_owned()),
        ..Default::default()
    }));
}

#[cfg(feature = "errors")]
thread_local! {
    /// How many request scopes this thread is polling inside, right now.
    static IN_REQUEST: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Whether the current thread is polling a [`with_request_scope`] future, so
/// the current hub is that request's own.
#[cfg(feature = "errors")]
pub(crate) fn in_request() -> bool {
    IN_REQUEST.with(|n| n.get() > 0)
}

/// Marks this thread as inside a request scope until dropped, panics included.
#[cfg(feature = "errors")]
pub(crate) struct InRequest(());

#[cfg(feature = "errors")]
impl InRequest {
    pub(crate) fn enter() -> Self {
        IN_REQUEST.with(|n| n.set(n.get() + 1));
        Self(())
    }
}

#[cfg(feature = "errors")]
impl Drop for InRequest {
    fn drop(&mut self) {
        IN_REQUEST.with(|n| n.set(n.get().saturating_sub(1)));
    }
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

    /// Item 4, the reviewer's scenario on one thread: request A's child task
    /// logs a warning; request B's error must not carry it, nor anything else
    /// already on the thread's hub; an unscoped event carries neither's tags.
    #[test]
    fn one_requests_breadcrumbs_never_reach_another_requests_event() {
        let events = with_captured_events_options(
            || {
                tracing::subscriber::with_default(subscriber(), || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .expect("runtime");
                    runtime.block_on(async {
                        with_request_scope("req-a", Some("tenant-a"), None, async {
                            tokio::spawn(async { tracing::warn!("marker-a from a's child") })
                                .await
                                .expect("child of a");
                            tracing::warn!("marker-a from a itself");
                        })
                        .await;
                        sentry::add_breadcrumb(sentry::Breadcrumb {
                            message: Some("marker-thread".into()),
                            ..Default::default()
                        });
                        // Whatever else sits on the thread's hub.
                        sentry::configure_scope(|scope| {
                            scope.set_tag("leaked", "from the thread");
                            scope.set_user(Some(sentry::User {
                                id: Some("user-leak".into()),
                                ..Default::default()
                            }));
                        });
                        with_request_scope("req-b", Some("tenant-b"), None, async {
                            tokio::spawn(async { tracing::error!("b's child failed") })
                                .await
                                .expect("child of b");
                            tracing::error!("b failed");
                        })
                        .await;
                        tracing::error!("unscoped");
                    });
                });
            },
            options(),
        );
        let find = |message: &str| {
            events
                .iter()
                .find(|e| e.message.as_deref() == Some(message))
                .unwrap_or_else(|| panic!("no event {message:?}"))
        };
        let crumbs = |e: &Event<'static>| -> Vec<String> {
            e.breadcrumbs
                .values
                .iter()
                .filter_map(|b| b.message.clone())
                .collect()
        };
        let b = find("b failed");
        assert_eq!(tag(b, "request_id"), Some("req-b"));
        assert_eq!(tag(b, "tenant_id"), Some("tenant-b"));
        assert!(crumbs(b).is_empty(), "b carried {:?}", crumbs(b));
        assert!(
            !b.tags.contains_key("leaked"),
            "b inherited the thread's tags"
        );
        assert!(b.user.is_none(), "b inherited the thread's user");
        // A task spawned inside a request gets no request's scope at all.
        let child = find("b's child failed");
        assert_eq!(tag(child, "request_id"), None);
        assert_eq!(tag(child, "tenant_id"), None);
        assert!(
            crumbs(child).iter().all(|c| !c.contains("marker-a")),
            "{:?}",
            crumbs(child)
        );
        let unscoped = find("unscoped");
        assert_eq!(tag(unscoped, "request_id"), None);
        assert_eq!(tag(unscoped, "tenant_id"), None);
        assert!(crumbs(unscoped).iter().all(|c| !c.contains("marker-a")));
    }

    /// Item 7: `warn!` is a breadcrumb, `info!` is not.
    #[test]
    fn only_warnings_become_breadcrumbs() {
        let events = with_captured_events_options(
            || {
                tracing::subscriber::with_default(subscriber(), || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .expect("runtime");
                    runtime.block_on(with_request_scope("req-1", None, None, async {
                        tracing::info!("cache miss");
                        tracing::warn!("slow query");
                        tracing::error!("then it failed");
                    }));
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
        assert_eq!(crumbs, ["slow query"]);
    }
}
