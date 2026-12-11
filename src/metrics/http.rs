//! HTTP timing and the `/metrics` route with its IP allowlist.

use std::{
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::Instant,
};

use axum::{
    body::Body,
    extract::{ConnectInfo, MatchedPath, Request},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, MethodRouter},
};
use ipnet::IpNet;
use metrics_exporter_prometheus::PrometheusHandle;

/// Records `http_request_duration_seconds` with `method`, `path` and `status`
/// (`2xx`..`5xx`, else `other`). `path` is the matched route's template, or
/// `<unmatched>`: a raw path carries ids and names and is never a label.
/// `method` is one of the nine standard methods, else `OTHER`.
///
/// `route_layer` is the intended mounting, so `MatchedPath` exists:
/// `.route_layer(from_fn(track_http))`. Mounted with `.layer`, every request
/// is `<unmatched>`.
pub async fn track_http(
    method: Method,
    matched_path: Option<MatchedPath>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let start = Instant::now();
    let path = matched_path
        .as_ref()
        .map_or("<unmatched>", |p| p.as_str())
        .to_owned();
    let method = match method {
        Method::GET
        | Method::HEAD
        | Method::POST
        | Method::PUT
        | Method::PATCH
        | Method::DELETE
        | Method::OPTIONS
        | Method::CONNECT
        | Method::TRACE => method.as_str().to_owned(),
        _ => "OTHER".to_owned(),
    };

    let response = next.run(req).await;

    let elapsed = start.elapsed().as_secs_f64();
    let status_class = match response.status().as_u16() {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    };

    ::metrics::histogram!(
        "http_request_duration_seconds",
        "method" => method,
        "path" => path,
        "status" => status_class,
    )
    .record(elapsed);

    response
}

/// One entry of a `/metrics` allowlist: an address, or a block of them.
///
/// A bare address means exactly itself. A block (anything containing `/`) is
/// a CIDR range, because a scraper on a Docker network has no fixed address.
/// A v4 address is never matched by a v6 block, and the reverse: an
/// IPv4-mapped v6 peer is a different address from the v4 one it wraps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricsAllowEntry {
    Addr(IpAddr),
    Net(IpNet),
}

/// An allowlist entry that is neither an address nor a CIDR block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidAllowEntry(pub String);

impl std::fmt::Display for InvalidAllowEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "metrics allowlist entry '{}' is neither an IP address nor a CIDR block",
            self.0
        )
    }
}

impl std::error::Error for InvalidAllowEntry {}

impl MetricsAllowEntry {
    fn parse(raw: &str) -> Option<Self> {
        if raw.contains('/') {
            IpNet::from_str(raw).ok().map(Self::Net)
        } else {
            IpAddr::from_str(raw).ok().map(Self::Addr)
        }
    }

    /// Parses a comma-separated allowlist. A malformed entry is an error, not
    /// a skipped line: dropped silently it would leave a scraper that gets a
    /// 403 and an allowlist that looks right.
    pub fn parse_list(raw: &str) -> Result<Vec<Self>, InvalidAllowEntry> {
        raw.split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| Self::parse(entry).ok_or_else(|| InvalidAllowEntry(entry.to_owned())))
            .collect()
    }

    /// Whether this entry admits `peer`.
    #[must_use]
    pub fn admits(&self, peer: IpAddr) -> bool {
        match self {
            Self::Addr(addr) => *addr == peer,
            Self::Net(net) => net.contains(&peer),
        }
    }
}

/// Whether a request reached the service through a reverse proxy.
///
/// The allowlist reads the peer address, and behind a proxy the peer of every
/// public request is the proxy, on a private address: an allowlist broad
/// enough to admit a scraper then admits the internet. A proxy adds a
/// forwarding header that the caller cannot remove; a scraper on the stack's
/// own network sends none.
fn came_through_a_proxy(headers: &HeaderMap) -> bool {
    [
        "x-forwarded-for",
        "x-forwarded-host",
        "x-real-ip",
        "forwarded",
    ]
    .iter()
    .any(|name| headers.contains_key(*name))
}

/// The `GET /metrics` handler: renders `handle` to a caller whose peer address
/// `allowlist` admits and whose request carries no forwarding header; every
/// other caller gets 403, an empty list admits nobody. The server must be
/// built with `into_make_service_with_connect_info::<SocketAddr>()`.
pub fn metrics_route<S: Clone + Send + Sync + 'static>(
    allowlist: Vec<MetricsAllowEntry>,
    handle: PrometheusHandle,
) -> MethodRouter<S> {
    let allowlist: Arc<[MetricsAllowEntry]> = allowlist.into();
    get(
        move |ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap| {
            let allowlist = Arc::clone(&allowlist);
            let handle = handle.clone();
            async move {
                if came_through_a_proxy(&headers)
                    || !allowlist.iter().any(|allowed| allowed.admits(peer.ip()))
                {
                    return StatusCode::FORBIDDEN.into_response();
                }
                (
                    [(
                        header::CONTENT_TYPE,
                        "text/plain; version=0.0.4; charset=utf-8",
                    )],
                    handle.render(),
                )
                    .into_response()
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::prometheus_builder;
    use axum::{middleware::from_fn, Router};
    use tower::ServiceExt as _;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_cidr_block_admits_the_addresses_inside_it_and_no_others() {
        let list = MetricsAllowEntry::parse_list("172.18.0.0/16").unwrap();
        assert!(list[0].admits(ip("172.18.0.7")));
        assert!(list[0].admits(ip("172.18.9.211")));
        assert!(!list[0].admits(ip("172.19.0.7")));
    }

    #[test]
    fn a_bare_address_means_exactly_itself() {
        let list = MetricsAllowEntry::parse_list("127.0.0.1,::1").unwrap();
        assert!(list[0].admits(ip("127.0.0.1")));
        assert!(!list[0].admits(ip("127.0.0.2")));
        assert!(list[1].admits(ip("::1")));
    }

    #[test]
    fn a_block_never_reaches_across_address_families() {
        let v4 = MetricsAllowEntry::parse_list("10.0.0.0/8").unwrap();
        assert!(!v4[0].admits(ip("::ffff:10.0.0.1")));
        let v6 = MetricsAllowEntry::parse_list("fd00::/8").unwrap();
        assert!(!v6[0].admits(ip("10.0.0.1")));
        assert!(v6[0].admits(ip("fd00::1")));
    }

    #[test]
    fn a_malformed_entry_is_an_error_not_a_skipped_line() {
        let err = MetricsAllowEntry::parse_list("172.18.0.0/16, not-an-address").unwrap_err();
        assert_eq!(err, InvalidAllowEntry("not-an-address".into()));
        assert!(MetricsAllowEntry::parse_list("172.18.0.0/64").is_err());
    }

    async fn scrape(allowlist: &str, peer: [u8; 4], forwarded: Option<&str>) -> StatusCode {
        let recorder = prometheus_builder().build_recorder();
        let app: Router = Router::new().route(
            "/metrics",
            metrics_route(
                MetricsAllowEntry::parse_list(allowlist).unwrap(),
                recorder.handle(),
            ),
        );
        let mut request = Request::builder().uri("/metrics");
        if let Some(name) = forwarded {
            request = request.header(name, "203.0.113.9");
        }
        let mut request = request.body(Body::empty()).unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((peer, 40000))));
        app.oneshot(request).await.unwrap().status()
    }

    #[tokio::test]
    async fn an_allowlisted_peer_is_served() {
        assert_eq!(
            scrape("127.0.0.1", [127, 0, 0, 1], None).await,
            StatusCode::OK
        );
        assert_eq!(
            scrape("172.18.0.0/16", [172, 18, 4, 9], None).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_peer_off_the_allowlist_is_refused() {
        assert_eq!(
            scrape("127.0.0.1", [10, 0, 0, 5], None).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            scrape("", [127, 0, 0, 1], None).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn a_forwarded_request_is_refused_from_an_allowlisted_peer() {
        for header in [
            "x-forwarded-for",
            "x-forwarded-host",
            "x-real-ip",
            "forwarded",
        ] {
            assert_eq!(
                scrape("127.0.0.1", [127, 0, 0, 1], Some(header)).await,
                StatusCode::FORBIDDEN,
                "{header} marks a forwarded request"
            );
        }
    }

    #[tokio::test]
    async fn timing_is_recorded_with_the_route_template_as_path() {
        let recorder = prometheus_builder().build_recorder();
        let handle = recorder.handle();
        let app: Router = Router::new()
            .route("/students/{id}", get(|| async { StatusCode::NOT_FOUND }))
            .route_layer(from_fn(track_http));
        // The recorder is thread-local for the call, so drive the future on
        // this thread.
        let _guard = ::metrics::set_default_local_recorder(&recorder);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/students/42")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let rendered = handle.render();
        assert!(
            rendered.contains(
                r#"http_request_duration_seconds_count{method="GET",path="/students/{id}",status="4xx"} 1"#
            ),
            "got:\n{rendered}"
        );
        assert!(
            rendered.contains(r#"http_request_duration_seconds_bucket{method="GET",path="/students/{id}",status="4xx",le="0.005"}"#),
            "no bucket series:\n{rendered}"
        );
    }

    async fn render_after(app: Router, method: &str, uri: &str) -> String {
        let recorder = prometheus_builder().build_recorder();
        let handle = recorder.handle();
        let _guard = ::metrics::set_default_local_recorder(&recorder);
        app.oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        handle.render()
    }

    #[tokio::test]
    async fn an_unmatched_path_is_labelled_unmatched_and_never_recorded_raw() {
        let app: Router = Router::new()
            .route("/s/{id}", get(|| async { "ok" }))
            .layer(from_fn(track_http));
        let rendered = render_after(app, "GET", "/nope/ada@example.com").await;
        assert!(
            rendered.contains(r#"path="<unmatched>""#),
            "got:\n{rendered}"
        );
        assert!(
            !rendered.contains("ada@example.com"),
            "raw path leaked:\n{rendered}"
        );
        assert!(!rendered.contains("/nope"), "raw path leaked:\n{rendered}");
    }

    #[tokio::test]
    async fn a_non_standard_method_is_labelled_other() {
        let app: Router = Router::new()
            .route("/s/{id}", axum::routing::any(|| async { "ok" }))
            .route_layer(from_fn(track_http));
        let rendered = render_after(app.clone(), "FOOBAR", "/s/1").await;
        assert!(rendered.contains(r#"method="OTHER""#), "got:\n{rendered}");
        assert!(!rendered.contains("FOOBAR"), "got:\n{rendered}");
        let rendered = render_after(app, "DELETE", "/s/1").await;
        assert!(rendered.contains(r#"method="DELETE""#), "got:\n{rendered}");
    }

    #[tokio::test]
    async fn http_buckets_are_the_documented_list() {
        let app: Router = Router::new()
            .route("/s", get(|| async { "ok" }))
            .route_layer(from_fn(track_http));
        let rendered = render_after(app, "GET", "/s").await;
        let bounds: Vec<&str> = rendered
            .lines()
            .filter(|l| l.starts_with("http_request_duration_seconds_bucket"))
            .filter_map(|l| l.split(r#"le=""#).nth(1)?.split('"').next())
            .collect();
        assert_eq!(
            bounds,
            [
                "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10",
                "+Inf"
            ]
        );
    }
}
