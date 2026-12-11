//! The request id: minted, never chosen by the caller, echoed on the response.

use axum::{
    extract::Request,
    http::{HeaderName, HeaderValue},
    middleware::{from_fn, Next},
    response::Response,
    Router,
};
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use uuid::Uuid;

/// The header a request's id travels in, both ways.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Removes a client's `x-request-id` unless it is a hyphenated, non-nil UUID,
/// so the layer behind this mints one; a kept id is rewritten in lower case.
/// The id is written into every log line and every error report: a caller
/// must not choose that text.
pub async fn drop_foreign_request_id(mut request: Request, next: Next) -> Response {
    let kept = request
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(kept_request_id)
        .and_then(|id| HeaderValue::from_str(&id).ok());
    match kept {
        Some(value) => {
            request.headers_mut().insert(REQUEST_ID_HEADER, value);
        }
        None => {
            request.headers_mut().remove(REQUEST_ID_HEADER);
        }
    }
    next.run(request).await
}

/// A client's id as it is kept: a hyphenated UUID, not the nil one (every
/// client that sends a placeholder would share it), in lower case.
fn kept_request_id(id: &str) -> Option<String> {
    if id.len() != 36 {
        return None;
    }
    let uuid = Uuid::try_parse(id).ok().filter(|uuid| !uuid.is_nil())?;
    Some(uuid.hyphenated().to_string())
}

/// Wraps `router` so every request leaves with an `x-request-id`: the caller's
/// if it is a hyphenated non-nil UUID, else a fresh v4. Layers already on
/// `router` run after these, so they can read the id; add layers that must see
/// the id (a `TraceLayer`, a request context) first.
pub fn request_id_layers<S: Clone + Send + Sync + 'static>(router: Router<S>) -> Router<S> {
    let header = HeaderName::from_static(REQUEST_ID_HEADER);
    router
        .layer(PropagateRequestIdLayer::new(header.clone()))
        .layer(SetRequestIdLayer::new(header, MakeRequestUuid))
        .layer(from_fn(drop_foreign_request_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request, routing::get};
    use tower::ServiceExt as _;

    const ID: &str = "67e55044-10b1-426f-9247-bb680e5fe0c8";

    #[test]
    fn only_a_hyphenated_non_nil_uuid_is_a_request_id() {
        assert_eq!(kept_request_id(ID).as_deref(), Some(ID));
        for foreign in [
            "req-123",
            "67e5504410b1426f9247bb680e5fe0c8",
            "{67e55044-10b1-426f-9247-bb680e5fe0c8}",
            "urn:uuid:67e55044-10b1-426f-9247-bb680e5fe0c8",
            "00000000-0000-0000-0000-000000000000",
            "ada@example.com",
            "",
        ] {
            assert_eq!(kept_request_id(foreign), None, "{foreign:?} was kept");
        }
    }

    #[test]
    fn a_kept_id_is_lower_case() {
        assert_eq!(kept_request_id(&ID.to_uppercase()).as_deref(), Some(ID));
    }

    /// What the handler saw, and what the response carries.
    async fn send(incoming: Option<&str>) -> (String, String) {
        let app = request_id_layers(Router::new().route(
            "/",
            get(|request: Request<Body>| async move {
                request
                    .headers()
                    .get(REQUEST_ID_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned()
            }),
        ));
        let mut request = Request::builder().uri("/");
        if let Some(incoming) = incoming {
            request = request.header(REQUEST_ID_HEADER, incoming);
        }
        let response = app
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let echoed = response
            .headers()
            .get(REQUEST_ID_HEADER)
            .expect("the response echoes an id")
            .to_str()
            .unwrap()
            .to_owned();
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        (String::from_utf8(body.to_vec()).unwrap(), echoed)
    }

    #[tokio::test]
    async fn an_id_is_generated_and_echoed_when_none_came() {
        let (seen, echoed) = send(None).await;
        assert_eq!(seen, echoed);
        assert!(
            kept_request_id(&echoed).is_some(),
            "{echoed:?} is not a UUID"
        );
    }

    #[tokio::test]
    async fn a_valid_incoming_id_is_kept_and_echoed() {
        let (seen, echoed) = send(Some(ID)).await;
        assert_eq!((seen.as_str(), echoed.as_str()), (ID, ID));
    }

    #[tokio::test]
    async fn a_nil_or_malformed_incoming_id_is_replaced() {
        for bad in [
            "00000000-0000-0000-0000-000000000000",
            "ada@example.com",
            "req-123",
        ] {
            let (seen, echoed) = send(Some(bad)).await;
            assert_ne!(echoed, bad, "{bad:?} was echoed");
            assert_eq!(seen, echoed);
            assert!(kept_request_id(&echoed).is_some());
        }
    }
}
