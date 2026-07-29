use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use thiserror::Error;
use tracing::{error, warn};

use crate::config::{self, Config, HostConfig};

pub type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Body>;

/// Holds a config snapshot and its resolved secrets together, so a
/// hot-reload swaps both atomically. Only successfully resolved secrets
/// are present; a missing entry means that secret's resolver failed (the
/// failure was logged when it happened), and every host depending on it
/// gets 403 rather than the proxy crashing or serving with no auth header.
pub struct AppState {
    pub config: Config,
    pub secrets: HashMap<String, String>,
}

#[derive(Clone)]
pub struct ProxyState {
    pub state: Arc<ArcSwap<AppState>>,
    pub client: HttpsClient,
}

pub fn make_https_client() -> HttpsClient {
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_native_roots()
        .expect("failed to load native root certificates")
        .https_only()
        .enable_http1()
        .build();
    Client::builder(TokioExecutor::new()).build(https)
}

pub fn router(state: ProxyState) -> Router {
    Router::new().fallback(handle).with_state(state)
}

#[derive(Debug, Error)]
pub enum BuildError {
    #[error("invalid destination URI for host {0:?}: {1}")]
    InvalidUri(String, axum::http::uri::InvalidUri),
    #[error("configured header_name is not a valid header name: {0}")]
    InvalidHeaderName(#[from] axum::http::header::InvalidHeaderName),
    #[error("resolved header_value is not a valid header value")]
    InvalidHeaderValue,
    #[error("failed to build outbound request: {0}")]
    Request(#[from] axum::http::Error),
}

/// Builds the outbound request: destination URI from the client's Host
/// header plus the original path/query, the client's headers with any
/// spoofed copy of the configured auth header stripped and the resolved
/// value injected in its place. Kept separate from the network call so it
/// can be unit-tested without hitting anything — the property under test
/// is "the right header, with the right value, replacing anything the
/// client sent", not "a real HTTPS connection happened".
pub fn build_outbound_request(
    method: Method,
    mut headers: HeaderMap,
    path_and_query: &str,
    body: Body,
    trusted_host: &str,
    host_config: &HostConfig,
    header_value: &str,
) -> Result<Request<Body>, BuildError> {
    let outbound_uri = build_outbound_uri(trusted_host, path_and_query)
        .map_err(|e| BuildError::InvalidUri(trusted_host.to_string(), e))?;
    let header_name = HeaderName::from_bytes(host_config.header_name.as_bytes())?;
    let header_val =
        HeaderValue::from_str(header_value).map_err(|_| BuildError::InvalidHeaderValue)?;

    // The client's own Host header is dropped, not just the auth header:
    // it may carry the raw, unstripped value the caller sent (which could
    // still contain a userinfo-confusable string), and hyper will happily
    // forward an existing Host header unchanged rather than deriving one
    // from the outbound URI. Letting hyper set Host from `outbound_uri`
    // keeps what's sent on the wire consistent with where the connection
    // actually goes.
    headers.remove(axum::http::header::HOST);
    headers.remove(host_config.header_name.as_str());
    headers.insert(header_name, header_val);

    let mut req = axum::http::Request::builder()
        .method(method)
        .uri(outbound_uri)
        .body(body)?;
    *req.headers_mut() = headers;
    Ok(req)
}

fn build_outbound_uri(
    host: &str,
    path_and_query: &str,
) -> Result<Uri, axum::http::uri::InvalidUri> {
    format!("https://{host}{path_and_query}").parse()
}

pub async fn handle(State(proxy): State<ProxyState>, req: Request) -> Response {
    let app_state = proxy.state.load();

    let Some(host_header) = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    else {
        return (StatusCode::BAD_REQUEST, "missing Host header").into_response();
    };

    // The value used for the config lookup and the value used to build the
    // outbound authority must be the exact same string. Using the raw,
    // unstripped Host header for the outbound URI while using the
    // port-stripped form for the lookup would let a header like
    // "api.github.com:443@evil.com" pass the lookup (as "api.github.com")
    // while http::Uri parses the full string as userinfo="api.github.com:443",
    // host="evil.com" — forwarding the real secret to an attacker-chosen
    // host. Resolving to one trusted string up front closes that gap.
    let lookup_host = config::strip_port(&host_header).to_string();

    let Some(host_config) = app_state.config.host(&lookup_host) else {
        warn!(host = %host_header, "rejecting request to unconfigured host");
        return StatusCode::FORBIDDEN.into_response();
    };

    let method_str = req.method().as_str();
    if !host_config.method_allowed(method_str) {
        warn!(host = %host_header, method = method_str, "method not allowed for host");
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    let path = req.uri().path();
    if !config::path_is_safe(path) || !host_config.path_allowed(path) {
        warn!(host = %host_header, path, "rejecting request: path not allowed");
        return StatusCode::FORBIDDEN.into_response();
    }

    let Some(secret) = app_state.secrets.get(&host_config.secret_name) else {
        warn!(
            host = %host_header,
            secret_name = %host_config.secret_name,
            "secret unavailable for host, rejecting"
        );
        return StatusCode::FORBIDDEN.into_response();
    };

    let header_value = match host_config.resolve_header_value(secret) {
        Ok(v) => v,
        Err(e) => {
            error!(host = %host_header, error = %e, "bad header_value template in config");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();
    let (parts, body) = req.into_parts();

    let outbound_req = match build_outbound_request(
        parts.method,
        parts.headers,
        &path_and_query,
        body,
        &lookup_host,
        host_config,
        &header_value,
    ) {
        Ok(r) => r,
        Err(e) => {
            error!(host = %host_header, error = %e, "failed to build outbound request");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    match proxy.client.request(outbound_req).await {
        Ok(resp) => resp.map(Body::new),
        Err(e) => {
            error!(host = %host_header, error = %e, "upstream request failed");
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::HeaderValue;

    fn sample_host_config() -> HostConfig {
        toml::from_str::<Config>(
            r#"
            [hosts."api.github.com"]
            secret_name = "github"
            header_name = "Authorization"
            header_value = "Bearer {secret}"
            allowed_methods = ["GET"]
            "#,
        )
        .unwrap()
        .hosts
        .remove("api.github.com")
        .unwrap()
    }

    #[test]
    fn build_outbound_uri_combines_host_and_path() {
        let uri = build_outbound_uri("api.github.com", "/repos/foo/bar?x=1").unwrap();
        assert_eq!(uri.to_string(), "https://api.github.com/repos/foo/bar?x=1");
    }

    /// Regression test for a userinfo/authority-confusion exploit: a raw
    /// Host header like "api.github.com:443@evil.com" must never reach
    /// build_outbound_uri directly, because http::Uri parses everything
    /// before the last '@' as userinfo and takes "evil.com" as the host —
    /// forwarding the real secret to an attacker-chosen destination. The
    /// fix is that `handle` computes one trusted, already-port-stripped
    /// string and uses it for both the config lookup and the outbound
    /// authority. This test proves that string is safe to feed straight
    /// into build_outbound_uri.
    #[test]
    fn userinfo_confusable_host_resolves_to_the_config_hostname_not_the_suffix() {
        let config: Config = toml::from_str(
            r#"
            [hosts."api.github.com"]
            secret_name = "github"
            header_name = "Authorization"
            header_value = "Bearer {secret}"
            "#,
        )
        .unwrap();

        let malicious_host_header = "api.github.com:443@evil.com";
        let lookup_host = config::strip_port(malicious_host_header);
        assert_eq!(lookup_host, "api.github.com");
        assert!(config.host(lookup_host).is_some());

        let uri = build_outbound_uri(lookup_host, "/").unwrap();
        assert_eq!(uri.host(), Some("api.github.com"));
        assert_ne!(uri.host(), Some("evil.com"));
    }

    /// The other direction of the same confusion: a Host header with the
    /// attacker suffix *before* any colon must fail the lookup outright
    /// (403), not partially match — it fails closed rather than forwarding
    /// anywhere.
    #[test]
    fn userinfo_style_host_without_colon_fails_lookup_closed() {
        let config: Config = toml::from_str(
            r#"
            [hosts."api.github.com"]
            secret_name = "github"
            header_name = "Authorization"
            header_value = "Bearer {secret}"
            "#,
        )
        .unwrap();

        let malicious_host_header = "evil.com@api.github.com";
        assert!(config
            .host(config::strip_port(malicious_host_header))
            .is_none());
    }

    #[test]
    fn strips_client_supplied_host_header() {
        let host_config = sample_host_config();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::HOST,
            HeaderValue::from_static("api.github.com:443@evil.com"),
        );

        let req = build_outbound_request(
            Method::GET,
            headers,
            "/",
            Body::empty(),
            "api.github.com",
            &host_config,
            "Bearer real-secret-token",
        )
        .unwrap();

        assert!(req.headers().get(axum::http::header::HOST).is_none());
        assert_eq!(req.uri().host(), Some("api.github.com"));
    }

    #[test]
    fn injects_resolved_header_and_strips_client_supplied_one() {
        let host_config = sample_host_config();
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_static("Bearer attacker-supplied-token"),
        );
        headers.insert("x-other", HeaderValue::from_static("keep-me"));

        let req = build_outbound_request(
            Method::GET,
            headers,
            "/repos/foo/bar",
            Body::empty(),
            "api.github.com",
            &host_config,
            "Bearer real-secret-token",
        )
        .unwrap();

        assert_eq!(
            req.headers().get("authorization").unwrap(),
            "Bearer real-secret-token"
        );
        assert_eq!(req.headers().get("x-other").unwrap(), "keep-me");
        assert_eq!(
            req.uri().to_string(),
            "https://api.github.com/repos/foo/bar"
        );
    }

    #[test]
    fn header_name_lookup_is_case_insensitive() {
        let host_config = sample_host_config();
        let mut headers = HeaderMap::new();
        // Client sends a differently-cased spoofed header; must still be stripped.
        headers.insert("AUTHORIZATION", HeaderValue::from_static("Bearer spoofed"));

        let req = build_outbound_request(
            Method::GET,
            headers,
            "/",
            Body::empty(),
            "api.github.com",
            &host_config,
            "Bearer real-secret-token",
        )
        .unwrap();

        let values: Vec<_> = req.headers().get_all("authorization").iter().collect();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0], "Bearer real-secret-token");
    }

    #[test]
    fn rejects_invalid_header_value() {
        let host_config = sample_host_config();
        let err = build_outbound_request(
            Method::GET,
            HeaderMap::new(),
            "/",
            Body::empty(),
            "api.github.com",
            &host_config,
            "bad\nvalue",
        )
        .unwrap_err();
        assert!(matches!(err, BuildError::InvalidHeaderValue));
    }
}
