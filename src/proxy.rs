use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use bytes::Bytes;
use hyper::body::Body as _;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde::Serialize;
use thiserror::Error;
use tracing::{error, info, warn};

use crate::auth::RefreshedSecret;
use crate::config::{self, Config, GrantRule, HostConfig};
use crate::graphql::{self, GraphqlDecision};
use crate::mcp::{self, McpDecision};
use crate::token::{CallerIdentity, SessionKey, TokenError};

pub const TOKEN_HEADER: &str = "x-oblivigate-token";
/// Headers that ask a server to treat the request as a different method than
/// the one the grant rules checked.
const METHOD_OVERRIDE_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];
pub const INTERNAL_HOST: &str = "oblivigate.internal";

pub type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Body>;

/// Holds a config snapshot and its resolved secrets together, so a
/// hot-reload swaps both atomically. Only successfully resolved secrets
/// are present; a missing entry means that secret's resolver failed (the
/// failure was logged when it happened), and every host depending on it
/// gets 403 rather than the proxy crashing or serving with no auth header.
pub struct AppState {
    pub config: Config,
    pub secrets: HashMap<String, Secret>,
}

#[derive(Clone)]
pub enum Secret {
    Fixed(String),
    Refreshed(Arc<RefreshedSecret>),
}

impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Secret::Fixed(s.to_string())
    }
}

impl Secret {
    async fn get(&self) -> Result<String, String> {
        match self {
            Secret::Fixed(s) => Ok(s.clone()),
            Secret::Refreshed(r) => r.get().await,
        }
    }
}

#[derive(Clone)]
pub struct ProxyState {
    pub state: Arc<ArcSwap<AppState>>,
    pub client: HttpsClient,
    pub session_key: SessionKey,
    #[cfg(test)]
    pub upstream_override: Option<String>,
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
/// spoofed copy of the configured auth header and proxy tokens stripped,
/// and the resolved value injected in its place.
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

    headers.remove(header::HOST);
    headers.remove(header::PROXY_AUTHORIZATION);
    headers.remove(TOKEN_HEADER);
    for name in METHOD_OVERRIDE_HEADERS {
        headers.remove(name);
    }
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

pub fn json_response<T: Serialize>(status: StatusCode, body: &T) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (status, bytes).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

pub fn token_error_response(err: TokenError) -> Response {
    let (code, message) = match err {
        TokenError::Expired => (
            "token_expired",
            "session token expired; relaunch the session to mint a new token",
        ),
        TokenError::Invalid => ("invalid_token", "invalid session token"),
    };
    json_response(
        StatusCode::UNAUTHORIZED,
        &serde_json::json!({
            "error": code,
            "message": message,
        }),
    )
}

#[derive(Serialize)]
struct SessionGrantView<'a> {
    name: &'a str,
    rules: &'a [GrantRule],
}

#[derive(Serialize)]
struct SessionInfo<'a> {
    session_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    project: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exp: Option<u64>,
    grants: Vec<SessionGrantView<'a>>,
}

fn handle_internal(req: &Request, config: &Config, caller: &CallerIdentity) -> Response {
    if req.method() == Method::GET && req.uri().path() == "/session" {
        let grants = caller
            .grants
            .iter()
            .filter_map(|name| {
                config
                    .grants
                    .get_key_value(name)
                    .map(|(k, g)| SessionGrantView {
                        name: k.as_str(),
                        rules: &g.rules,
                    })
            })
            .collect();
        let info = SessionInfo {
            session_id: &caller.session_id,
            project: caller.project.as_deref(),
            profile: caller.profile.as_deref(),
            exp: caller.exp,
            grants,
        };
        return json_response(StatusCode::OK, &info);
    }
    StatusCode::NOT_FOUND.into_response()
}

pub async fn handle(State(proxy): State<ProxyState>, req: Request) -> Response {
    let caller = match req.headers().get(TOKEN_HEADER) {
        Some(raw) => {
            let Ok(tok) = raw.to_str() else {
                return token_error_response(TokenError::Invalid);
            };
            match proxy.session_key.verify(tok.trim()) {
                Ok(claims) => CallerIdentity::from_claims(claims),
                Err(err) => {
                    warn!(%err, "rejecting socket request with invalid or expired token");
                    return token_error_response(err);
                }
            }
        }
        None => {
            let app_state = proxy.state.load();
            CallerIdentity::anonymous(&app_state.config.anonymous_grants)
        }
    };

    handle_with_caller(proxy, req, caller).await
}

pub async fn handle_with_caller(
    proxy: ProxyState,
    req: Request,
    caller: CallerIdentity,
) -> Response {
    let app_state = proxy.state.load();

    let Some(host_header) = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    else {
        return (StatusCode::BAD_REQUEST, "missing Host header").into_response();
    };

    // Use the exact same stripped hostname for config lookup and outbound URI
    // to prevent userinfo authority confusion like "good.com:443@evil.com".
    let lookup_host = config::strip_port(&host_header).to_string();

    if lookup_host.eq_ignore_ascii_case(INTERNAL_HOST) {
        return handle_internal(&req, &app_state.config, &caller);
    }

    let method_str = req.method().as_str().to_string();
    let path = req.uri().path().to_string();

    let Some(host_config) = app_state.config.host(&lookup_host) else {
        warn!(
            session = %caller.session_id,
            project = ?caller.project,
            host = %host_header,
            method = %method_str,
            path = %path,
            "rejecting request to unconfigured host"
        );
        return json_response(
            StatusCode::FORBIDDEN,
            &serde_json::json!({
                "error": "forbidden",
                "reason": "host is not configured",
                "host": lookup_host,
                "method": method_str,
                "path": path,
            }),
        );
    };

    if !config::path_is_safe(&path) {
        warn!(
            session = %caller.session_id,
            project = ?caller.project,
            host = %lookup_host,
            method = %method_str,
            path = %path,
            "rejecting request: unsafe path"
        );
        return json_response(
            StatusCode::FORBIDDEN,
            &serde_json::json!({
                "error": "forbidden",
                "reason": "unsafe path",
                "host": lookup_host,
                "method": method_str,
                "path": path,
            }),
        );
    }

    let matched = app_state.config.matching_rules_for_grants(
        &caller.grants,
        &lookup_host,
        &method_str,
        &path,
    );
    if matched.is_empty() {
        let matching_grants =
            app_state
                .config
                .grants_allowing_request(&lookup_host, &method_str, &path);
        warn!(
            session = %caller.session_id,
            project = ?caller.project,
            host = %lookup_host,
            method = %method_str,
            path = %path,
            matching_grants = ?matching_grants,
            "rejecting request: no grant allows it"
        );
        return json_response(
            StatusCode::FORBIDDEN,
            &serde_json::json!({
                "error": "forbidden",
                "reason": "no grant allows this request",
                "message": format!(
                    "oblivigate: no grant allows this request; grants that would: {}",
                    if matching_grants.is_empty() { "none".to_string() } else { matching_grants.join(", ") }
                ),
                "host": lookup_host,
                "method": method_str,
                "path": path,
                "matching_grants": matching_grants,
            }),
        );
    }

    let mut grant_names: Vec<&str> = Vec::new();
    for (name, _) in &matched {
        if !grant_names.contains(name) {
            grant_names.push(name);
        }
    }
    let grant_label = grant_names.join(",");

    let needs_mcp_check = matched.iter().all(|(_, r)| r.mcp_tools.is_some())
        && req.method() != Method::GET
        && req.method() != Method::DELETE;

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();
    let (mut parts, mut body) = req.into_parts();
    // What to send again if the credential turns out to be outdated.
    let mut replay = body.is_end_stream().then(Bytes::new);

    if needs_mcp_check {
        let rules: Vec<&GrantRule> = matched.iter().map(|(_, r)| *r).collect();
        match mcp::inspect_post_body(body, &rules).await {
            McpDecision::Allow { bytes } => {
                replay = Some(bytes.clone());
                body = Body::from(bytes);
            }
            McpDecision::TooLarge => {
                warn!(
                    session = %caller.session_id,
                    project = ?caller.project,
                    host = %lookup_host,
                    method = %method_str,
                    path = %path,
                    "rejecting MCP request: body exceeds 1 MiB limit"
                );
                return json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &serde_json::json!({
                        "error": "payload_too_large",
                        "reason": "MCP request body exceeds 1 MiB limit",
                        "host": lookup_host,
                        "method": method_str,
                        "path": path,
                    }),
                );
            }
            McpDecision::Deny {
                reason,
                disallowed_tools,
                requested_tools,
            } => {
                let matching_grants = app_state.config.grants_allowing_mcp_tools(
                    &lookup_host,
                    &method_str,
                    &path,
                    &requested_tools,
                );
                warn!(
                    session = %caller.session_id,
                    project = ?caller.project,
                    grants = %grant_label,
                    host = %lookup_host,
                    method = %method_str,
                    path = %path,
                    disallowed_tools = ?disallowed_tools,
                    matching_grants = ?matching_grants,
                    reason = %reason,
                    "rejecting MCP request"
                );
                return json_response(
                    StatusCode::FORBIDDEN,
                    &serde_json::json!({
                        "error": "forbidden",
                        "reason": reason,
                        "host": lookup_host,
                        "method": method_str,
                        "path": path,
                        "disallowed_tools": disallowed_tools,
                        "matching_grants": matching_grants,
                    }),
                );
            }
        }
    }

    let needs_graphql_check = matched.iter().any(|(_, r)| r.graphql.is_some())
        && !matched
            .iter()
            .any(|(_, r)| r.graphql.is_none() && r.mcp_tools.is_none());
    if needs_graphql_check {
        match graphql::inspect_read_body(body, parts.uri.query()).await {
            GraphqlDecision::Allow { bytes } => {
                graphql::set_body_headers(&mut parts.headers);
                replay = Some(bytes.clone());
                body = Body::from(bytes);
            }
            GraphqlDecision::Deny { status, reason } => {
                let matching_grants = app_state.config.grants_allowing_graphql_writes(
                    &lookup_host,
                    &method_str,
                    &path,
                );
                warn!(
                    session = %caller.session_id,
                    project = ?caller.project,
                    grants = %grant_label,
                    host = %lookup_host,
                    path = %path,
                    matching_grants = ?matching_grants,
                    %reason,
                    "rejecting GraphQL request"
                );
                return json_response(
                    status,
                    &serde_json::json!({
                        "error": "forbidden",
                        "reason": reason,
                        "message": format!("oblivigate: {reason}"),
                        "host": lookup_host,
                        "method": method_str,
                        "path": path,
                        "matching_grants": matching_grants,
                    }),
                );
            }
        }
    }

    let refuse_without_secret = |reason: String| {
        warn!(
            session = %caller.session_id,
            project = ?caller.project,
            host = %lookup_host,
            %reason,
            "no credential for request, rejecting"
        );
        json_response(
            StatusCode::FORBIDDEN,
            &serde_json::json!({
                "error": "forbidden",
                "reason": reason,
                "message": format!("oblivigate: {reason}"),
                "host": lookup_host,
                "method": method_str,
                "path": path,
            }),
        )
    };

    let Some(secret_name) = host_config.secret_name_for(caller.profile.as_deref(), &caller.grants)
    else {
        return refuse_without_secret("this session has no credential for this host".into());
    };
    let Some(secret) = app_state.secrets.get(secret_name) else {
        return refuse_without_secret(format!("secret {secret_name:?} is unavailable"));
    };
    let mut secret_value = match secret.get().await {
        Ok(v) => v,
        Err(e) => return refuse_without_secret(format!("secret {secret_name:?}: {e}")),
    };

    #[cfg(test)]
    let outbound_host = proxy.upstream_override.as_deref().unwrap_or(&lookup_host);
    #[cfg(not(test))]
    let outbound_host = lookup_host.as_str();

    info!(
        session = %caller.session_id,
        project = ?caller.project,
        grant = %grant_label,
        host = %lookup_host,
        method = %method_str,
        path = %path,
        "forwarding request"
    );

    loop {
        let header_value = match host_config.resolve_header_value(&secret_value) {
            Ok(v) => v,
            Err(e) => {
                error!(host = %lookup_host, error = %e, "bad header_value template in config");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
        let outbound_req = match build_outbound_request(
            parts.method.clone(),
            parts.headers.clone(),
            &path_and_query,
            body,
            outbound_host,
            host_config,
            &header_value,
        ) {
            Ok(r) => r,
            Err(e) => {
                error!(host = %lookup_host, error = %e, "failed to build outbound request");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
        let resp = match proxy.client.request(outbound_req).await {
            Ok(resp) => resp,
            Err(e) => {
                error!(host = %lookup_host, error = %e, "upstream request failed");
                return StatusCode::BAD_GATEWAY.into_response();
            }
        };
        let Secret::Refreshed(refreshed) = secret else {
            return resp.map(Body::new);
        };
        if resp.status() != StatusCode::UNAUTHORIZED {
            return resp.map(Body::new);
        }
        refreshed.discard(&secret_value).await;
        // Taken, so a second 401 is returned to the client.
        let Some(bytes) = replay.take() else {
            return resp.map(Body::new);
        };
        info!(host = %lookup_host, secret = %secret_name, "credential refused; retrying with a new one");
        secret_value = match refreshed.get().await {
            Ok(v) => v,
            Err(e) => return refuse_without_secret(format!("secret {secret_name:?}: {e}")),
        };
        body = Body::from(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::{now_unix_secs, TokenClaims};
    use axum::body::Body;
    use axum::http::HeaderValue;
    use http_body_util::BodyExt;

    fn sample_config() -> Config {
        Config::parse(
            r#"
default_grants = ["github.read"]
anonymous_grants = ["github.read"]

[hosts."api.github.com"]
secret_name = "github"
header_name = "Authorization"
header_value = "Bearer {secret}"

[hosts."example.atlassian.net"]
secret_name = "atlassian_cli"
header_name = "Authorization"
header_value = "Basic {basic_auth:alice@example.com}"

[hosts."mcp.example.com"]
secret_name = "example_mcp"
header_name = "x-api-key"
header_value = "{secret}"

[grants."github.read"]
rules = [{ host = "api.github.com", methods = ["GET"], paths = ["/repos/"] }]

[grants."atlassian.read"]
rules = [{ host = "example.atlassian.net", methods = ["GET"] }]

[grants."atlassian.write"]
rules = [{ host = "example.atlassian.net", methods = ["POST", "PUT"] }]

[grants."example-mcp.read"]
rules = [{ host = "mcp.example.com", methods = ["GET", "POST", "DELETE"], paths = ["/mcp"], mcp_tools = ["jira-get-*"] }]

[grants."example-mcp.all"]
rules = [{ host = "mcp.example.com", methods = ["GET", "POST", "DELETE"], paths = ["/mcp"] }]
"#,
        )
        .unwrap()
    }

    fn sample_host_config() -> HostConfig {
        sample_config().hosts.remove("api.github.com").unwrap()
    }

    fn make_test_https_client() -> HttpsClient {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .build();
        Client::builder(TokioExecutor::new()).build(https)
    }

    fn make_proxy_state(config: Config) -> (ProxyState, SessionKey) {
        let (key, _) = SessionKey::generate().unwrap();
        let mut secrets = HashMap::new();
        secrets.insert("github".into(), "gh-secret".into());
        secrets.insert("atlassian_cli".into(), "atl-secret".into());
        secrets.insert("example_mcp".into(), "mcp-secret".into());
        let app_state = AppState { config, secrets };
        let proxy = ProxyState {
            state: Arc::new(ArcSwap::from_pointee(app_state)),
            client: make_test_https_client(),
            session_key: key.clone(),
            upstream_override: None,
        };
        (proxy, key)
    }

    async fn body_json(resp: Response) -> serde_json::Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn build_outbound_uri_combines_host_and_path() {
        let uri = build_outbound_uri("api.github.com", "/repos/foo/bar?x=1").unwrap();
        assert_eq!(uri.to_string(), "https://api.github.com/repos/foo/bar?x=1");
    }

    #[test]
    fn userinfo_confusable_host_resolves_to_the_config_hostname_not_the_suffix() {
        let config = sample_config();
        let malicious_host_header = "api.github.com:443@evil.com";
        let lookup_host = config::strip_port(malicious_host_header);
        assert_eq!(lookup_host, "api.github.com");
        assert!(config.host(lookup_host).is_some());

        let uri = build_outbound_uri(lookup_host, "/").unwrap();
        assert_eq!(uri.host(), Some("api.github.com"));
        assert_ne!(uri.host(), Some("evil.com"));
    }

    #[test]
    fn userinfo_style_host_without_colon_fails_lookup_closed() {
        let config = sample_config();
        let malicious_host_header = "evil.com@api.github.com";
        assert!(config
            .host(config::strip_port(malicious_host_header))
            .is_none());
    }

    #[test]
    fn strips_client_supplied_host_and_proxy_token_headers() {
        let host_config = sample_host_config();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HOST,
            HeaderValue::from_static("api.github.com:443@evil.com"),
        );
        headers.insert(
            TOKEN_HEADER,
            HeaderValue::from_static("ogt1.payload.signature"),
        );
        headers.insert(
            header::PROXY_AUTHORIZATION,
            HeaderValue::from_static("Basic secret"),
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

        assert!(req.headers().get(header::HOST).is_none());
        assert!(req.headers().get(TOKEN_HEADER).is_none());
        assert!(req.headers().get(header::PROXY_AUTHORIZATION).is_none());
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

    #[tokio::test]
    async fn invalid_token_on_socket_returns_401_without_falling_back_to_anonymous() {
        // Even though anonymous_grants includes github.read, a bad token must get 401.
        let (proxy, _) = make_proxy_state(sample_config());
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/repos/foo/bar")
            .header(header::HOST, "api.github.com")
            .header(TOKEN_HEADER, "ogt1.bogus.sig")
            .body(Body::empty())
            .unwrap();

        let resp = handle(State(proxy), req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = body_json(resp).await;
        assert_eq!(json["error"], "invalid_token");
    }

    #[tokio::test]
    async fn expired_token_on_socket_returns_401_telling_user_to_relaunch() {
        let (proxy, key) = make_proxy_state(sample_config());
        let tok = key
            .sign(&TokenClaims {
                sid: "abc".into(),
                grants: vec!["github.read".into()],
                project: None,
                profile: None,
                iat: 100,
                exp: 200,
            })
            .unwrap();
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/repos/foo/bar")
            .header(header::HOST, "api.github.com")
            .header(TOKEN_HEADER, tok)
            .body(Body::empty())
            .unwrap();

        let resp = handle(State(proxy), req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = body_json(resp).await;
        assert_eq!(json["error"], "token_expired");
        assert!(json["message"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("relaunch"));
    }

    #[tokio::test]
    async fn forbidden_403_names_host_method_path_and_matching_grants() {
        let (proxy, key) = make_proxy_state(sample_config());
        let now = now_unix_secs();
        let tok = key
            .sign(&TokenClaims {
                sid: "s1".into(),
                grants: vec!["atlassian.read".into()],
                project: Some("/tmp/proj".into()),
                profile: Some("work".into()),
                iat: now,
                exp: now + 3600,
            })
            .unwrap();
        let req = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/rest/api/3/issue")
            .header(header::HOST, "example.atlassian.net")
            .header(TOKEN_HEADER, tok)
            .body(Body::empty())
            .unwrap();

        let resp = handle(State(proxy), req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let json = body_json(resp).await;
        assert_eq!(json["host"], "example.atlassian.net");
        assert_eq!(json["method"], "POST");
        assert_eq!(json["path"], "/rest/api/3/issue");
        assert_eq!(
            json["matching_grants"],
            serde_json::json!(["atlassian.write"])
        );
    }

    #[tokio::test]
    async fn mcp_disallowed_tool_returns_403_naming_allowing_grant() {
        let (proxy, key) = make_proxy_state(sample_config());
        let now = now_unix_secs();
        let tok = key
            .sign(&TokenClaims {
                sid: "s2".into(),
                grants: vec!["example-mcp.read".into()],
                project: None,
                profile: None,
                iat: now,
                exp: now + 3600,
            })
            .unwrap();
        let req = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "mcp.example.com")
            .header(TOKEN_HEADER, tok)
            .body(Body::from(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"orders-get-data"}}"#,
            ))
            .unwrap();

        let resp = handle(State(proxy), req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let json = body_json(resp).await;
        assert_eq!(
            json["disallowed_tools"],
            serde_json::json!(["orders-get-data"])
        );
        assert_eq!(
            json["matching_grants"],
            serde_json::json!(["example-mcp.all"])
        );
    }

    #[test]
    fn combining_multiple_mcp_grants_merges_allowed_tools_and_unrestricted_wins() {
        let config = Config::parse(
            r#"
[hosts."mcp.example.com"]
secret_name = "mcp"
header_name = "x-api-key"
header_value = "{secret}"

[grants."mcp.jira"]
rules = [{ host = "mcp.example.com", methods = ["POST"], paths = ["/mcp"], mcp_tools = ["jira-get-*"] }]

[grants."mcp.helpdesk"]
rules = [{ host = "mcp.example.com", methods = ["POST"], paths = ["/mcp"], mcp_tools = ["helpdesk-get-*"] }]

[grants."mcp.all"]
rules = [{ host = "mcp.example.com", methods = ["POST"], paths = ["/mcp"] }]
"#,
        )
        .unwrap();

        let combined = config.matching_rules_for_grants(
            &["mcp.jira".into(), "mcp.helpdesk".into()],
            "mcp.example.com",
            "POST",
            "/mcp",
        );
        let rules: Vec<&GrantRule> = combined.iter().map(|(_, r)| *r).collect();
        assert!(rules.iter().all(|r| r.mcp_tools.is_some()));
        let batch = br#"[
            {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"jira-get-issue"}},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"helpdesk-get-ticket"}}
        ]"#;
        assert!(mcp::check_json_bytes(batch, &rules).is_ok());

        let with_all = config.matching_rules_for_grants(
            &["mcp.jira".into(), "mcp.all".into()],
            "mcp.example.com",
            "POST",
            "/mcp",
        );
        assert!(with_all.iter().any(|(_, r)| r.mcp_tools.is_none()));
    }

    #[tokio::test]
    async fn internal_session_endpoint_returns_caller_grants_and_rules() {
        let (proxy, key) = make_proxy_state(sample_config());
        let now = now_unix_secs();
        let tok = key
            .sign(&TokenClaims {
                sid: "sess42".into(),
                grants: vec!["github.read".into(), "removed.grant".into()],
                project: Some("/home/alice/devel/x".into()),
                profile: Some("work".into()),
                iat: now,
                exp: now + 3600,
            })
            .unwrap();
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/session")
            .header(header::HOST, INTERNAL_HOST)
            .header(TOKEN_HEADER, tok)
            .body(Body::empty())
            .unwrap();

        let resp = handle(State(proxy), req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json = body_json(resp).await;
        assert_eq!(json["session_id"], "sess42");
        assert_eq!(json["project"], "/home/alice/devel/x");
        assert_eq!(json["profile"], "work");
        assert_eq!(json["grants"].as_array().unwrap().len(), 1);
        assert_eq!(json["grants"][0]["name"], "github.read");
        assert_eq!(json["grants"][0]["rules"][0]["host"], "api.github.com");
    }
}
