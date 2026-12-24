//! The GitHub access rules, against a fake GitHub that records what reaches it.

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, Method, Request, Response, StatusCode};
use base64::Engine as _;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::auth::RefreshedSecret;
use crate::config::Config;
use crate::forward::{tests::client_tls_trusting, Ca};
use crate::proxy::{handle, AppState, ProxyState, Secret, TOKEN_HEADER};
use crate::token::{now_unix_secs, SessionKey, TokenClaims};

const CONFIG: &str = r#"
default_grants = ["github.read"]
anonymous_grants = ["github.read"]

[hosts."github.com"]
header_name = "Authorization"
header_value = "Basic {basic_auth:x-access-token}"
secrets = [
  { profile = "personal", grant = "github.workflows", secret_name = "github_personal_workflows" },
  { profile = "personal", secret_name = "github_personal" },
  { profile = "work", secret_name = "github_work" },
]

[hosts."api.github.com"]
header_name = "Authorization"
header_value = "Bearer {secret}"
secrets = [
  { profile = "personal", grant = "github.workflows", secret_name = "github_personal_workflows" },
  { profile = "personal", secret_name = "github_personal" },
  { profile = "work", secret_name = "github_work" },
]

[grants."github.read"]
rules = [
  { host = "github.com", methods = ["GET", "HEAD"] },
  { host = "github.com", methods = ["POST"], path_suffixes = ["/git-upload-pack"] },
  { host = "api.github.com", methods = ["GET", "HEAD"] },
  { host = "api.github.com", methods = ["POST"], paths = ["/graphql"], graphql = "read" },
]

[grants."github.write"]
rules = [
  { host = "github.com", methods = ["*"] },
  { host = "api.github.com", methods = ["*"] },
]

[grants."github.workflows"]
rules = [
  { host = "github.com", methods = ["*"] },
  { host = "api.github.com", methods = ["*"] },
]
"#;

const READ: &[&str] = &["github.read"];
const WRITE: &[&str] = &["github.read", "github.write"];
const WORKFLOWS: &[&str] = &["github.read", "github.workflows"];
const API: &str = "api.github.com";
const GIT: &str = "github.com";

struct Seen {
    method: Method,
    path: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

struct Fake {
    seen: Arc<Mutex<Vec<Seen>>>,
    proxy: ProxyState,
    key: SessionKey,
    _dir: tempfile::TempDir,
}

/// Prints `<name>-1`, then `<name>-2` and so on for each run.
fn numbered_token(dir: &Path, name: &str) -> Secret {
    let script = format!(
        "cd '{}' && echo x >> {name} && echo {name}-$(grep -c x {name})",
        dir.display()
    );
    command(&script)
}

fn command(script: &str) -> Secret {
    Secret::Refreshed(RefreshedSecret::new(
        vec!["sh".into(), "-c".into(), script.into()],
        Duration::from_secs(300),
    ))
}

impl Fake {
    /// `outdated` tokens get a 401 from the server.
    async fn start(outdated: &'static [&'static str]) -> Fake {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(dir.path()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let tls = ca.server_config("127.0.0.1").unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (tls, log) = (tls.clone(), log.clone());
                tokio::spawn(async move {
                    let Ok(stream) = TlsAcceptor::from(tls).accept(stream).await else {
                        return;
                    };
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let log = log.clone();
                        async move {
                            let (parts, body) = req.into_parts();
                            let body = body.collect().await.unwrap().to_bytes().to_vec();
                            let token = sent_token(&parts.headers);
                            log.lock().unwrap().push(Seen {
                                method: parts.method,
                                path: parts.uri.to_string(),
                                headers: parts.headers,
                                body,
                            });
                            let mut resp = Response::new(Body::from("upstream"));
                            if outdated.contains(&token.as_str()) {
                                *resp.status_mut() = StatusCode::UNAUTHORIZED;
                            }
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let mut secrets = HashMap::new();
        for name in ["github_personal", "github_personal_workflows"] {
            secrets.insert(name.to_string(), numbered_token(dir.path(), name));
        }
        secrets.insert(
            "github_work".into(),
            command("echo gho_partial; echo 'gh is logged out' >&2; exit 1"),
        );
        let (key, _) = SessionKey::generate().unwrap();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config((*client_tls_trusting(ca.cert.der(), false)).clone())
            .https_only()
            .enable_http1()
            .build();
        let proxy = ProxyState {
            state: Arc::new(ArcSwap::from_pointee(AppState {
                config: Config::parse(CONFIG).unwrap(),
                secrets,
            })),
            client: Client::builder(TokioExecutor::new()).build(https),
            session_key: key.clone(),
            upstream_override: Some(format!("127.0.0.1:{port}")),
        };
        Fake {
            seen,
            proxy,
            key,
            _dir: dir,
        }
    }

    async fn send(&self, session: Session<'_>, req: Request<Body>) -> (StatusCode, String) {
        let (mut parts, body) = req.into_parts();
        if let Some((profile, grants)) = session {
            let now = now_unix_secs();
            let token = self
                .key
                .sign(&TokenClaims {
                    sid: "s".into(),
                    grants: grants.iter().map(|g| g.to_string()).collect(),
                    project: None,
                    profile: Some(profile.into()),
                    iat: now,
                    exp: now + 60,
                })
                .unwrap();
            parts.headers.insert(TOKEN_HEADER, token.parse().unwrap());
        }
        let resp = handle(State(self.proxy.clone()), Request::from_parts(parts, body)).await;
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

type MakeRequest = Box<dyn Fn() -> Request<Body>>;
type Session<'a> = Option<(&'a str, &'a [&'a str])>;

fn sent_token(headers: &HeaderMap) -> String {
    let value = headers[header::AUTHORIZATION].to_str().unwrap();
    if let Some(token) = value.strip_prefix("Bearer ") {
        return token.to_string();
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(value.strip_prefix("Basic ").unwrap())
        .unwrap();
    let text = String::from_utf8(raw).unwrap();
    text.strip_prefix("x-access-token:").unwrap().to_string()
}

fn request(method: &str, host: &str, path: &str, body: impl Into<Body>) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, host)
        .body(body.into())
        .unwrap()
}

fn graphql(body: impl Into<Body>) -> Request<Body> {
    request("POST", API, "/graphql", body)
}

#[tokio::test]
async fn read_sessions_can_fetch_and_query() {
    let f = Fake::start(&[]).await;
    let reads = [
        request("GET", GIT, "/o/r.git/info/refs?service=git-upload-pack", ""),
        request("POST", GIT, "/o/r.git/git-upload-pack", "want"),
        request("GET", API, "/repos/o/r/compare/main...dev", ""),
        request("HEAD", API, "/user", ""),
        graphql(r#"{"query":"query($o:String!){viewer{login}}","variables":{"o":"mutation"}}"#),
    ];
    for (i, req) in reads.into_iter().enumerate() {
        let what = format!("{} {}", req.method(), req.uri());
        let (status, body) = f.send(Some(("personal", READ)), req).await;
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        assert_eq!(f.count(), i + 1, "{what}");
    }
    let seen = f.seen.lock().unwrap();
    assert!(seen
        .iter()
        .all(|s| sent_token(&s.headers) == "github_personal-1"));
}

#[tokio::test]
async fn read_sessions_cannot_write_and_write_sessions_can() {
    let big = format!(r#"{{"query":"{}"}}"#, "a".repeat(1024 * 1024));
    // `{"query":"mutation{a}"}`, compressed with gzip.
    let gzip: Vec<u8> = base64::engine::general_purpose::STANDARD
        .decode("H4sIAAAAAAAC/6tWKixNLapUslLKLS1JLMnMz6tOrFWqBQBF8AAMFwAAAA==")
        .unwrap();
    let forbidden: Vec<(&str, MakeRequest)> = vec![
        (
            "push",
            Box::new(|| request("POST", GIT, "/o/r.git/git-receive-pack", "pack")),
        ),
        (
            "web form",
            Box::new(|| request("POST", GIT, "/o/r/settings", "a=b")),
        ),
        (
            "suffix in the URL query",
            Box::new(|| {
                request(
                    "POST",
                    GIT,
                    "/o/r.git/git-receive-pack?x=/git-upload-pack",
                    "pack",
                )
            }),
        ),
        (
            "REST POST",
            Box::new(|| request("POST", API, "/repos/o/r/issues", "{}")),
        ),
        (
            "REST PUT",
            Box::new(|| request("PUT", API, "/repos/o/r/contents/a", "{}")),
        ),
        (
            "REST PATCH",
            Box::new(|| request("PATCH", API, "/repos/o/r", "{}")),
        ),
        (
            "REST DELETE",
            Box::new(|| request("DELETE", API, "/repos/o/r", "")),
        ),
        (
            "mutation",
            Box::new(|| graphql(r#"{"query":"mutation{a}"}"#)),
        ),
        (
            "escaped mutation",
            Box::new(|| graphql("{\"query\":\"\\u006dutation{a}\"}")),
        ),
        (
            "escaped key",
            Box::new(|| graphql("{\"\\u0071uery\":\"mutation{a}\"}")),
        ),
        (
            "mutation after a query",
            Box::new(|| graphql(r#"{"query":"query A{a} mutation B{b}","operationName":"B"}"#)),
        ),
        (
            "batch",
            Box::new(|| graphql(r#"[{"query":"{a}"},{"query":"mutation{a}"}]"#)),
        ),
        (
            "duplicate key, mutation last",
            Box::new(|| graphql(r#"{"query":"{a}","query":"mutation{a}"}"#)),
        ),
        (
            "compressed",
            Box::new(move || {
                let mut r = graphql(gzip.clone());
                r.headers_mut()
                    .insert(header::CONTENT_ENCODING, "gzip".parse().unwrap());
                r
            }),
        ),
        ("oversized", Box::new(move || graphql(big.clone()))),
        ("invalid JSON", Box::new(|| graphql("query=mutation{a}"))),
        ("no query", Box::new(|| graphql(r#"{"id":"persisted"}"#))),
        (
            "query in the URL",
            Box::new(|| {
                request(
                    "POST",
                    API,
                    "/graphql?query=mutation{a}"
                        .replace('{', "%7B")
                        .replace('}', "%7D")
                        .as_str(),
                    r#"{"query":"{a}"}"#,
                )
            }),
        ),
    ];
    let f = Fake::start(&[]).await;
    for (what, make) in &forbidden {
        let (status, body) = f.send(Some(("personal", READ)), make()).await;
        assert!(
            status == StatusCode::FORBIDDEN || status == StatusCode::PAYLOAD_TOO_LARGE,
            "{what}: {status} {body}"
        );
        assert!(body.contains("github.write"), "{what}: {body}");
        assert_eq!(f.count(), 0, "{what} reached the server");
    }
    for (i, (what, make)) in forbidden.iter().enumerate() {
        let (status, _) = f.send(Some(("personal", WRITE)), make()).await;
        assert_eq!(status, StatusCode::OK, "{what}");
        assert_eq!(f.count(), i + 1, "{what}");
    }
}

#[tokio::test]
async fn the_server_gets_only_the_graphql_that_was_checked() {
    let f = Fake::start(&[]).await;
    let mut req = graphql(r#"{"query":"mutation{a}","query":"{ok}","x":"&query=1"}"#);
    let h = req.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        "application/x-www-form-urlencoded".parse().unwrap(),
    );
    h.insert(header::CONTENT_ENCODING, "gzip".parse().unwrap());
    let (status, _) = f.send(Some(("personal", READ)), req).await;
    assert_eq!(status, StatusCode::OK);
    let seen = f.seen.lock().unwrap();
    assert!(!String::from_utf8_lossy(&seen[0].body).contains("mutation"));
    let body: serde_json::Value = serde_json::from_slice(&seen[0].body).unwrap();
    assert_eq!(body["query"], "{ok}");
    assert_eq!(seen[0].headers[header::CONTENT_TYPE], "application/json");
    assert!(!seen[0].headers.contains_key(header::CONTENT_ENCODING));
}

#[tokio::test]
async fn method_override_headers_never_reach_the_server() {
    let f = Fake::start(&[]).await;
    let mut req = request("GET", API, "/repos/o/r", "");
    for name in [
        "X-HTTP-Method-Override",
        "X-HTTP-Method",
        "X-Method-Override",
    ] {
        req.headers_mut().insert(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            "DELETE".parse().unwrap(),
        );
    }
    f.send(Some(("personal", READ)), req).await;
    let seen = f.seen.lock().unwrap();
    assert_eq!(seen[0].method, Method::GET);
    assert!(!seen[0]
        .headers
        .keys()
        .any(|k| k.as_str().contains("method")));
}

#[tokio::test]
async fn the_session_chooses_the_login() {
    let f = Fake::start(&[]).await;
    let get = || request("GET", GIT, "/o/r", "");
    f.send(Some(("personal", WRITE)), get()).await;
    f.send(Some(("personal", WORKFLOWS)), get()).await;
    {
        let seen = f.seen.lock().unwrap();
        assert_eq!(sent_token(&seen[0].headers), "github_personal-1");
        assert_eq!(sent_token(&seen[1].headers), "github_personal_workflows-1");
    }
    for session in [None, Some(("none", WRITE)), Some(("Personal", WRITE))] {
        let (status, body) = f.send(session, get()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("no credential for this host"), "{body}");
    }
    assert_eq!(f.count(), 2);
}

#[tokio::test]
async fn a_failing_helper_refuses_with_its_reason_and_not_its_output() {
    let f = Fake::start(&[]).await;
    let (status, body) = f
        .send(Some(("work", WRITE)), request("GET", API, "/user", ""))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("gh is logged out"), "{body}");
    assert!(!body.contains("gho_partial"), "{body}");
    assert_eq!(f.count(), 0);
}

#[tokio::test]
async fn an_outdated_token_is_replaced_and_the_request_sent_once_more() {
    let f = Fake::start(&["github_personal-1"]).await;
    let session = Some(("personal", READ));
    let (status, _) = f.send(session, request("GET", API, "/user", "")).await;
    assert_eq!(status, StatusCode::OK);
    let paths: Vec<String> = f
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.path.clone())
        .collect();
    assert_eq!(paths, ["/user", "/user"]);

    let f = Fake::start(&["github_personal-1"]).await;
    let (status, _) = f.send(session, graphql(r#"{"query":"{a}"}"#)).await;
    assert_eq!(status, StatusCode::OK);
    let seen = f.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].body, seen[1].body);
}

#[tokio::test]
async fn a_second_401_is_returned() {
    let f = Fake::start(&["github_personal-1", "github_personal-2"]).await;
    let (status, _) = f
        .send(Some(("personal", READ)), request("GET", API, "/user", ""))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(f.count(), 2);
}

#[tokio::test]
async fn a_streamed_body_is_not_sent_again_but_the_next_request_has_a_new_token() {
    let f = Fake::start(&["github_personal-1"]).await;
    let session = Some(("personal", WRITE));
    let push = || request("POST", GIT, "/o/r.git/git-receive-pack", "pack");
    let (status, _) = f.send(session, push()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(f.count(), 1);
    let (status, _) = f.send(session, push()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(f.count(), 2);
}
