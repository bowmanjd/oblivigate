//! HTTP forward proxy on loopback TCP, for programs that cannot use the Unix
//! socket: third-party CLIs that open TLS to a fixed host themselves.
//!
//! A `CONNECT` to a configured host (or `oblivigate.internal`) is decrypted
//! with a certificate signed by a local CA, and every request inside goes
//! through the same grant and route logic as the socket. A `CONNECT` to any
//! other host is a blind byte tunnel. Clients must present a signed session
//! token in `Proxy-Authorization`, since any local account can reach a TCP port.

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, HeaderValue, Method, Request, Response, StatusCode};
use base64::Engine as _;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::config::{self, Config};
use crate::proxy::{self, ProxyState};
use crate::token::{CallerIdentity, SessionKey, TokenError};

const PLACEHOLDER: &str = "oblivigate-placeholder";

/// A per-machine CA. Its key lives beside config.toml and never leaves it;
/// clients are given only `ca.pem`. It persists across restarts so that a
/// restart does not invalidate trust bundles already handed out.
pub struct Ca {
    pub(crate) cert: rcgen::Certificate,
    key: KeyPair,
    pub pem: String,
    leaves: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

fn ca_params() -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "oblivigate");
    dn.push(DnType::CommonName, "oblivigate local CA");
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    p.not_before = rcgen::date_time_ymd(2026, 1, 1);
    p.not_after = rcgen::date_time_ymd(2046, 1, 1);
    p
}

impl Ca {
    /// Loads `ca.key`/`ca.pem` from `dir`, creating them on first use.
    pub fn load_or_create(dir: &Path) -> anyhow::Result<Ca> {
        let key_path = dir.join("ca.key");
        let pem_path = dir.join("ca.pem");
        let (key, pem) = if key_path.exists() && pem_path.exists() {
            let key = KeyPair::from_pem(&std::fs::read_to_string(&key_path)?)?;
            (key, std::fs::read_to_string(&pem_path)?)
        } else {
            let key = KeyPair::generate()?;
            let pem = ca_params().self_signed(&key)?.pem();
            std::fs::create_dir_all(dir)?;
            write_private(&key_path, &key.serialize_pem())?;
            std::fs::write(&pem_path, &pem)?;
            (key, pem)
        };
        // Leaves name the issuer by its subject and key, both of which match
        // the saved ca.pem, so this in-memory copy can sign for it.
        let cert = ca_params().self_signed(&key)?;
        Ok(Ca {
            cert,
            key,
            pem,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn server_config(&self, host: &str) -> anyhow::Result<Arc<ServerConfig>> {
        if let Some(c) = self.leaves.lock().unwrap().get(host) {
            return Ok(c.clone());
        }
        let leaf_key = KeyPair::generate()?;
        let mut p = CertificateParams::new(vec![host.to_string()])?;
        p.distinguished_name.push(DnType::CommonName, host);
        p.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.not_before = rcgen::date_time_ymd(2026, 1, 1);
        p.not_after = rcgen::date_time_ymd(2036, 1, 1);
        let leaf = p.signed_by(&leaf_key, &self.cert, &self.key)?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )?;
        // The upstream client speaks HTTP/1.1 only, so offer only that.
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        self.leaves
            .lock()
            .unwrap()
            .insert(host.to_string(), cfg.clone());
        Ok(cfg)
    }
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(text.as_bytes())?;
    std::fs::rename(&tmp, path)
}

/// Where launchers find what a client needs: `proxy.env`, the
/// proxy port and placeholder variables, and `ca.pem`, the CA certificate to trust.
pub struct ClientFiles {
    pub dir: PathBuf,
    pub port: u16,
}

impl ClientFiles {
    pub fn env_text(&self, config: &Config) -> String {
        let mut lines = vec![
            format!("OBLIVIGATE_PROXY_PORT={}", self.port),
            "NO_PROXY=localhost,127.0.0.1,::1".to_string(),
            "no_proxy=localhost,127.0.0.1,::1".to_string(),
            // Node's built-in fetch ignores the proxy variables without this.
            "NODE_USE_ENV_PROXY=1".to_string(),
        ];
        let mut placeholders: Vec<&str> = config
            .hosts
            .values()
            .filter_map(|h| h.placeholder_env.as_deref())
            .filter(|v| is_env_name(v))
            .collect();
        placeholders.sort();
        placeholders.dedup();
        lines.extend(placeholders.iter().map(|v| format!("{v}={PLACEHOLDER}")));
        lines.join("\n") + "\n"
    }

    pub fn write(&self, config: &Config, ca_pem: &str) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        std::fs::write(self.dir.join("ca.pem"), ca_pem)?;
        write_private(&self.dir.join("proxy.env"), &self.env_text(config))
    }

    pub fn remove(&self) {
        let _ = std::fs::remove_file(self.dir.join("proxy.env"));
    }
}

fn is_env_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub async fn bind(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", port)).await
}

pub async fn serve(listener: TcpListener, proxy: ProxyState, ca: Arc<Ca>) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "proxy accept failed");
                continue;
            }
        };
        let (proxy, ca) = (proxy.clone(), ca.clone());
        tokio::spawn(async move {
            let svc = service_fn(move |req| front(req, proxy.clone(), ca.clone()));
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .with_upgrades()
                .await
            {
                debug!(error = %e, "proxy connection ended with error");
            }
        });
    }
}

enum ProxyAuthError {
    Required,
    Expired,
}

fn authenticate_proxy(
    req: &Request<Incoming>,
    key: &SessionKey,
) -> Result<CallerIdentity, ProxyAuthError> {
    let Some(v) = req
        .headers()
        .get(header::PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(ProxyAuthError::Required);
    };
    let Some(b64) = v.strip_prefix("Basic ") else {
        return Err(ProxyAuthError::Required);
    };
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return Err(ProxyAuthError::Required);
    };
    let pass_bytes = raw.splitn(2, |b| *b == b':').nth(1).unwrap_or_default();
    let Ok(pass) = std::str::from_utf8(pass_bytes) else {
        return Err(ProxyAuthError::Required);
    };
    match key.verify(pass) {
        Ok(claims) => Ok(CallerIdentity::from_claims(claims)),
        Err(TokenError::Expired) => Err(ProxyAuthError::Expired),
        Err(TokenError::Invalid) => Err(ProxyAuthError::Required),
    }
}

fn plain(status: StatusCode) -> Response<Body> {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = status;
    r
}

async fn front(
    req: Request<Incoming>,
    proxy: ProxyState,
    ca: Arc<Ca>,
) -> Result<Response<Body>, Infallible> {
    let caller = match authenticate_proxy(&req, &proxy.session_key) {
        Ok(c) => c,
        Err(ProxyAuthError::Expired) => {
            return Ok(proxy::token_error_response(TokenError::Expired));
        }
        Err(ProxyAuthError::Required) => {
            let mut r = plain(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
            r.headers_mut().insert(
                header::PROXY_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"oblivigate\""),
            );
            return Ok(r);
        }
    };

    if req.method() != Method::CONNECT {
        // Plain-HTTP proxy request (absolute URI): same rules as the socket,
        // with the destination taken from the URI, not a client header.
        let Some(host) = req.uri().host().map(str::to_string) else {
            return Ok(plain(StatusCode::BAD_REQUEST));
        };
        return Ok(route(req, &host, proxy, caller).await);
    }

    let Some(authority) = req.uri().authority().cloned() else {
        return Ok(plain(StatusCode::BAD_REQUEST));
    };
    let host = authority.host().to_string();
    let port = authority.port_u16().unwrap_or(443);
    let intercept = port == 443
        && (host.eq_ignore_ascii_case(proxy::INTERNAL_HOST)
            || proxy.state.load().config.host(&host).is_some());

    if intercept {
        let server_config = match ca.server_config(&host) {
            Ok(c) => c,
            Err(e) => {
                warn!(%host, error = %e, "could not make a certificate");
                return Ok(plain(StatusCode::INTERNAL_SERVER_ERROR));
            }
        };
        tokio::spawn(async move {
            let upgraded = match hyper::upgrade::on(req).await {
                Ok(u) => u,
                Err(e) => return debug!(error = %e, "upgrade failed"),
            };
            let tls = match TlsAcceptor::from(server_config)
                .accept(TokioIo::new(upgraded))
                .await
            {
                Ok(t) => t,
                Err(e) => return warn!(%host, error = %e, "client refused TLS (CA not trusted?)"),
            };
            let svc = service_fn(move |r: Request<Incoming>| {
                let (proxy, host, caller) = (proxy.clone(), host.clone(), caller.clone());
                async move { Ok::<_, Infallible>(route(r, &host, proxy, caller).await) }
            });
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), svc)
                .await
            {
                debug!(error = %e, "intercepted connection ended with error");
            }
        });
        return Ok(plain(StatusCode::OK));
    }

    let upstream = match TcpStream::connect((host.as_str(), port)).await {
        Ok(s) => s,
        Err(e) => {
            debug!(%host, port, error = %e, "tunnel connect failed");
            return Ok(plain(StatusCode::BAD_GATEWAY));
        }
    };
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(u) => {
                let mut client = TokioIo::new(u);
                let mut upstream = upstream;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
            Err(e) => debug!(error = %e, "upgrade failed"),
        }
    });
    Ok(plain(StatusCode::OK))
}

/// Hands a request to the route logic with `Host` forced to the destination
/// the proxy itself decided on and the caller fixed from `Proxy-Authorization`.
async fn route(
    req: Request<Incoming>,
    host: &str,
    proxy: ProxyState,
    caller: CallerIdentity,
) -> Response<Body> {
    let (mut parts, body) = req.into_parts();
    parts.headers.remove(header::PROXY_AUTHORIZATION);
    parts.headers.remove("proxy-connection");
    match HeaderValue::from_str(config::strip_port(host)) {
        Ok(v) => parts.headers.insert(header::HOST, v),
        Err(_) => return plain(StatusCode::BAD_REQUEST),
    };
    proxy::handle_with_caller(proxy, Request::from_parts(parts, Body::new(body)), caller).await
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::proxy::AppState;
    use crate::token::{now_unix_secs, TokenClaims};
    use arc_swap::ArcSwap;
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsConnector;

    #[test]
    fn env_lists_port_and_placeholders_without_shared_token() {
        let config = Config::parse(
            r#"
            [hosts."api.example.com"]
            secret_name = "x"
            header_name = "X-Key"
            header_value = "{secret}"
            placeholder_env = "EXAMPLE_KEY"

            [hosts."api2.example.com"]
            secret_name = "y"
            header_name = "X-Key"
            header_value = "{secret}"
            placeholder_env = "BAD NAME; rm -rf /"
            "#,
        )
        .unwrap();
        let files = ClientFiles {
            dir: PathBuf::new(),
            port: 1234,
        };
        let text = files.env_text(&config);
        assert!(text.contains("OBLIVIGATE_PROXY_PORT=1234\n"));
        assert!(!text.contains("HTTPS_PROXY="));
        assert!(text.contains("NODE_USE_ENV_PROXY=1\n"));
        assert!(text.contains("EXAMPLE_KEY=oblivigate-placeholder\n"));
        assert!(!text.contains("BAD NAME"));
    }

    #[test]
    fn ca_persists_and_signs_leaves() {
        let dir = tempfile::tempdir().unwrap();
        let first = Ca::load_or_create(dir.path()).unwrap();
        let second = Ca::load_or_create(dir.path()).unwrap();
        assert_eq!(first.pem, second.pem);
        assert!(second.server_config("api.example.com").is_ok());
        let mode = std::fs::metadata(dir.path().join("ca.key"))
            .unwrap()
            .permissions();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(mode.mode() & 0o777, 0o600);
    }

    pub(crate) fn client_tls_trusting(ca_der: &[u8], set_alpn: bool) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_der.to_vec()))
            .expect("valid CA cert");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        if set_alpn {
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        Arc::new(cfg)
    }

    async fn connect_and_request(
        proxy_port: u16,
        ca_der: &[u8],
        token: &str,
        target_host: &str,
        raw_http_req: &str,
    ) -> String {
        let mut tcp = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let auth = base64::engine::general_purpose::STANDARD.encode(format!("oblivigate:{token}"));
        let connect_req = format!(
            "CONNECT {target_host}:443 HTTP/1.1\r\nHost: {target_host}:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        );
        tcp.write_all(connect_req.as_bytes()).await.unwrap();

        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let n = tcp.read(&mut byte).await.unwrap();
            assert!(n > 0, "proxy closed before CONNECT response");
            head.push(byte[0]);
        }
        let head_str = String::from_utf8(head).unwrap();
        assert!(
            head_str.starts_with("HTTP/1.1 200"),
            "expected 200 on CONNECT, got: {head_str}"
        );

        let connector = TlsConnector::from(client_tls_trusting(ca_der, true));
        let sni = ServerName::try_from(target_host.to_string()).unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();
        tls.write_all(raw_http_req.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();

        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        String::from_utf8(resp).unwrap()
    }

    #[tokio::test]
    async fn forward_proxy_allows_granted_token_and_refuses_other_token() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(Ca::load_or_create(dir.path()).unwrap());
        let ca_der = ca.cert.der().to_vec();

        // Local HTTPS upstream server echoing the Authorization header it received.
        let upstream_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let upstream_tls = ca.server_config("127.0.0.1").unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = upstream_listener.accept().await else {
                    break;
                };
                let acceptor = TlsAcceptor::from(upstream_tls.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let auth = req
                            .headers()
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let leaked_tok = req.headers().get(proxy::TOKEN_HEADER).is_some();
                        let leaked_proxy_auth =
                            req.headers().get(header::PROXY_AUTHORIZATION).is_some();
                        let body = serde_json::json!({
                            "authorization": auth,
                            "leaked_tok": leaked_tok,
                            "leaked_proxy_auth": leaked_proxy_auth,
                        })
                        .to_string();
                        Ok::<_, Infallible>(Response::new(Body::from(body)))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });

        let config = Config::parse(
            r#"
            [hosts."api.local.test"]
            secret_name = "test_secret"
            header_name = "Authorization"
            header_value = "Bearer {secret}"

            [grants."items.read"]
            rules = [{ host = "api.local.test", methods = ["GET"], paths = ["/items"] }]

            [grants."items.write"]
            rules = [{ host = "api.local.test", methods = ["POST"], paths = ["/items"] }]
            "#,
        )
        .unwrap();
        let mut secrets = HashMap::new();
        secrets.insert("test_secret".into(), "real-upstream-secret".into());

        let (key, _) = SessionKey::generate().unwrap();
        let https_connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config((*client_tls_trusting(&ca_der, false)).clone())
            .https_only()
            .enable_http1()
            .build();
        let client = Client::builder(TokioExecutor::new()).build(https_connector);

        let proxy_state = ProxyState {
            state: Arc::new(ArcSwap::from_pointee(AppState { config, secrets })),
            client,
            session_key: key.clone(),
            upstream_override: Some(format!("127.0.0.1:{upstream_port}")),
        };

        let proxy_listener = bind(0).await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        tokio::spawn(serve(proxy_listener, proxy_state, ca.clone()));

        let now = now_unix_secs();
        let read_token = key
            .sign(&TokenClaims {
                sid: "reader".into(),
                grants: vec!["items.read".into()],
                project: Some("/tmp/proj".into()),
                profile: Some("work".into()),
                iat: now,
                exp: now + 3600,
            })
            .unwrap();
        let write_token = key
            .sign(&TokenClaims {
                sid: "writer".into(),
                grants: vec!["items.write".into()],
                project: Some("/tmp/proj".into()),
                profile: Some("work".into()),
                iat: now,
                exp: now + 3600,
            })
            .unwrap();

        let inner_req = "GET /items HTTP/1.1\r\nHost: api.local.test\r\nX-Oblivigate-Token: spoofed\r\nConnection: close\r\n\r\n";

        // Allowed with read_token: real secret injected, proxy token headers stripped.
        let ok_resp = connect_and_request(
            proxy_port,
            &ca_der,
            &read_token,
            "api.local.test",
            inner_req,
        )
        .await;
        assert!(
            ok_resp.starts_with("HTTP/1.1 200"),
            "unexpected response: {ok_resp}"
        );
        let body = ok_resp.split("\r\n\r\n").nth(1).unwrap();
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["authorization"], "Bearer real-upstream-secret");
        assert_eq!(json["leaked_tok"], false);
        assert_eq!(json["leaked_proxy_auth"], false);

        // Refused with write_token: readable 403 naming items.read.
        let denied_resp = connect_and_request(
            proxy_port,
            &ca_der,
            &write_token,
            "api.local.test",
            inner_req,
        )
        .await;
        assert!(
            denied_resp.starts_with("HTTP/1.1 403"),
            "unexpected response: {denied_resp}"
        );
        let body = denied_resp.split("\r\n\r\n").nth(1).unwrap();
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["host"], "api.local.test");
        assert_eq!(json["method"], "GET");
        assert_eq!(json["path"], "/items");
        assert_eq!(json["matching_grants"], serde_json::json!(["items.read"]));

        // Introspection works over CONNECT to oblivigate.internal too.
        let session_req =
            "GET /session HTTP/1.1\r\nHost: oblivigate.internal\r\nConnection: close\r\n\r\n";
        let sess_resp = connect_and_request(
            proxy_port,
            &ca_der,
            &read_token,
            "oblivigate.internal",
            session_req,
        )
        .await;
        assert!(
            sess_resp.starts_with("HTTP/1.1 200"),
            "unexpected response: {sess_resp}"
        );
        let body = sess_resp.split("\r\n\r\n").nth(1).unwrap();
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["session_id"], "reader");
        assert_eq!(json["grants"][0]["name"], "items.read");

        // Expired token gets 401 with relaunch guidance; bogus token gets 407.
        let expired_token = key
            .sign(&TokenClaims {
                sid: "old".into(),
                grants: vec!["items.read".into()],
                project: None,
                profile: None,
                iat: 100,
                exp: 200,
            })
            .unwrap();
        for (tok, expected_prefix) in [
            (&expired_token, "HTTP/1.1 401"),
            (&"ogt1.bad.sig".to_string(), "HTTP/1.1 407"),
        ] {
            let mut tcp = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
            let auth =
                base64::engine::general_purpose::STANDARD.encode(format!("oblivigate:{tok}"));
            let req = format!(
                "CONNECT api.local.test:443 HTTP/1.1\r\nHost: api.local.test:443\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n"
            );
            tcp.write_all(req.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            tcp.read_to_end(&mut out).await.unwrap();
            let out_str = String::from_utf8(out).unwrap();
            assert!(
                out_str.starts_with(expected_prefix),
                "expected {expected_prefix}, got: {out_str}"
            );
        }
    }
}
