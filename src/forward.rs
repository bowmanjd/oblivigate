//! HTTP forward proxy on loopback TCP, for programs that cannot use the Unix
//! socket: third-party CLIs that open TLS to a fixed host themselves.
//!
//! A `CONNECT` to a configured host is decrypted with a certificate signed by
//! a local CA, and the request inside goes through the same route logic as the
//! socket. A `CONNECT` to any other host is a blind byte tunnel. Clients must
//! present the proxy token, since any local account can reach a TCP port.

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::State;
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

const PLACEHOLDER: &str = "oblivigate-placeholder";

/// A per-machine CA. Its key lives beside config.toml and never leaves it;
/// clients are given only `ca.pem`. It persists across restarts so that a
/// restart does not invalidate trust bundles already handed out.
pub struct Ca {
    cert: rcgen::Certificate,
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

    fn server_config(&self, host: &str) -> anyhow::Result<Arc<ServerConfig>> {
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

pub fn new_token() -> String {
    use ring::rand::SecureRandom;
    let mut buf = [0u8; 24];
    ring::rand::SystemRandom::new()
        .fill(&mut buf)
        .expect("system random source failed");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Where launchers find what a client needs: `proxy.env`, the
/// variables to set, and `ca.pem`, the certificate to trust.
pub struct ClientFiles {
    pub dir: PathBuf,
    pub port: u16,
    pub token: String,
}

impl ClientFiles {
    pub fn env_text(&self, config: &Config) -> String {
        let url = format!("http://oblivigate:{}@127.0.0.1:{}", self.token, self.port);
        let mut lines = vec![
            format!("HTTPS_PROXY={url}"),
            format!("https_proxy={url}"),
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

pub async fn serve(listener: TcpListener, proxy: ProxyState, ca: Arc<Ca>, token: String) {
    let token = Arc::new(token);
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "proxy accept failed");
                continue;
            }
        };
        let (proxy, ca, token) = (proxy.clone(), ca.clone(), token.clone());
        tokio::spawn(async move {
            let svc = service_fn(move |req| front(req, proxy.clone(), ca.clone(), token.clone()));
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

fn token_ok(req: &Request<Incoming>, token: &str) -> bool {
    let Some(v) = req
        .headers()
        .get(header::PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(b64) = v.strip_prefix("Basic ") else {
        return false;
    };
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let pass = raw.splitn(2, |b| *b == b':').nth(1).unwrap_or_default();
    constant_time_eq(pass, token.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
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
    token: Arc<String>,
) -> Result<Response<Body>, Infallible> {
    if !token_ok(&req, &token) {
        let mut r = plain(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        r.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"oblivigate\""),
        );
        return Ok(r);
    }

    if req.method() != Method::CONNECT {
        // Plain-HTTP proxy request (absolute URI): same rules as the socket,
        // with the destination taken from the URI, not a client header.
        let Some(host) = req.uri().host().map(str::to_string) else {
            return Ok(plain(StatusCode::BAD_REQUEST));
        };
        return Ok(route(req, &host, proxy).await);
    }

    let Some(authority) = req.uri().authority().cloned() else {
        return Ok(plain(StatusCode::BAD_REQUEST));
    };
    let host = authority.host().to_string();
    let port = authority.port_u16().unwrap_or(443);
    let intercept = port == 443 && proxy.state.load().config.host(&host).is_some();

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
                let (proxy, host) = (proxy.clone(), host.clone());
                async move { Ok::<_, Infallible>(route(r, &host, proxy).await) }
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

/// Hands a request to the socket's route logic, with `Host` forced to the
/// destination the proxy itself decided on.
async fn route(req: Request<Incoming>, host: &str, proxy: ProxyState) -> Response<Body> {
    let (mut parts, body) = req.into_parts();
    parts.headers.remove(header::PROXY_AUTHORIZATION);
    parts.headers.remove("proxy-connection");
    match HeaderValue::from_str(config::strip_port(host)) {
        Ok(v) => parts.headers.insert(header::HOST, v),
        Err(_) => return plain(StatusCode::BAD_REQUEST),
    };
    proxy::handle(State(proxy), Request::from_parts(parts, Body::new(body))).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_lists_proxy_and_placeholders() {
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
            token: "tok".into(),
        };
        let text = files.env_text(&config);
        assert!(text.contains("HTTPS_PROXY=http://oblivigate:tok@127.0.0.1:1234\n"));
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

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
}
