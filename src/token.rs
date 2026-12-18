use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const SESSION_KEY_FILE: &str = "session.key";
pub const TOKEN_PREFIX: &str = "ogt1";
const KEY_LEN: usize = 32;

#[derive(Clone)]
pub struct SessionKey {
    key: hmac::Key,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenClaims {
    pub sid: String,
    pub grants: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub iat: u64,
    pub exp: u64,
}

#[derive(Debug, Clone)]
pub struct CallerIdentity {
    pub session_id: String,
    pub project: Option<String>,
    pub profile: Option<String>,
    pub grants: Vec<String>,
    pub exp: Option<u64>,
}

impl CallerIdentity {
    pub fn from_claims(claims: TokenClaims) -> Self {
        Self {
            session_id: claims.sid,
            project: claims.project,
            profile: claims.profile,
            grants: claims.grants,
            exp: Some(claims.exp),
        }
    }

    pub fn anonymous(grants: &[String]) -> Self {
        Self {
            session_id: "anonymous".to_string(),
            project: None,
            profile: None,
            grants: grants.to_vec(),
            exp: None,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("invalid session token")]
    Invalid,
    #[error("session token expired; relaunch the session to get a new token")]
    Expired,
}

impl SessionKey {
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        if bytes.len() != KEY_LEN {
            anyhow::bail!(
                "invalid session key length: expected {KEY_LEN} bytes, got {}",
                bytes.len()
            );
        }
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, bytes),
        })
    }

    pub fn generate() -> anyhow::Result<(Self, [u8; KEY_LEN])> {
        let mut bytes = [0u8; KEY_LEN];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| anyhow::anyhow!("system random source failed"))?;
        Ok((Self::from_bytes(&bytes)?, bytes))
    }

    pub fn load_or_create(dir: &Path) -> anyhow::Result<Self> {
        let path = dir.join(SESSION_KEY_FILE);
        if path.exists() {
            let bytes = std::fs::read(&path)?;
            Self::from_bytes(&bytes)
        } else {
            Self::rotate(dir)
        }
    }

    pub fn rotate(dir: &Path) -> anyhow::Result<Self> {
        let (key, bytes) = Self::generate()?;
        std::fs::create_dir_all(dir)?;
        write_private_bytes(&dir.join(SESSION_KEY_FILE), &bytes)?;
        Ok(key)
    }

    pub fn sign(&self, claims: &TokenClaims) -> anyhow::Result<String> {
        let json = serde_json::to_vec(claims)?;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json);
        let signing_input = format!("{TOKEN_PREFIX}.{payload}");
        let tag = hmac::sign(&self.key, signing_input.as_bytes());
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tag.as_ref());
        Ok(format!("{signing_input}.{sig}"))
    }

    pub fn verify(&self, token: &str) -> Result<TokenClaims, TokenError> {
        self.verify_at(token, now_unix_secs())
    }

    pub fn verify_at(&self, token: &str, now: u64) -> Result<TokenClaims, TokenError> {
        let mut parts = token.split('.');
        let prefix = parts.next().ok_or(TokenError::Invalid)?;
        let payload_b64 = parts.next().ok_or(TokenError::Invalid)?;
        let sig_b64 = parts.next().ok_or(TokenError::Invalid)?;
        if parts.next().is_some() || prefix != TOKEN_PREFIX {
            return Err(TokenError::Invalid);
        }

        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| TokenError::Invalid)?;
        let signing_input = format!("{prefix}.{payload_b64}");
        hmac::verify(&self.key, signing_input.as_bytes(), &sig).map_err(|_| TokenError::Invalid)?;

        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| TokenError::Invalid)?;
        let claims: TokenClaims =
            serde_json::from_slice(&payload).map_err(|_| TokenError::Invalid)?;

        if now >= claims.exp {
            return Err(TokenError::Expired);
        }
        Ok(claims)
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn random_session_id() -> String {
    let mut buf = [0u8; 8];
    SystemRandom::new()
        .fill(&mut buf)
        .expect("system random source failed");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_ttl(spec: &str) -> anyhow::Result<u64> {
    let s = spec.trim();
    if s.is_empty() {
        anyhow::bail!("ttl cannot be empty");
    }
    let (num_str, mult) = match s.as_bytes().last() {
        Some(b'd') => (&s[..s.len() - 1], 86_400u64),
        Some(b'h') => (&s[..s.len() - 1], 3_600u64),
        Some(b'm') => (&s[..s.len() - 1], 60u64),
        Some(b's') => (&s[..s.len() - 1], 1u64),
        _ => (s, 1u64),
    };
    let n: u64 = num_str
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid ttl {spec:?}: use e.g. 7d, 24h, 30m, 3600s"))?;
    let secs = n
        .checked_mul(mult)
        .ok_or_else(|| anyhow::anyhow!("ttl overflow: {spec:?}"))?;
    if secs == 0 {
        anyhow::bail!("ttl must be greater than zero");
    }
    Ok(secs)
}

#[cfg(unix)]
fn write_private_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(bytes)?;
    std::fs::rename(&tmp, path)
}

#[cfg(not(unix))]
fn write_private_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_claims(iat: u64, exp: u64) -> TokenClaims {
        TokenClaims {
            sid: "0123456789abcdef".into(),
            grants: vec!["search".into(), "jira.read".into()],
            project: Some("/home/alice/devel/app".into()),
            profile: Some("work".into()),
            iat,
            exp,
        }
    }

    #[test]
    fn token_round_trip() {
        let (key, _) = SessionKey::generate().unwrap();
        let claims = sample_claims(1000, 2000);
        let tok = key.sign(&claims).unwrap();
        assert!(tok.starts_with("ogt1."));
        let decoded = key.verify_at(&tok, 1500).unwrap();
        assert_eq!(decoded, claims);
    }

    #[test]
    fn altered_byte_in_token_is_rejected() {
        let (key, _) = SessionKey::generate().unwrap();
        let tok = key.sign(&sample_claims(1000, 2000)).unwrap();

        for i in 0..tok.len() {
            let mut bytes = tok.as_bytes().to_vec();
            bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
            let mutated = String::from_utf8(bytes).unwrap();
            assert_eq!(
                key.verify_at(&mutated, 1500).unwrap_err(),
                TokenError::Invalid,
                "mutated byte at index {i} should fail verification"
            );
        }
    }

    #[test]
    fn expired_token_is_rejected() {
        let (key, _) = SessionKey::generate().unwrap();
        let tok = key.sign(&sample_claims(1000, 2000)).unwrap();
        assert_eq!(key.verify_at(&tok, 2000).unwrap_err(), TokenError::Expired);
        assert_eq!(key.verify_at(&tok, 2500).unwrap_err(), TokenError::Expired);
    }

    #[test]
    fn wrong_key_rejects_token() {
        let (k1, _) = SessionKey::generate().unwrap();
        let (k2, _) = SessionKey::generate().unwrap();
        let tok = k1.sign(&sample_claims(1000, 2000)).unwrap();
        assert_eq!(k2.verify_at(&tok, 1500).unwrap_err(), TokenError::Invalid);
    }

    #[test]
    fn session_key_persists_and_rotates() {
        let dir = tempfile::tempdir().unwrap();
        let k1 = SessionKey::load_or_create(dir.path()).unwrap();
        let k2 = SessionKey::load_or_create(dir.path()).unwrap();
        let tok = k1.sign(&sample_claims(1000, 2000)).unwrap();
        assert!(k2.verify_at(&tok, 1500).is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(SESSION_KEY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let k3 = SessionKey::rotate(dir.path()).unwrap();
        assert_eq!(k3.verify_at(&tok, 1500).unwrap_err(), TokenError::Invalid);
    }

    #[test]
    fn parses_ttl_units() {
        assert_eq!(parse_ttl("7d").unwrap(), 7 * 86_400);
        assert_eq!(parse_ttl("24h").unwrap(), 24 * 3_600);
        assert_eq!(parse_ttl("30m").unwrap(), 1_800);
        assert_eq!(parse_ttl("90s").unwrap(), 90);
        assert_eq!(parse_ttl("120").unwrap(), 120);
        assert!(parse_ttl("0d").is_err());
        assert!(parse_ttl("bogus").is_err());
    }
}
