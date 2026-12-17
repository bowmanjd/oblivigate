use std::collections::HashMap;
use std::path::Path;

use base64::Engine as _;
use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Deserialize, Clone, Default)]
pub struct Config {
    #[serde(default)]
    pub hosts: HashMap<String, HostConfig>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct HostConfig {
    pub secret_name: String,
    pub header_name: String,
    pub header_value: String,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    /// An environment variable the client insists on having (e.g. a CLI that
    /// refuses to start without its API key). Proxy clients get a dummy value;
    /// the real one is injected here.
    #[serde(default)]
    pub placeholder_env: Option<String>,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse config file {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: toml::de::Error,
    },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TemplateError {
    #[error("header_value template has no {{secret}} or {{basic_auth:...}} placeholder")]
    NoPlaceholder,
    #[error("header_value template has an unterminated {{basic_auth:...}} placeholder")]
    UnterminatedPlaceholder,
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.display().to_string(),
            source,
        })?;
        Self::parse(&text).map_err(|source| ConfigError::Parse {
            path: path.display().to_string(),
            source,
        })
    }

    pub fn parse(text: &str) -> Result<Config, toml::de::Error> {
        toml::from_str(text)
    }

    pub fn host(&self, host_header: &str) -> Option<&HostConfig> {
        self.hosts.get(strip_port(host_header))
    }
}

impl HostConfig {
    pub fn method_allowed(&self, method: &str) -> bool {
        self.allowed_methods.is_empty()
            || self
                .allowed_methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(method))
    }

    /// Caller must reject unsafe paths (see `path_is_safe`) before calling this.
    pub fn path_allowed(&self, path: &str) -> bool {
        self.allowed_paths.is_empty()
            || self
                .allowed_paths
                .iter()
                .any(|p| path.starts_with(p.as_str()))
    }

    pub fn resolve_header_value(&self, secret: &str) -> Result<String, TemplateError> {
        resolve_header_value(&self.header_value, secret)
    }
}

/// Strips a `Host` header's `:port` suffix, if present, so lookups key on
/// the bare hostname the way `config.toml` does. IPv6 literals (`[::1]:port`)
/// are left as-is since none of this proxy's configured hosts are IPv6.
pub fn strip_port(host: &str) -> &str {
    host.split(':').next().unwrap_or(host)
}

/// Rejects any request path that could be used to escape an `allowed_paths`
/// prefix match via `..` traversal or its percent-encoded form, rather than
/// normalizing and re-matching.
pub fn path_is_safe(path: &str) -> bool {
    !path.contains("..") && !path.to_ascii_lowercase().contains("%2e")
}

fn resolve_header_value(template: &str, secret: &str) -> Result<String, TemplateError> {
    const BASIC_AUTH_PREFIX: &str = "{basic_auth:";
    if let Some(start) = template.find(BASIC_AUTH_PREFIX) {
        let rest = &template[start + BASIC_AUTH_PREFIX.len()..];
        let end = rest
            .find('}')
            .ok_or(TemplateError::UnterminatedPlaceholder)?;
        let user = &rest[..end];
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{secret}"));
        let mut out = String::with_capacity(template.len() + secret.len());
        out.push_str(&template[..start]);
        out.push_str(&encoded);
        out.push_str(&rest[end + 1..]);
        Ok(out)
    } else if template.contains("{secret}") {
        Ok(template.replace("{secret}", secret))
    } else {
        Err(TemplateError::NoPlaceholder)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_toml() -> &'static str {
        r#"
[hosts."api.github.com"]
secret_name = "github"
header_name = "Authorization"
header_value = "Bearer {secret}"
allowed_methods = ["GET"]

[hosts."example.atlassian.net"]
secret_name = "atlassian_cli"
header_name = "Authorization"
header_value = "Basic {basic_auth:alice@example.com}"
allowed_paths = ["/rest/api/3/issue/"]
"#
    }

    #[test]
    fn parses_hosts() {
        let config = Config::parse(sample_toml()).unwrap();
        assert_eq!(config.hosts.len(), 2);
        let gh = config.host("api.github.com").unwrap();
        assert_eq!(gh.secret_name, "github");
    }

    #[test]
    fn host_lookup_strips_port() {
        let config = Config::parse(sample_toml()).unwrap();
        assert!(config.host("api.github.com:443").is_some());
    }

    #[test]
    fn unknown_host_is_none() {
        let config = Config::parse(sample_toml()).unwrap();
        assert!(config.host("attacker.example").is_none());
    }

    #[test]
    fn method_allowed_empty_list_allows_all() {
        let host = HostConfig {
            secret_name: "x".into(),
            header_name: "Authorization".into(),
            header_value: "{secret}".into(),
            allowed_methods: vec![],
            allowed_paths: vec![],
            placeholder_env: None,
        };
        assert!(host.method_allowed("POST"));
        assert!(host.method_allowed("get"));
    }

    #[test]
    fn method_allowed_respects_list_case_insensitively() {
        let config = Config::parse(sample_toml()).unwrap();
        let gh = config.host("api.github.com").unwrap();
        assert!(gh.method_allowed("get"));
        assert!(gh.method_allowed("GET"));
        assert!(!gh.method_allowed("POST"));
    }

    #[test]
    fn path_allowed_prefix_match() {
        let config = Config::parse(sample_toml()).unwrap();
        let jira = config.host("example.atlassian.net").unwrap();
        assert!(jira.path_allowed("/rest/api/3/issue/PROJ-123"));
        assert!(!jira.path_allowed("/rest/api/3/project/"));
    }

    #[test]
    fn path_allowed_empty_list_allows_all() {
        let config = Config::parse(sample_toml()).unwrap();
        let gh = config.host("api.github.com").unwrap();
        assert!(gh.path_allowed("/anything/at/all"));
    }

    #[test]
    fn path_is_safe_rejects_dotdot_and_percent_encoding() {
        assert!(path_is_safe("/rest/api/3/issue/PROJ-123"));
        assert!(!path_is_safe("/rest/api/3/../admin"));
        assert!(!path_is_safe("/rest/api/3/%2e%2e/admin"));
        assert!(!path_is_safe("/rest/api/3/%2E%2E/admin"));
    }

    #[test]
    fn resolves_bearer_template() {
        assert_eq!(
            resolve_header_value("Bearer {secret}", "tok123").unwrap(),
            "Bearer tok123"
        );
    }

    #[test]
    fn resolves_raw_secret_template() {
        assert_eq!(
            resolve_header_value("{secret}", "tok123").unwrap(),
            "tok123"
        );
    }

    #[test]
    fn resolves_basic_auth_template() {
        let result =
            resolve_header_value("Basic {basic_auth:alice@example.com}", "s3cret").unwrap();
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("alice@example.com:s3cret")
        );
        assert_eq!(result, expected);
    }

    #[test]
    fn rejects_template_with_no_placeholder() {
        assert_eq!(
            resolve_header_value("no placeholder here", "s3cret").unwrap_err(),
            TemplateError::NoPlaceholder
        );
    }

    #[test]
    fn rejects_unterminated_basic_auth_placeholder() {
        assert_eq!(
            resolve_header_value("Basic {basic_auth:alice", "s3cret").unwrap_err(),
            TemplateError::UnterminatedPlaceholder
        );
    }
}
