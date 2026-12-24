use std::collections::HashMap;
use std::path::Path;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::warn;

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub default_grants: Vec<String>,
    #[serde(default)]
    pub anonymous_grants: Vec<String>,
    #[serde(default)]
    pub hosts: HashMap<String, HostConfig>,
    #[serde(default)]
    pub grants: HashMap<String, GrantConfig>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    /// The one secret every session uses. Set this or `secrets`, not both.
    #[serde(default)]
    pub secret_name: Option<String>,
    /// Chooses the secret by session; the first matching entry wins.
    #[serde(default)]
    pub secrets: Vec<SecretChoice>,
    pub header_name: String,
    pub header_value: String,
    /// An environment variable the client insists on having (e.g. a CLI that
    /// refuses to start without its API key). Proxy clients get a dummy value;
    /// the real one is injected here.
    #[serde(default)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub placeholder_env: Option<String>,
}

/// A condition left out matches every session.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct SecretChoice {
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub grant: Option<String>,
    pub secret_name: String,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GraphqlAccess {
    Read,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct GrantConfig {
    pub rules: Vec<GrantRule>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct GrantRule {
    pub host: String,
    pub methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_suffixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_tools: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphql: Option<GraphqlAccess>,
}

#[derive(Debug, Error)]
pub enum ConfigParseError {
    #[error("{0}")]
    Toml(#[from] toml::de::Error),
    #[error("{0}")]
    Validation(String),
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
        source: ConfigParseError,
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

    pub fn parse(text: &str) -> Result<Config, ConfigParseError> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigParseError> {
        for (host, h) in &self.hosts {
            if h.secret_name.is_some() != h.secrets.is_empty() {
                return Err(ConfigParseError::Validation(format!(
                    "host {host:?} must set exactly one of secret_name and secrets"
                )));
            }
            for grant in h.secrets.iter().filter_map(|c| c.grant.as_ref()) {
                if !self.grants.contains_key(grant) {
                    return Err(ConfigParseError::Validation(format!(
                        "host {host:?} chooses a secret by unknown grant {grant:?}"
                    )));
                }
            }
        }
        for (grant_name, grant) in &self.grants {
            for rule in &grant.rules {
                if !self.hosts.contains_key(&rule.host) {
                    return Err(ConfigParseError::Validation(format!(
                        "grant {grant_name:?} references unknown host {:?}",
                        rule.host
                    )));
                }
                if rule.methods.is_empty() {
                    return Err(ConfigParseError::Validation(format!(
                        "grant {grant_name:?} rule for host {:?} must list at least one method (use [\"*\"] for all)",
                        rule.host
                    )));
                }
                if rule.mcp_tools.is_some() && rule.graphql.is_some() {
                    return Err(ConfigParseError::Validation(format!(
                        "grant {grant_name:?} rule for host {:?} sets both mcp_tools and graphql",
                        rule.host
                    )));
                }
            }
        }
        for name in &self.default_grants {
            if !self.grants.contains_key(name) {
                return Err(ConfigParseError::Validation(format!(
                    "default_grants references unknown grant {name:?}"
                )));
            }
        }
        for name in &self.anonymous_grants {
            if !self.grants.contains_key(name) {
                return Err(ConfigParseError::Validation(format!(
                    "anonymous_grants references unknown grant {name:?}"
                )));
            }
        }
        Ok(())
    }

    pub fn host(&self, host_header: &str) -> Option<&HostConfig> {
        self.hosts.get(strip_port(host_header))
    }

    /// Expands `default_grants` plus requested additions and `-name` removals.
    /// Unknown grant names are returned separately so callers can warn without
    /// failing (a typo yields fewer permissions, never more).
    pub fn resolve_grants(&self, requested: &[String]) -> (Vec<String>, Vec<String>) {
        let mut active: Vec<String> = Vec::new();
        for name in &self.default_grants {
            if self.grants.contains_key(name) && !active.contains(name) {
                active.push(name.clone());
            }
        }

        let mut unknown: Vec<String> = Vec::new();
        for raw in requested {
            let item = raw.trim();
            if item.is_empty() {
                continue;
            }
            if let Some(name) = item.strip_prefix('-') {
                let name = name.trim();
                if name.is_empty() {
                    continue;
                }
                active.retain(|g| g != name);
                if !self.grants.contains_key(name) && !unknown.iter().any(|u| u == name) {
                    unknown.push(name.to_string());
                }
            } else if self.grants.contains_key(item) {
                if !active.iter().any(|g| g == item) {
                    active.push(item.to_string());
                }
            } else if !unknown.iter().any(|u| u == item) {
                unknown.push(item.to_string());
            }
        }

        (active, unknown)
    }

    /// Caller must reject unsafe paths (see `path_is_safe`) before calling this.
    pub fn matching_rules_for_grants<'a>(
        &'a self,
        grant_names: &[String],
        host: &str,
        method: &str,
        path: &str,
    ) -> Vec<(&'a str, &'a GrantRule)> {
        let mut out = Vec::new();
        for name in grant_names {
            let Some((stored_name, grant)) = self.grants.get_key_value(name) else {
                warn!(grant = %name, "token references unknown grant; skipping");
                continue;
            };
            for rule in &grant.rules {
                if rule.matches_request(host, method, path) {
                    out.push((stored_name.as_str(), rule));
                }
            }
        }
        out
    }

    pub fn grants_allowing_request(&self, host: &str, method: &str, path: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .grants
            .iter()
            .filter(|(_, grant)| {
                grant
                    .rules
                    .iter()
                    .any(|r| r.matches_request(host, method, path))
            })
            .map(|(name, _)| name.clone())
            .collect();
        out.sort();
        out
    }

    pub fn grants_allowing_graphql_writes(
        &self,
        host: &str,
        method: &str,
        path: &str,
    ) -> Vec<String> {
        let mut out: Vec<String> = self
            .grants
            .iter()
            .filter(|(_, grant)| {
                grant
                    .rules
                    .iter()
                    .any(|r| r.graphql.is_none() && r.matches_request(host, method, path))
            })
            .map(|(name, _)| name.clone())
            .collect();
        out.sort();
        out
    }

    pub fn grants_allowing_mcp_tools(
        &self,
        host: &str,
        method: &str,
        path: &str,
        tools: &[String],
    ) -> Vec<String> {
        let mut out: Vec<String> = self
            .grants
            .iter()
            .filter(|(_, grant)| {
                let matching: Vec<&GrantRule> = grant
                    .rules
                    .iter()
                    .filter(|r| r.matches_request(host, method, path))
                    .collect();
                if matching.is_empty() {
                    return false;
                }
                if matching.iter().any(|r| r.mcp_tools.is_none()) {
                    return true;
                }
                if tools.is_empty() {
                    return false;
                }
                tools
                    .iter()
                    .all(|tool| matching.iter().any(|r| r.mcp_tool_allowed(tool)))
            })
            .map(|(name, _)| name.clone())
            .collect();
        out.sort();
        out
    }
}

impl GrantRule {
    pub fn method_allowed(&self, method: &str) -> bool {
        self.methods
            .iter()
            .any(|m| m == "*" || m.eq_ignore_ascii_case(method))
    }

    /// Caller must reject unsafe paths (see `path_is_safe`) before calling this.
    pub fn path_allowed(&self, path: &str) -> bool {
        (self.paths.is_empty() || self.paths.iter().any(|p| path.starts_with(p.as_str())))
            && (self.path_suffixes.is_empty()
                || self
                    .path_suffixes
                    .iter()
                    .any(|s| path.ends_with(s.as_str())))
    }

    pub fn matches_request(&self, host: &str, method: &str, path: &str) -> bool {
        self.host == host && self.method_allowed(method) && self.path_allowed(path)
    }

    pub fn mcp_tool_allowed(&self, tool: &str) -> bool {
        match &self.mcp_tools {
            None => true,
            Some(patterns) => patterns.iter().any(|p| mcp_tool_matches(p, tool)),
        }
    }
}

pub fn mcp_tool_matches(pattern: &str, tool: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        tool.starts_with(prefix)
    } else {
        tool == pattern
    }
}

impl HostConfig {
    pub fn secret_name_for(&self, profile: Option<&str>, grants: &[String]) -> Option<&str> {
        if let Some(name) = &self.secret_name {
            return Some(name);
        }
        self.secrets
            .iter()
            .find(|c| {
                c.profile.as_deref().is_none_or(|p| profile == Some(p))
                    && c.grant.as_ref().is_none_or(|g| grants.contains(g))
            })
            .map(|c| c.secret_name.as_str())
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

/// Rejects any request path with a `.` or `..` segment, plain or
/// percent-encoded, that could escape a prefix match, rather than normalizing
/// and re-matching. Dots inside a segment, as in `compare/main...dev`, are fine.
pub fn path_is_safe(path: &str) -> bool {
    path.to_ascii_lowercase()
        .replace("%2e", ".")
        .replace("%2f", "/")
        .replace("%5c", "/")
        .split(['/', '\\'])
        .map(|segment| segment.split(';').next().unwrap_or(segment))
        .all(|segment| segment != "." && segment != "..")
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
default_grants = ["search"]
anonymous_grants = []

[hosts."api.github.com"]
secret_name = "github"
header_name = "Authorization"
header_value = "Bearer {secret}"

[hosts."example.atlassian.net"]
secret_name = "atlassian_cli"
header_name = "Authorization"
header_value = "Basic {basic_auth:alice@example.com}"

[hosts."api.search.brave.com"]
secret_name = "brave"
header_name = "X-Subscription-Token"
header_value = "{secret}"

[grants."search"]
rules = [{ host = "api.search.brave.com", methods = ["GET"], paths = ["/res/v1/web/search"] }]

[grants."github.read"]
rules = [{ host = "api.github.com", methods = ["GET"], paths = ["/repos/"] }]

[grants."jira.read"]
rules = [{ host = "example.atlassian.net", methods = ["GET"] }]

[grants."jira.write"]
rules = [{ host = "example.atlassian.net", methods = ["POST", "PUT"] }]

[grants."jira.all"]
rules = [{ host = "example.atlassian.net", methods = ["*"] }]
"#
    }

    #[test]
    fn parses_hosts_and_grants() {
        let config = Config::parse(sample_toml()).unwrap();
        assert_eq!(config.hosts.len(), 3);
        assert_eq!(config.grants.len(), 5);
        let gh = config.host("api.github.com").unwrap();
        assert_eq!(gh.secret_name.as_deref(), Some("github"));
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
    fn rejects_rule_naming_unknown_host() {
        let toml = r#"
[hosts."api.github.com"]
secret_name = "github"
header_name = "Authorization"
header_value = "Bearer {secret}"

[grants."bad"]
rules = [{ host = "missing.example", methods = ["GET"] }]
"#;
        let err = Config::parse(toml).unwrap_err();
        assert!(matches!(err, ConfigParseError::Validation(_)));
    }

    #[test]
    fn rejects_rule_missing_methods_or_empty_methods() {
        let missing = r#"
[hosts."api.github.com"]
secret_name = "github"
header_name = "Authorization"
header_value = "Bearer {secret}"

[grants."bad"]
rules = [{ host = "api.github.com" }]
"#;
        assert!(Config::parse(missing).is_err());

        let empty = r#"
[hosts."api.github.com"]
secret_name = "github"
header_name = "Authorization"
header_value = "Bearer {secret}"

[grants."bad"]
rules = [{ host = "api.github.com", methods = [] }]
"#;
        assert!(matches!(
            Config::parse(empty).unwrap_err(),
            ConfigParseError::Validation(_)
        ));
    }

    #[test]
    fn resolve_grants_expands_defaults_drops_negated_and_reports_unknown() {
        let config = Config::parse(sample_toml()).unwrap();
        let req: Vec<String> = vec!["jira.read", "-search", "typo.grant", "-also.typo"]
            .into_iter()
            .map(String::from)
            .collect();
        let (effective, unknown) = config.resolve_grants(&req);
        assert_eq!(effective, vec!["jira.read"]);
        assert_eq!(unknown, vec!["typo.grant", "also.typo"]);
    }

    #[test]
    fn matching_across_several_grants_and_wildcard_method() {
        let config = Config::parse(sample_toml()).unwrap();
        let grants = vec!["github.read".into(), "jira.write".into()];

        assert_eq!(
            config
                .matching_rules_for_grants(&grants, "api.github.com", "get", "/repos/foo/bar")
                .len(),
            1
        );
        assert!(config
            .matching_rules_for_grants(&grants, "api.github.com", "GET", "/user")
            .is_empty());
        assert_eq!(
            config
                .matching_rules_for_grants(&grants, "example.atlassian.net", "POST", "/anything")
                .len(),
            1
        );
        assert!(config
            .matching_rules_for_grants(&grants, "example.atlassian.net", "GET", "/anything")
            .is_empty());

        let all = vec!["jira.all".into()];
        assert_eq!(
            config
                .matching_rules_for_grants(&all, "example.atlassian.net", "DELETE", "/anything")
                .len(),
            1
        );
    }

    #[test]
    fn grants_allowing_request_returns_sorted_candidates() {
        let config = Config::parse(sample_toml()).unwrap();
        assert_eq!(
            config.grants_allowing_request("example.atlassian.net", "POST", "/rest/api/3/issue"),
            vec!["jira.all", "jira.write"]
        );
        assert!(config
            .grants_allowing_request("api.github.com", "DELETE", "/repos/x")
            .is_empty());
    }

    #[test]
    fn a_host_sets_exactly_one_of_secret_name_and_secrets() {
        let host = |body: &str| {
            Config::parse(&format!(
                "[hosts.\"h\"]\nheader_name = \"A\"\nheader_value = \"{{secret}}\"\n{body}"
            ))
        };
        assert!(host("secret_name = \"a\"").is_ok());
        assert!(host("secrets = [{ profile = \"p\", secret_name = \"a\" }]").is_ok());
        assert!(host("").is_err());
        assert!(host("secret_name = \"a\"\nsecrets = [{ secret_name = \"b\" }]").is_err());
        assert!(host("secrets = [{ grant = \"typo\", secret_name = \"a\" }]").is_err());
    }

    #[test]
    fn mcp_tool_pattern_matching() {
        assert!(mcp_tool_matches("jira-get-*", "jira-get-issue"));
        assert!(!mcp_tool_matches("jira-get-*", "jira-search-jql"));
        assert!(mcp_tool_matches(
            "jira-semantic-search",
            "jira-semantic-search"
        ));
        assert!(!mcp_tool_matches(
            "jira-semantic-search",
            "jira-semantic-search-2"
        ));
    }

    #[test]
    fn path_is_safe_rejects_dotdot_and_percent_encoding() {
        assert!(path_is_safe("/rest/api/3/issue/PROJ-123"));
        assert!(!path_is_safe("/rest/api/3/../admin"));
        assert!(!path_is_safe("/rest/api/3/%2e%2e/admin"));
        assert!(!path_is_safe("/rest/api/3/%2E%2E/admin"));
        assert!(!path_is_safe("/rest/api/3/.%2e%2fadmin"));
        assert!(!path_is_safe("/rest/api/3/..;x/admin"));
        assert!(!path_is_safe("/rest/api/3/..\\admin"));
        assert!(!path_is_safe("/rest/api/3/.."));
        assert!(path_is_safe("/repos/o/r/compare/main...dev"));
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
