use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Deserializer};
use thiserror::Error;

#[derive(Debug, Deserialize, Clone, Default)]
pub struct AuthConfig {
    #[serde(default)]
    pub secrets: HashMap<String, SecretSpec>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(untagged)]
pub enum SecretSpec {
    /// `"env:VARNAME"` — validated at resolve time.
    EnvString(String),
    File {
        file: String,
    },
    Cmd {
        cmd: Vec<String>,
        /// Run on first use, then again once this much time has passed.
        #[serde(default, deserialize_with = "refresh_interval")]
        refresh: Option<Duration>,
    },
    Keychain {
        keychain: KeychainRef,
    },
}

fn refresh_interval<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Duration>, D::Error> {
    let text = String::deserialize(d)?;
    crate::token::parse_ttl(&text)
        .map(|secs| Some(Duration::from_secs(secs)))
        .map_err(serde::de::Error::custom)
}

#[derive(Debug, Deserialize, Clone)]
pub struct KeychainRef {
    pub service: String,
    pub account: String,
}

#[derive(Debug, Error)]
pub enum AuthConfigError {
    #[error("failed to read auth file {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse auth file {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: toml::de::Error,
    },
}

/// Resolver-failure messages are safe to log: they never contain secret
/// values, only the kind of failure and (for `cmd`) the exit status.
#[derive(Debug, Error)]
pub enum ResolveError {
    #[error("secret spec {0:?} is not of the form \"env:VARNAME\"")]
    InvalidEnvSpec(String),
    #[error("environment variable {0} is not set")]
    EnvNotSet(String),
    #[error("failed to read file {path}: {source}")]
    File {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to spawn command {cmd:?}: {source}")]
    CmdSpawn {
        cmd: Vec<String>,
        #[source]
        source: std::io::Error,
    },
    #[error("command {cmd:?} exited with status {status}")]
    CmdFailed { cmd: Vec<String>, status: String },
    #[error("command {cmd:?} produced non-UTF-8 output")]
    CmdNotUtf8 { cmd: Vec<String> },
    #[error("keychain lookup failed for service={service:?} account={account:?}: {source}")]
    Keychain {
        service: String,
        account: String,
        #[source]
        source: keyring::Error,
    },
}

impl AuthConfig {
    pub fn load(path: &Path) -> Result<AuthConfig, AuthConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| AuthConfigError::Read {
            path: path.display().to_string(),
            source,
        })?;
        Self::parse(&text).map_err(|source| AuthConfigError::Parse {
            path: path.display().to_string(),
            source,
        })
    }

    pub fn parse(text: &str) -> Result<AuthConfig, toml::de::Error> {
        toml::from_str(text)
    }
}

/// Resolves every secret without `refresh` to its plaintext. Called once at
/// startup and again on every hot-reload — never per-request. A failure for one
/// secret does not prevent resolving the others; the caller decides how to
/// treat hosts that depend on a failed secret (see proxy.rs: 403, not a
/// crash).
pub fn resolve_all(auth: &AuthConfig) -> HashMap<String, Result<String, ResolveError>> {
    auth.secrets
        .iter()
        .filter(|(_, spec)| {
            !matches!(
                spec,
                SecretSpec::Cmd {
                    refresh: Some(_),
                    ..
                }
            )
        })
        .map(|(name, spec)| (name.clone(), resolve(spec)))
        .collect()
}

/// The secrets whose `cmd` runs on demand instead of at startup.
pub fn refreshed_secrets(auth: &AuthConfig) -> HashMap<String, Arc<RefreshedSecret>> {
    auth.secrets
        .iter()
        .filter_map(|(name, spec)| match spec {
            SecretSpec::Cmd {
                cmd,
                refresh: Some(every),
            } => Some((name.clone(), RefreshedSecret::new(cmd.clone(), *every))),
            _ => None,
        })
        .collect()
}

fn resolve(spec: &SecretSpec) -> Result<String, ResolveError> {
    match spec {
        SecretSpec::EnvString(s) => {
            let var = s
                .strip_prefix("env:")
                .ok_or_else(|| ResolveError::InvalidEnvSpec(s.clone()))?;
            std::env::var(var).map_err(|_| ResolveError::EnvNotSet(var.to_string()))
        }
        SecretSpec::File { file } => {
            let path = expand_tilde(file);
            std::fs::read_to_string(&path)
                .map(|s| trim_trailing_newline(&s).to_string())
                .map_err(|source| ResolveError::File {
                    path: path.display().to_string(),
                    source,
                })
        }
        SecretSpec::Cmd { cmd, .. } => resolve_cmd(cmd),
        SecretSpec::Keychain { keychain } => {
            keyring::Entry::new(&keychain.service, &keychain.account)
                .and_then(|entry| entry.get_password())
                .map_err(|source| ResolveError::Keychain {
                    service: keychain.service.clone(),
                    account: keychain.account.clone(),
                    source,
                })
        }
    }
}

fn resolve_cmd(cmd: &[String]) -> Result<String, ResolveError> {
    let output = run_cmd(cmd)?;
    if !output.status.success() {
        return Err(ResolveError::CmdFailed {
            cmd: cmd.to_vec(),
            status: output.status.to_string(),
        });
    }
    String::from_utf8(output.stdout)
        .map(|s| trim_trailing_newline(&s).to_string())
        .map_err(|_| ResolveError::CmdNotUtf8 { cmd: cmd.to_vec() })
}

fn run_cmd(cmd: &[String]) -> Result<std::process::Output, ResolveError> {
    let (program, args) = cmd.split_first().ok_or_else(|| ResolveError::CmdSpawn {
        cmd: cmd.to_vec(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "empty cmd array"),
    })?;
    let expanded_args: Vec<PathBuf> = args.iter().map(|a| expand_tilde(a)).collect();
    Command::new(program)
        .args(&expanded_args)
        .output()
        .map_err(|source| ResolveError::CmdSpawn {
            cmd: cmd.to_vec(),
            source,
        })
}

mod refreshed;
pub use refreshed::RefreshedSecret;

fn trim_trailing_newline(s: &str) -> &str {
    s.trim_end_matches(['\n', '\r'])
}

fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parses_mixed_secret_forms() {
        let toml = r#"
        [secrets]
        a = { cmd = ["printf", "hi"] }
        b = "env:SOME_VAR"
        c = { file = "/tmp/x" }
        d = { keychain = { service = "svc", account = "acct" } }
        "#;
        let auth = AuthConfig::parse(toml).unwrap();
        assert_eq!(auth.secrets.len(), 4);
    }

    #[test]
    fn refresh_must_be_a_duration_and_defers_the_command() {
        let auth =
            AuthConfig::parse("[secrets]\na = { cmd = [\"false\"], refresh = \"5m\" }").unwrap();
        assert!(resolve_all(&auth).is_empty());
        assert!(refreshed_secrets(&auth).contains_key("a"));
        let bad = "[secrets]\na = { cmd = [\"false\"], refresh = \"soon\" }";
        assert!(AuthConfig::parse(bad).is_err());
    }

    #[test]
    fn resolves_env_secret() {
        std::env::set_var("API_CREDENTIAL_PROXY_TEST_VAR", "test-value");
        let spec = SecretSpec::EnvString("env:API_CREDENTIAL_PROXY_TEST_VAR".to_string());
        assert_eq!(resolve(&spec).unwrap(), "test-value");
        std::env::remove_var("API_CREDENTIAL_PROXY_TEST_VAR");
    }

    #[test]
    fn env_secret_without_prefix_is_invalid() {
        let spec = SecretSpec::EnvString("SOME_VAR".to_string());
        assert!(matches!(
            resolve(&spec),
            Err(ResolveError::InvalidEnvSpec(_))
        ));
    }

    #[test]
    fn missing_env_var_errors() {
        let spec = SecretSpec::EnvString("env:API_CREDENTIAL_PROXY_DEFINITELY_UNSET".to_string());
        assert!(matches!(resolve(&spec), Err(ResolveError::EnvNotSet(_))));
    }

    #[test]
    fn resolves_file_secret_trimming_trailing_newline() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"file-secret\n").unwrap();
        let spec = SecretSpec::File {
            file: file.path().to_string_lossy().into_owned(),
        };
        assert_eq!(resolve(&spec).unwrap(), "file-secret");
    }

    #[test]
    fn missing_file_errors() {
        let spec = SecretSpec::File {
            file: "/nonexistent/path/for/api-credential-proxy-test".to_string(),
        };
        assert!(matches!(resolve(&spec), Err(ResolveError::File { .. })));
    }

    #[test]
    fn resolves_cmd_secret_trimming_trailing_newline() {
        #[cfg(unix)]
        let cmd = vec!["printf".to_string(), "cmd-secret\n".to_string()];
        #[cfg(windows)]
        let cmd = vec![
            "cmd".to_string(),
            "/C".to_string(),
            "echo".to_string(),
            "cmd-secret".to_string(),
        ];
        let spec = SecretSpec::Cmd { cmd, refresh: None };
        assert_eq!(resolve(&spec).unwrap(), "cmd-secret");
    }

    // Tilde expansion in cmd argv is a `~/`-path convention, so this only
    // applies (and is only tested) on Unix; expand_tilde() is a no-op on
    // Windows regardless, same as the existing `File` resolver.
    #[cfg(unix)]
    #[test]
    fn resolves_cmd_secret_with_tilde_expanded_argv() {
        // Real $HOME may not exist/be writable (e.g. Nix's sandboxed build
        // HOME=/homeless-shelter), so point HOME at a real tempdir instead
        // of relying on the ambient environment.
        let home_dir = tempfile::tempdir().unwrap();
        let real_home = std::env::var_os("HOME");
        std::env::set_var("HOME", home_dir.path());

        let mut file = tempfile::NamedTempFile::new_in(home_dir.path()).unwrap();
        file.write_all(b"tilde-secret").unwrap();
        let filename = file.path().file_name().unwrap().to_string_lossy();
        let tilde_path = format!("~/{filename}");

        let cmd = vec!["cat".to_string(), tilde_path];
        let spec = SecretSpec::Cmd { cmd, refresh: None };
        let result = resolve(&spec);

        match real_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }

        assert_eq!(result.unwrap(), "tilde-secret");
    }

    #[test]
    fn failing_cmd_errors_without_panicking() {
        #[cfg(unix)]
        let cmd = vec!["false".to_string()];
        #[cfg(windows)]
        let cmd = vec![
            "cmd".to_string(),
            "/C".to_string(),
            "exit".to_string(),
            "1".to_string(),
        ];
        let spec = SecretSpec::Cmd { cmd, refresh: None };
        assert!(matches!(
            resolve(&spec),
            Err(ResolveError::CmdFailed { .. })
        ));
    }

    #[test]
    fn resolve_all_isolates_failures() {
        std::env::set_var("API_CREDENTIAL_PROXY_TEST_VAR2", "good-value");
        let mut secrets = HashMap::new();
        secrets.insert(
            "good".to_string(),
            SecretSpec::EnvString("env:API_CREDENTIAL_PROXY_TEST_VAR2".to_string()),
        );
        secrets.insert(
            "bad".to_string(),
            SecretSpec::Cmd {
                cmd: vec!["false".to_string()],
                refresh: None,
            },
        );
        let auth = AuthConfig { secrets };
        let resolved = resolve_all(&auth);
        assert_eq!(
            resolved.get("good").unwrap().as_ref().unwrap(),
            "good-value"
        );
        assert!(resolved.get("bad").unwrap().is_err());
        std::env::remove_var("API_CREDENTIAL_PROXY_TEST_VAR2");
    }
}
