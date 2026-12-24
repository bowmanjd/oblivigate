mod auth;
mod config;
#[cfg(unix)]
mod forward;
#[cfg(all(test, unix))]
mod github_tests;
mod graphql;
mod mcp;
mod proxy;
mod service;
mod token;
mod transport;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use clap::{Args, Parser, Subcommand};
use notify::{RecursiveMode, Watcher};
use tracing::{error, info};

use auth::AuthConfig;
use config::Config;
use proxy::{AppState, ProxyState, Secret};
use token::{SessionKey, TokenClaims};

#[derive(Parser)]
#[command(name = "oblivigate", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the proxy in the foreground (default if no subcommand is given).
    Run(RunArgs),
    /// Mint a signed session capability token for a set of grants.
    Token(TokenArgs),
    /// Rotate session.key (invalidating all live session tokens) and restart the service.
    RotateSessionKey(RotateArgs),
    /// Install, uninstall, start, or stop the background service.
    Service {
        #[command(subcommand)]
        action: service::Action,
    },
}

#[derive(Args, Default)]
struct RunArgs {
    /// Path to config.toml. Defaults to $XDG_CONFIG_HOME/oblivigate/config.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Path to auth.toml. Defaults to $XDG_CONFIG_HOME/oblivigate/auth.toml.
    #[arg(long)]
    auth: Option<PathBuf>,
    /// Unix socket path. Defaults to $XDG_RUNTIME_DIR/oblivigate/proxy.sock.
    #[cfg(unix)]
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Also run an HTTPS forward proxy on this loopback port, for programs
    /// that cannot use the socket. Off unless given.
    #[cfg(unix)]
    #[arg(long)]
    proxy_port: Option<u16>,
    /// TCP port on the loopback interface (127.0.0.1). Defaults to 39876.
    #[cfg(windows)]
    #[arg(long)]
    port: Option<u16>,
}

#[derive(Args, Debug)]
struct TokenArgs {
    /// Path to config.toml. Defaults to $XDG_CONFIG_HOME/oblivigate/config.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Comma-separated grants to add, or -name to drop a default grant.
    #[arg(long, value_delimiter = ',', allow_hyphen_values = true)]
    grants: Vec<String>,
    /// Project directory recorded in the token for audit logs.
    #[arg(long)]
    project: Option<String>,
    /// Profile name recorded in the token for audit logs.
    #[arg(long)]
    profile: Option<String>,
    /// Token lifetime (e.g. 7d, 24h, 30m). Defaults to 7d.
    #[arg(long, default_value = "7d")]
    ttl: String,
}

#[derive(Args, Debug, Default)]
struct RotateArgs {
    /// Path to config.toml (session.key lives beside it).
    #[arg(long)]
    config: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    match cli
        .command
        .unwrap_or_else(|| Command::Run(RunArgs::default()))
    {
        Command::Run(args) => run(args).await,
        Command::Token(args) => mint_token(args),
        Command::RotateSessionKey(args) => rotate_session_key(args),
        Command::Service { action } => service::dispatch(action),
    }
}

fn mint_token(args: TokenArgs) -> anyhow::Result<()> {
    let config_path = args.config.unwrap_or_else(default_config_path);
    let config_dir = config_path.parent().unwrap_or(Path::new("."));
    let config = Config::load(&config_path)?;
    let session_key = SessionKey::load_or_create(config_dir)?;
    let ttl_secs = token::parse_ttl(&args.ttl)?;

    let (effective, unknown) = config.resolve_grants(&args.grants);
    for name in &unknown {
        eprintln!("oblivigate: unknown grant '{name}' (ignored)");
    }

    let iat = token::now_unix_secs();
    let claims = TokenClaims {
        sid: token::random_session_id(),
        grants: effective.clone(),
        project: args.project,
        profile: args.profile,
        iat,
        exp: iat.saturating_add(ttl_secs),
    };
    let tok = session_key.sign(&claims)?;
    println!("export OBLIVIGATE_TOKEN={tok}");
    if effective.is_empty() {
        eprintln!("grants: (none)");
    } else {
        eprintln!("grants: {}", effective.join(", "));
    }
    Ok(())
}

fn rotate_session_key(args: RotateArgs) -> anyhow::Result<()> {
    let config_path = args.config.unwrap_or_else(default_config_path);
    let config_dir = config_path.parent().unwrap_or(Path::new("."));
    SessionKey::rotate(config_dir)?;
    eprintln!(
        "oblivigate: rotated {}",
        config_dir.join(token::SESSION_KEY_FILE).display()
    );

    #[cfg(target_os = "linux")]
    {
        match std::process::Command::new("systemctl")
            .args(["--user", "try-restart", "oblivigate.service"])
            .status()
        {
            Ok(s) if s.success() => eprintln!("oblivigate: restarted oblivigate.service"),
            Ok(s) => eprintln!("oblivigate: systemctl try-restart exited with {s}"),
            Err(e) => eprintln!("oblivigate: could not restart service via systemctl: {e}"),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = service::dispatch(service::Action::Stop);
        if let Err(e) = service::dispatch(service::Action::Start) {
            eprintln!("oblivigate: could not restart service automatically: {e}");
        }
    }
    Ok(())
}

async fn run(args: RunArgs) -> anyhow::Result<()> {
    let config_path = args.config.unwrap_or_else(default_config_path);
    let auth_path = args.auth.unwrap_or_else(default_auth_path);
    let config_dir = config_path.parent().unwrap_or(Path::new("."));

    let state = Arc::new(ArcSwap::from_pointee(load_state(&config_path, &auth_path)?));
    let session_key = SessionKey::load_or_create(config_dir)?;

    let client = proxy::make_https_client();
    let proxy_state = ProxyState {
        state: state.clone(),
        client,
        session_key,
        #[cfg(test)]
        upstream_override: None,
    };

    #[cfg(unix)]
    let socket_path = args.socket.unwrap_or_else(transport::default_socket_path);
    #[cfg(unix)]
    let client_files = match args.proxy_port {
        Some(port) => {
            let ca = Arc::new(forward::Ca::load_or_create(config_dir)?);
            let listener = forward::bind(port).await?;
            let files = Arc::new(forward::ClientFiles {
                dir: socket_path
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_default(),
                port,
            });
            files.write(&state.load().config, &ca.pem)?;
            info!(port, "oblivigate forward proxy listening");
            tokio::spawn(forward::serve(listener, proxy_state.clone(), ca.clone()));
            Some((files, ca))
        }
        None => None,
    };
    #[cfg(unix)]
    let on_reload: Box<dyn Fn(&AppState) + Send> = match client_files.clone() {
        Some((files, ca)) => Box::new(move |s: &AppState| {
            if let Err(error) = files.write(&s.config, &ca.pem) {
                error!(%error, "failed to rewrite proxy client files");
            }
        }),
        None => Box::new(|_: &AppState| {}),
    };
    #[cfg(windows)]
    let on_reload: Box<dyn Fn(&AppState) + Send> = Box::new(|_: &AppState| {});

    let _watcher = watch_for_changes(
        config_path.clone(),
        auth_path.clone(),
        state.clone(),
        on_reload,
    )?;
    let app = proxy::router(proxy_state);

    #[cfg(unix)]
    {
        let listener = transport::bind(&socket_path).await?;
        info!(socket = %socket_path.display(), "oblivigate listening");

        let shutdown_socket_path = socket_path.clone();
        let result = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                transport::wait_for_shutdown_signal().await;
                info!("shutdown signal received");
            })
            .await;
        transport::unlink(&shutdown_socket_path);
        if let Some((files, _)) = &client_files {
            files.remove();
        }
        result.map_err(Into::into)
    }
    #[cfg(windows)]
    {
        let port = args.port.unwrap_or_else(transport::default_port);
        let listener = transport::bind(port).await?;
        info!(port, "oblivigate listening");

        let result = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                transport::wait_for_shutdown_signal().await;
                info!("shutdown signal received");
            })
            .await;
        transport::unlink(port);
        result.map_err(Into::into)
    }
}

fn load_state(config_path: &Path, auth_path: &Path) -> anyhow::Result<AppState> {
    let config = Config::load(config_path)?;
    let auth = AuthConfig::load(auth_path)?;

    let mut secrets = HashMap::new();
    for (name, result) in auth::resolve_all(&auth) {
        match result {
            Ok(value) => {
                secrets.insert(name, Secret::Fixed(value));
            }
            Err(error) => {
                error!(secret = %name, %error, "failed to resolve secret; hosts depending on it will get 403");
            }
        }
    }
    for (name, secret) in auth::refreshed_secrets(&auth) {
        secrets.insert(name, Secret::Refreshed(secret));
    }
    Ok(AppState { config, secrets })
}

fn canonical_or_given(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn watch_for_changes(
    config_path: PathBuf,
    auth_path: PathBuf,
    state: Arc<ArcSwap<AppState>>,
    on_reload: Box<dyn Fn(&AppState) + Send>,
) -> anyhow::Result<notify::RecommendedWatcher> {
    let config_path = canonical_or_given(&config_path);
    let auth_path = canonical_or_given(&auth_path);

    let dirs_to_watch: Vec<PathBuf> = [&config_path, &auth_path]
        .iter()
        .filter_map(|p| p.parent().map(Path::to_path_buf))
        .fold(Vec::new(), |mut acc, dir| {
            if !acc.contains(&dir) {
                acc.push(dir);
            }
            acc
        });

    let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        let event = match res {
            Ok(event) => event,
            Err(error) => {
                error!(%error, "file watcher error");
                return;
            }
        };
        let relevant = event
            .paths
            .iter()
            .any(|p| p == &config_path || p == &auth_path);
        if !relevant {
            return;
        }
        match load_state(&config_path, &auth_path) {
            Ok(new_state) => {
                info!("config or auth file changed; reloaded");
                on_reload(&new_state);
                state.store(Arc::new(new_state));
            }
            Err(error) => {
                error!(%error, "failed to reload config/auth after change; keeping previous state");
            }
        }
    })?;

    for dir in &dirs_to_watch {
        watcher.watch(dir, RecursiveMode::NonRecursive)?;
    }
    Ok(watcher)
}

fn default_config_dir() -> PathBuf {
    directories::BaseDirs::new()
        .map(|dirs| dirs.config_dir().join("oblivigate"))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn default_config_path() -> PathBuf {
    default_config_dir().join("config.toml")
}

fn default_auth_path() -> PathBuf {
    default_config_dir().join("auth.toml")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_token_with_leading_hyphen_grant() {
        let cli = Cli::try_parse_from([
            "oblivigate",
            "token",
            "--grants",
            "-search,jira.read",
            "--project",
            "/home/alice/devel/x",
            "--profile",
            "work",
            "--ttl",
            "24h",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Token(args)) => {
                assert_eq!(args.grants, vec!["-search", "jira.read"]);
                assert_eq!(args.project.as_deref(), Some("/home/alice/devel/x"));
                assert_eq!(args.profile.as_deref(), Some("work"));
                assert_eq!(args.ttl, "24h");
            }
            _ => panic!("expected Token subcommand"),
        }
    }

    #[test]
    fn cli_parses_rotate_session_key() {
        let cli = Cli::try_parse_from(["oblivigate", "rotate-session-key"]).unwrap();
        assert!(matches!(cli.command, Some(Command::RotateSessionKey(_))));
    }
}
