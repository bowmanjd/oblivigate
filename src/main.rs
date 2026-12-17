mod auth;
mod config;
#[cfg(unix)]
mod forward;
mod proxy;
mod service;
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
use proxy::{AppState, ProxyState};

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
    /// Unix socket path. Defaults to $XDG_RUNTIME_DIR/api-credential-proxy/proxy.sock.
    #[cfg(unix)]
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Also run an HTTPS forward proxy on this loopback port, for programs
    /// that cannot use the socket. Off unless given.
    #[cfg(unix)]
    #[arg(long)]
    proxy_port: Option<u16>,
    /// TCP port on the loopback interface (127.0.0.1). Defaults to 47932.
    #[cfg(windows)]
    #[arg(long)]
    port: Option<u16>,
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
        Command::Service { action } => service::dispatch(action),
    }
}

async fn run(args: RunArgs) -> anyhow::Result<()> {
    let config_path = args.config.unwrap_or_else(default_config_path);
    let auth_path = args.auth.unwrap_or_else(default_auth_path);

    let state = Arc::new(ArcSwap::from_pointee(load_state(&config_path, &auth_path)?));

    let client = proxy::make_https_client();
    let proxy_state = ProxyState {
        state: state.clone(),
        client,
    };

    #[cfg(unix)]
    let socket_path = args.socket.unwrap_or_else(transport::default_socket_path);
    #[cfg(unix)]
    let client_files = match args.proxy_port {
        Some(port) => {
            // The CA key sits beside config.toml; clients get files beside the socket.
            let ca_dir = config_path.parent().unwrap_or(Path::new("."));
            let ca = Arc::new(forward::Ca::load_or_create(ca_dir)?);
            let token = forward::new_token();
            let listener = forward::bind(port).await?;
            let files = Arc::new(forward::ClientFiles {
                dir: socket_path
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_default(),
                port,
                token: token.clone(),
            });
            files.write(&state.load().config, &ca.pem)?;
            info!(port, "oblivigate forward proxy listening");
            tokio::spawn(forward::serve(listener, proxy_state.clone(), ca.clone(), token));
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
        // A TCP port needs no cleanup, but calling this keeps the shutdown
        // path symmetric with the Unix branch above.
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
                secrets.insert(name, value);
            }
            Err(error) => {
                error!(secret = %name, %error, "failed to resolve secret; hosts depending on it will get 403");
            }
        }
    }
    Ok(AppState { config, secrets })
}

/// Resolves a config/auth path to the file that actually holds its bytes,
/// so a `mkOutOfStoreSymlink`-style indirection (Home Manager's pattern:
/// `~/.config/oblivigate/config.toml` is a symlink to a file living
/// elsewhere entirely, e.g. inside a dotfiles repo) is watched at its real
/// location rather than at the symlink's own directory, which never sees an
/// edit to the symlink's target. Falls back to the given path if it doesn't
/// exist yet (canonicalize requires the path to exist) or isn't a symlink.
fn canonical_or_given(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

/// Watches the parent directories of `config_path` and `auth_path` (not the
/// files themselves) so an editor's atomic replace still triggers a
/// reload — a watch on the file's inode would miss that case. Both paths
/// are canonicalized first (see `canonical_or_given`) so a symlink target
/// changing is watched at its real directory. The returned watcher must be
/// kept alive for the reload to keep firing.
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
