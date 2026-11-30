#[cfg(unix)]
mod unix {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use tokio::net::{UnixListener, UnixStream};

    /// Binds a Unix domain socket at `path`, creating its parent directory
    /// (mode `0700`) if needed and setting the socket itself to `0600` once
    /// bound — reachability is then an OS-permission question, not a network
    /// one.
    ///
    /// If a socket file already exists at `path`, this first tries to connect
    /// to it: a live listener means another instance is already running, so
    /// binding fails rather than silently taking over. A dead connection
    /// attempt means the file is a stale leftover from an unclean shutdown, so
    /// it's removed and binding proceeds — this covers restart-after-crash,
    /// not just the clean-shutdown path.
    pub async fn bind(path: &Path) -> std::io::Result<UnixListener> {
        if let Some(parent) = path.parent() {
            // Only chmod a directory this call creates. A caller-provided
            // socket path directly under an existing shared directory (e.g.
            // --socket /tmp/proxy.sock) must not have that directory's
            // permissions tightened out from under whatever else uses it.
            if !parent.exists() {
                std::fs::create_dir_all(parent)?;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        if path.exists() {
            if UnixStream::connect(path).await.is_ok() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    format!("another process is already listening on {}", path.display()),
                ));
            }
            std::fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(listener)
    }

    /// Removes the socket file, if present. Called on clean shutdown so the
    /// next start never has to go through the stale-socket path in `bind`.
    pub fn unlink(path: &Path) {
        let _ = std::fs::remove_file(path);
    }

    /// Default socket path: `$XDG_RUNTIME_DIR/oblivigate/proxy.sock`.
    pub fn default_socket_path() -> PathBuf {
        let runtime_dir = directories::BaseDirs::new()
            .and_then(|dirs| dirs.runtime_dir().map(Path::to_path_buf))
            .unwrap_or_else(std::env::temp_dir);
        runtime_dir.join("oblivigate").join("proxy.sock")
    }

    /// Resolves once both SIGTERM and SIGINT are handled; the caller unlinks
    /// the socket after this returns so a stale file never blocks the next
    /// start.
    pub async fn wait_for_shutdown_signal() {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        let mut sigint = signal(SignalKind::interrupt()).expect("failed to install SIGINT handler");
        tokio::select! {
            _ = sigterm.recv() => {},
            _ = sigint.recv() => {},
        }
    }
}

#[cfg(unix)]
pub use unix::{bind, default_socket_path, unlink, wait_for_shutdown_signal};

// Windows has no filesystem-permission analog for a socket, and tokio has
// no Windows AF_UNIX support (tokio-rs/tokio#2201, tokio-rs/mio#1609, both
// still open as of this writing) — the only maintained-crate path is a
// hand-rolled Windows named pipe with a custom DACL. That was considered
// and rejected in favor of plain TCP on the loopback interface: real Unix
// sockets aren't reachable via tokio on Windows, and a named pipe's only
// advantage over loopback TCP is blocking a *different* locally logged-in
// OS user from connecting — a property that doesn't hold for TCP loopback
// on any platform (any local user can connect to a listening 127.0.0.1
// port), but one this proxy's typical single-user deployment doesn't rely
// on. That tradeoff is deliberate; see README's security model section.
#[cfg(windows)]
mod windows {
    use tokio::net::TcpListener;

    /// Fixed default port for the Windows loopback listener (override with
    /// `--port`). Chosen outside Windows' dynamic/ephemeral port range
    /// (49152–65535 by default, `netsh int ipv4 show dynamicport tcp`) so it
    /// doesn't collide with short-lived client-side ports the OS hands out,
    /// and confirmed bindable on a real Windows machine during development.
    /// No fixed port can be guaranteed collision-free on every machine
    /// (e.g. WSL2's mirrored networking mode reserves ranges of its own) —
    /// that's what `--port` is for.
    pub const DEFAULT_PORT: u16 = 39876;

    /// Binds a TCP listener on the loopback interface only (`127.0.0.1`) —
    /// never `0.0.0.0` — so the proxy is unreachable from other machines.
    /// A second instance colliding on the port fails with `AddrInUse`,
    /// mirroring the Unix-socket transport's refusal to steal a live
    /// listener. Unlike a Unix socket, a TCP port leaves nothing behind
    /// when the process exits (clean or not), so there is no stale-handle
    /// case to detect or clean up here.
    pub async fn bind(port: u16) -> std::io::Result<TcpListener> {
        TcpListener::bind(("127.0.0.1", port)).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::AddrInUse {
                std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    format!("another process is already listening on 127.0.0.1:{port}"),
                )
            } else {
                e
            }
        })
    }

    /// No-op: a TCP port has no on-disk artifact to remove. Kept so
    /// `main.rs` can call it unconditionally the same way it calls the
    /// Unix `unlink`.
    pub fn unlink(_port: u16) {}

    pub fn default_port() -> u16 {
        DEFAULT_PORT
    }

    /// Resolves on Ctrl+C or a system shutdown/logoff notification — the
    /// closest Windows analogs to SIGINT/SIGTERM for a plain console
    /// process (this isn't a Windows Service, so there's no
    /// SERVICE_CONTROL_STOP to handle; see `service::windows`).
    pub async fn wait_for_shutdown_signal() {
        let mut ctrl_c =
            tokio::signal::windows::ctrl_c().expect("failed to install Ctrl+C handler");
        let mut ctrl_shutdown = tokio::signal::windows::ctrl_shutdown()
            .expect("failed to install shutdown-notification handler");
        tokio::select! {
            _ = ctrl_c.recv() => {},
            _ = ctrl_shutdown.recv() => {},
        }
    }
}

#[cfg(windows)]
pub use windows::{bind, default_port, unlink, wait_for_shutdown_signal};

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn binds_and_sets_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("nested").join("proxy.sock");
        let listener = bind(&sock_path).await.unwrap();
        drop(listener);

        let meta = std::fs::metadata(&sock_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let parent_meta = std::fs::metadata(sock_path.parent().unwrap()).unwrap();
        assert_eq!(parent_meta.permissions().mode() & 0o777, 0o700);
    }

    #[tokio::test]
    async fn does_not_tighten_permissions_on_a_preexisting_parent_dir() {
        let dir = tempfile::tempdir().unwrap();
        // Simulate a shared directory (like /tmp) that already exists with
        // permissions the proxy has no business narrowing.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();

        let sock_path = dir.path().join("proxy.sock");
        let listener = bind(&sock_path).await.unwrap();
        drop(listener);

        let parent_meta = std::fs::metadata(dir.path()).unwrap();
        assert_eq!(parent_meta.permissions().mode() & 0o777, 0o755);
    }

    #[tokio::test]
    async fn removes_stale_socket_and_rebinds() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("proxy.sock");

        // Simulate an unclean shutdown: leave a socket file behind with
        // nothing listening on it. A datagram socket is used rather than a
        // dropped listener because a child process spawned by a parallel
        // test can briefly inherit a listener's fd and accept the probe.
        let stale = std::os::unix::net::UnixDatagram::bind(&sock_path).unwrap();
        drop(stale);
        assert!(sock_path.exists());

        // A fresh bind should detect the stale file (connect fails) and
        // rebind successfully rather than erroring.
        let second = bind(&sock_path).await;
        assert!(second.is_ok());
    }

    #[tokio::test]
    async fn refuses_to_bind_over_a_live_listener() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("proxy.sock");
        let _first = bind(&sock_path).await.unwrap();

        let second = bind(&sock_path).await;
        assert!(second.is_err());
    }

    #[test]
    fn unlink_removes_existing_file_and_ignores_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.sock");
        std::fs::write(&path, b"").unwrap();
        unlink(&path);
        assert!(!path.exists());
        // Second call on an already-missing file must not panic.
        unlink(&path);
    }
}

#[cfg(windows)]
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn binds_loopback_and_serves_a_real_http_request() {
        // Port 0 asks the OS for any free port, so this test can't collide
        // with a real proxy instance (or another test) using the fixed
        // default port.
        let listener = bind(0).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let app = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();

        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8(response).unwrap();

        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.ends_with("ok"));
    }

    #[tokio::test]
    async fn refuses_to_bind_over_a_live_listener() {
        let first = bind(0).await.unwrap();
        let port = first.local_addr().unwrap().port();

        let second = bind(port).await;
        assert!(second.is_err());
    }

    #[test]
    fn unlink_is_a_harmless_no_op() {
        unlink(0);
    }
}
