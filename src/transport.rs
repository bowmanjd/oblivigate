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

/// Default socket path: `$XDG_RUNTIME_DIR/api-credential-proxy/proxy.sock`.
pub fn default_socket_path() -> PathBuf {
    let runtime_dir = directories::BaseDirs::new()
        .and_then(|dirs| dirs.runtime_dir().map(Path::to_path_buf))
        .unwrap_or_else(std::env::temp_dir);
    runtime_dir.join("api-credential-proxy").join("proxy.sock")
}

/// Resolves once both SIGTERM and SIGINT are handled; the caller unlinks
/// the socket after this returns so a stale file never blocks the next
/// start.
pub async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("failed to install SIGINT handler");
    tokio::select! {
        _ = sigterm.recv() => {},
        _ = sigint.recv() => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // Simulate an unclean shutdown: bind, then drop the listener
        // without unlinking, leaving a stale socket file behind.
        let listener = bind(&sock_path).await.unwrap();
        drop(listener);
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
