//! A `cmd` secret that expires, so its command runs again while serving.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::error;

use super::{run_cmd, trim_trailing_newline};

/// How long to refuse requests after a failure before running the command again.
const RETRY_DELAY: Duration = Duration::from_secs(10);
const MAX_REASON_CHARS: usize = 500;

pub struct RefreshedSecret {
    cmd: Vec<String>,
    every: Duration,
    last: Mutex<Option<Outcome>>,
}

struct Outcome {
    at: Instant,
    result: Result<String, String>,
}

impl RefreshedSecret {
    pub fn new(cmd: Vec<String>, every: Duration) -> Arc<Self> {
        Arc::new(Self {
            cmd,
            every,
            last: Mutex::new(None),
        })
    }

    /// The current value, running the command first if it is due. Requests
    /// that arrive while the command runs wait for its result.
    pub async fn get(self: &Arc<Self>) -> Result<String, String> {
        // A task of its own, so a client that disconnects cannot lose the result.
        let this = self.clone();
        tokio::spawn(async move { this.get_or_run().await })
            .await
            .unwrap_or_else(|e| Err(format!("credential command task failed: {e}")))
    }

    async fn get_or_run(&self) -> Result<String, String> {
        let mut last = self.last.lock().await;
        if let Some(outcome) = last.as_ref() {
            let keep = if outcome.result.is_ok() {
                self.every
            } else {
                RETRY_DELAY
            };
            if outcome.at.elapsed() < keep {
                return outcome.result.clone();
            }
        }
        let cmd = self.cmd.clone();
        // A blocking thread never kills the command, which may be renewing a login.
        let result = tokio::task::spawn_blocking(move || run(&cmd))
            .await
            .unwrap_or_else(|e| Err(format!("credential command failed: {e}")));
        if let Err(reason) = &result {
            error!(cmd = ?self.cmd, %reason, "failed to refresh secret");
        }
        *last = Some(Outcome {
            at: Instant::now(),
            result: result.clone(),
        });
        result
    }

    /// Forgets `value` if it is still the current one.
    pub async fn discard(&self, value: &str) {
        let mut last = self.last.lock().await;
        if matches!(last.as_ref(), Some(Outcome { result: Ok(v), .. }) if v == value) {
            *last = None;
        }
    }
}

fn run(cmd: &[String]) -> Result<String, String> {
    let output = run_cmd(cmd).map_err(|e| e.to_string())?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let reason: String = stderr.trim().chars().take(MAX_REASON_CHARS).collect();
        return Err(if reason.is_empty() {
            format!("command exited with {}", output.status)
        } else {
            reason
        });
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| "command produced non-UTF-8 output".to_string())?;
    match trim_trailing_newline(&text) {
        "" => Err("command produced no output".into()),
        value => Ok(value.to_string()),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// Prints 1, 2, 3... on successive runs; fails while a file `fail` exists.
    fn counter(dir: &std::path::Path) -> Arc<RefreshedSecret> {
        let script = format!(
            "cd '{}' && echo x >> runs && if [ -e fail ]; then echo stale-token; echo why >&2; exit 1; fi; grep -c x runs",
            dir.display()
        );
        RefreshedSecret::new(
            vec!["sh".into(), "-c".into(), script],
            Duration::from_secs(300),
        )
    }

    #[tokio::test]
    async fn runs_on_first_use_then_after_the_interval() {
        let dir = tempfile::tempdir().unwrap();
        let secret = counter(dir.path());
        assert!(!dir.path().join("runs").exists());
        assert_eq!(secret.get().await.unwrap(), "1");
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(299)).await;
        assert_eq!(secret.get().await.unwrap(), "1");
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(secret.get().await.unwrap(), "2");
    }

    #[tokio::test]
    async fn concurrent_requests_share_one_run() {
        let dir = tempfile::tempdir().unwrap();
        let secret = counter(dir.path());
        let tasks: Vec<_> = (0..20)
            .map(|_| {
                let s = secret.clone();
                tokio::spawn(async move { s.get().await })
            })
            .collect();
        for t in tasks {
            assert_eq!(t.await.unwrap().unwrap(), "1");
        }
    }

    #[tokio::test]
    async fn failure_drops_the_old_value_and_waits_before_retrying() {
        let dir = tempfile::tempdir().unwrap();
        let secret = counter(dir.path());
        assert_eq!(secret.get().await.unwrap(), "1");
        std::fs::write(dir.path().join("fail"), "").unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(301)).await;
        assert_eq!(secret.get().await.unwrap_err(), "why");
        std::fs::remove_file(dir.path().join("fail")).unwrap();
        tokio::time::advance(Duration::from_secs(9)).await;
        assert_eq!(secret.get().await.unwrap_err(), "why");
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(secret.get().await.unwrap(), "3");
    }

    #[tokio::test]
    async fn discard_ignores_a_value_already_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let secret = counter(dir.path());
        assert_eq!(secret.get().await.unwrap(), "1");
        secret.discard("1").await;
        assert_eq!(secret.get().await.unwrap(), "2");
        secret.discard("1").await;
        assert_eq!(secret.get().await.unwrap(), "2");
    }

    #[tokio::test]
    async fn a_disconnected_client_does_not_interrupt_the_command() {
        let dir = tempfile::tempdir().unwrap();
        let script = format!(
            "cd '{}' && touch started && sleep 0.3 && echo x >> runs && echo done",
            dir.path().display()
        );
        let secret = RefreshedSecret::new(
            vec!["sh".into(), "-c".into(), script],
            Duration::from_secs(300),
        );
        let s = secret.clone();
        let client = tokio::spawn(async move { s.get().await });
        while !dir.path().join("started").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        client.abort();
        assert_eq!(secret.get().await.unwrap(), "done");
        let runs = std::fs::read_to_string(dir.path().join("runs")).unwrap();
        assert_eq!(runs.lines().count(), 1);
    }
}
