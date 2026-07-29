#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[derive(clap::Subcommand, Debug, Clone, Copy)]
pub enum Action {
    /// Write the service definition and start it now.
    Install,
    /// Stop the service and remove its definition.
    Uninstall,
    Start,
    Stop,
}

/// Windows deliberately does not use a Windows Service here: a session-0
/// Service running as a specific user account requires that account's
/// password to be stored as an LSA secret to obtain a logon, and a Service
/// needs admin rights to install — both work against this project's point
/// (avoid stashing secrets, avoid needing elevation). Instead
/// `service::windows` registers a per-user Scheduled Task ("at log on",
/// `LogonType=InteractiveToken`), which runs with the already-established
/// interactive logon token — identical Credential Manager/DPAPI access,
/// no stored password, no admin rights. See `service/windows.rs` for the
/// citation. This mirrors what a systemd *user* unit does on Linux.
pub fn dispatch(action: Action) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::dispatch(action)
    }
    #[cfg(target_os = "macos")]
    {
        macos::dispatch(action)
    }
    #[cfg(target_os = "windows")]
    {
        windows::dispatch(action)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = action;
        anyhow::bail!(
            "service management is not implemented on this platform (only Linux, macOS, and Windows are supported)"
        );
    }
}
