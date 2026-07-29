#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

#[derive(clap::Subcommand, Debug, Clone, Copy)]
pub enum Action {
    /// Write the service definition and start it now.
    Install,
    /// Stop the service and remove its definition.
    Uninstall,
    Start,
    Stop,
}

/// Windows has no implementation here: whether a session-0 Windows Service
/// can reach the interactive user's Credential Manager/DPAPI store is an
/// open question that must be answered before writing this (see README) —
/// it decides whether the right shape is a Service or a per-user autostart.
pub fn dispatch(action: Action) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::dispatch(action)
    }
    #[cfg(target_os = "macos")]
    {
        macos::dispatch(action)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = action;
        anyhow::bail!(
            "service management is not implemented on this platform (only Linux and macOS are supported)"
        );
    }
}
