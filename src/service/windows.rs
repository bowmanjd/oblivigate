//! Registers a per-user Scheduled Task rather than a Windows Service.
//!
//! Session-boundary finding (resolves README's "Windows session boundary"
//! open question): a Windows Service running as a specific (non-SYSTEM)
//! account requires the Service Control Manager to store that account's
//! password as an LSA secret in order to log it on
//! (<https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication>,
//! <https://podalirius.net/en/windows/windows-services-passwords-stored-in-the-lsa/>),
//! and installing a Service requires local-admin rights. Both work against
//! this project's point: it exists to avoid secrets sitting in inspectable
//! places, not to introduce a new one just to bootstrap access.
//!
//! A Scheduled Task with a logon trigger and `LogonType=InteractiveToken`
//! instead runs with the token from the user's own already-established
//! interactive logon
//! (<https://learn.microsoft.com/en-us/windows/win32/taskschd/principal-logontype>):
//! no password is stored anywhere by the task, no admin rights are needed
//! to create it, and Credential Manager/DPAPI access is identical to any
//! other app the user runs — because it *is* that user, not a session-0
//! service account. This is the direct analog of the systemd *user* unit
//! `service::linux` installs.

use std::path::PathBuf;

use super::Action;

const TASK_NAME: &str = "oblivigate";

pub fn dispatch(action: Action) -> anyhow::Result<()> {
    match action {
        Action::Install => install(),
        Action::Uninstall => uninstall(),
        Action::Start => schtasks(&["/Run", "/TN", TASK_NAME]),
        Action::Stop => schtasks(&["/End", "/TN", TASK_NAME]),
    }
}

fn install() -> anyhow::Result<()> {
    let xml_path = std::env::temp_dir().join(format!("{TASK_NAME}.xml"));
    write_utf16le_with_bom(&xml_path, &task_xml()?)?;
    let create_result = schtasks(&[
        "/Create",
        "/TN",
        TASK_NAME,
        "/XML",
        &xml_path.display().to_string(),
        "/F",
    ]);
    let _ = std::fs::remove_file(&xml_path);
    create_result?;
    schtasks(&["/Run", "/TN", TASK_NAME])?;
    println!("installed and started {TASK_NAME}");
    Ok(())
}

fn uninstall() -> anyhow::Result<()> {
    // Best-effort: proceed with removal even if it was never running.
    let _ = schtasks(&["/End", "/TN", TASK_NAME]);
    schtasks(&["/Delete", "/TN", TASK_NAME, "/F"])?;
    println!("uninstalled {TASK_NAME}");
    Ok(())
}

/// A Scheduled Task's definition lives in Task Scheduler's own store once
/// created — unlike the systemd unit / launchd plist, there's no
/// persistent definition file to keep around afterward, so this is written
/// to a temp file only for the duration of `schtasks /Create /XML`.
///
/// The `<Exec>` action has no native environment-variable element (unlike
/// systemd's `Environment=` or launchd's `EnvironmentVariables`), so
/// `RUST_LOG=info` is set via a `cmd.exe /C set VAR=val && ...` wrapper
/// instead — the standard Task Scheduler workaround for this. The command
/// deliberately does not start with a quote character, to sidestep
/// cmd.exe's outer-quote-stripping quirk (`cmd /C "..."` strips exactly one
/// leading/trailing quote pair only when the whole string starts with one).
/// UNVERIFIED against a real Windows machine — no test in this file
/// exercises `task_xml()`, and this repo has no live Windows environment
/// to confirm the wrapper behaves as expected under a LogonTrigger.
fn task_xml() -> anyhow::Result<String> {
    let exe = std::env::current_exe()?;
    let user = current_user()?;
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>HTTP credential proxy for LLM skill API access</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>cmd.exe</Command>
      <Arguments>/C set RUST_LOG=info &amp;&amp; "{exe}" run</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        user = user,
        exe = exe.display(),
    ))
}

/// `Command::output`'s `whoami` gives `DOMAIN\user` (or `COMPUTERNAME\user`
/// on a non-domain machine), the same form Task Scheduler expects in
/// `<UserId>`.
fn current_user() -> anyhow::Result<String> {
    let output = std::process::Command::new("whoami").output()?;
    if !output.status.success() {
        anyhow::bail!("whoami failed");
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

/// `schtasks /Create /XML` has historically rejected a plain UTF-8 file as
/// malformed; Task Scheduler XML wants UTF-16LE with a byte-order mark.
fn write_utf16le_with_bom(path: &PathBuf, contents: &str) -> anyhow::Result<()> {
    let mut bytes = vec![0xFFu8, 0xFEu8];
    for unit in contents.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(path, bytes)?;
    Ok(())
}

fn schtasks(args: &[&str]) -> anyhow::Result<()> {
    let status = std::process::Command::new("schtasks").args(args).status()?;
    if !status.success() {
        anyhow::bail!("schtasks {args:?} failed with {status}");
    }
    Ok(())
}
