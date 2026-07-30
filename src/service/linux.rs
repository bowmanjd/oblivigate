use std::io::Write;
use std::path::PathBuf;

use super::Action;

const UNIT_NAME: &str = "oblivigate.service";

pub fn dispatch(action: Action) -> anyhow::Result<()> {
    match action {
        Action::Install => install(),
        Action::Uninstall => uninstall(),
        Action::Start => systemctl(&["--user", "start", UNIT_NAME]),
        Action::Stop => systemctl(&["--user", "stop", UNIT_NAME]),
    }
}

fn install() -> anyhow::Result<()> {
    let path = unit_path()?;
    std::fs::create_dir_all(
        path.parent()
            .ok_or_else(|| anyhow::anyhow!("unit path has no parent directory"))?,
    )?;
    let mut file = std::fs::File::create(&path)?;
    file.write_all(unit_contents()?.as_bytes())?;
    systemctl(&["--user", "daemon-reload"])?;
    systemctl(&["--user", "enable", "--now", UNIT_NAME])?;
    println!("installed and started {UNIT_NAME} ({})", path.display());
    Ok(())
}

fn uninstall() -> anyhow::Result<()> {
    // Best-effort: proceed with removal even if it was never running.
    let _ = systemctl(&["--user", "disable", "--now", UNIT_NAME]);
    let path = unit_path()?;
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    systemctl(&["--user", "daemon-reload"])?;
    println!("uninstalled {UNIT_NAME}");
    Ok(())
}

fn unit_path() -> anyhow::Result<PathBuf> {
    let base = directories::BaseDirs::new()
        .ok_or_else(|| anyhow::anyhow!("could not determine home directory"))?;
    Ok(base
        .config_dir()
        .join("systemd")
        .join("user")
        .join(UNIT_NAME))
}

fn unit_contents() -> anyhow::Result<String> {
    let exe = std::env::current_exe()?;
    Ok(format!(
        "[Unit]\n\
         Description=HTTP credential proxy for LLM skill API access\n\
         After=default.target\n\
         \n\
         [Service]\n\
         ExecStart={} run\n\
         Environment=RUST_LOG=info\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        exe.display()
    ))
}

fn systemctl(args: &[&str]) -> anyhow::Result<()> {
    let status = std::process::Command::new("systemctl")
        .args(args)
        .status()?;
    if !status.success() {
        anyhow::bail!("systemctl {args:?} failed with {status}");
    }
    Ok(())
}
