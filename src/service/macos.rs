//! Verified on `macos-latest` GitHub Actions CI: a real `launchctl`
//! bootstrap/enable/kickstart/bootout install, stop, start, and uninstall
//! cycle, plus a live request through the running proxy (before and after
//! the stop/start cycle) confirming header injection and TLS work under
//! launchd control. Not covered: the `keychain` secret backend, multi-user
//! sessions, and code-signing/Gatekeeper interactions — see README's
//! "Platform status" section.

use std::io::Write;
use std::path::PathBuf;

use super::Action;

const LABEL: &str = "com.bowmanjd.oblivigate";

pub fn dispatch(action: Action) -> anyhow::Result<()> {
    match action {
        Action::Install => install(),
        Action::Uninstall => uninstall(),
        Action::Start => launchctl(&["kickstart", "-k", &format!("gui/{}/{LABEL}", uid()?)]),
        Action::Stop => launchctl(&["kill", "SIGTERM", &format!("gui/{}/{LABEL}", uid()?)]),
    }
}

fn install() -> anyhow::Result<()> {
    let path = plist_path()?;
    std::fs::create_dir_all(
        path.parent()
            .ok_or_else(|| anyhow::anyhow!("plist path has no parent directory"))?,
    )?;
    let mut file = std::fs::File::create(&path)?;
    file.write_all(plist_contents()?.as_bytes())?;
    launchctl(&[
        "bootstrap",
        &format!("gui/{}", uid()?),
        &path.display().to_string(),
    ])?;
    launchctl(&["enable", &format!("gui/{}/{LABEL}", uid()?)])?;
    println!("installed {LABEL} ({})", path.display());
    Ok(())
}

fn uninstall() -> anyhow::Result<()> {
    let _ = launchctl(&["bootout", &format!("gui/{}/{LABEL}", uid()?)]);
    let path = plist_path()?;
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    println!("uninstalled {LABEL}");
    Ok(())
}

fn plist_path() -> anyhow::Result<PathBuf> {
    let base = directories::BaseDirs::new()
        .ok_or_else(|| anyhow::anyhow!("could not determine home directory"))?;
    Ok(base
        .home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LABEL}.plist")))
}

fn plist_contents() -> anyhow::Result<String> {
    let exe = std::env::current_exe()?;
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>run</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>EnvironmentVariables</key>
    <dict>
        <key>RUST_LOG</key>
        <string>info</string>
    </dict>
</dict>
</plist>
"#,
        exe = exe.display()
    ))
}

fn uid() -> anyhow::Result<String> {
    let output = std::process::Command::new("id").arg("-u").output()?;
    if !output.status.success() {
        anyhow::bail!("id -u failed");
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

fn launchctl(args: &[&str]) -> anyhow::Result<()> {
    let status = std::process::Command::new("launchctl")
        .args(args)
        .status()?;
    if !status.success() {
        anyhow::bail!("launchctl {args:?} failed with {status}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_contents_is_well_formed_and_references_this_executable() {
        let xml = plist_contents().unwrap();

        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert_eq!(
            xml.matches("<dict>").count(),
            xml.matches("</dict>").count()
        );
        assert_eq!(
            xml.matches("<array>").count(),
            xml.matches("</array>").count()
        );
        assert!(xml.contains(&format!("<string>{LABEL}</string>")));
        assert!(xml.contains("<key>RunAtLoad</key>"));
        assert!(xml.contains("<key>KeepAlive</key>"));
        assert!(xml.contains("<key>RUST_LOG</key>"));
        assert!(xml.contains("<string>info</string>"));

        let exe = std::env::current_exe().unwrap();
        assert!(xml.contains(&exe.display().to_string()));
        assert!(xml.contains("<string>run</string>"));
    }

    #[test]
    fn plist_path_is_under_library_launch_agents_and_named_after_label() {
        let path = plist_path().unwrap();

        assert_eq!(path.file_name().unwrap(), format!("{LABEL}.plist").as_str());
        assert_eq!(path.parent().unwrap().file_name().unwrap(), "LaunchAgents");
        assert_eq!(
            path.parent()
                .unwrap()
                .parent()
                .unwrap()
                .file_name()
                .unwrap(),
            "Library"
        );
    }
}
