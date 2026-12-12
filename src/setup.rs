use std::collections::HashSet;
use std::fs::{File, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, ensure};

use crate::config::{Config, WatchEntry};
use crate::config_runtime::{expand_file_path, read_operator_config};
use crate::secure_file::{ResolvedPath, validate_trusted_directory};

const CONFIG: &str = include_str!("../packaging/config.toml");
const DEFAULTS: &str = include_str!("../packaging/default/file-guard");

fn watch_config(files: &[PathBuf], uid: u32) -> anyhow::Result<String> {
    let mut config: Config = toml::from_str(CONFIG)?;
    let mut seen = HashSet::new();
    for file in files {
        let path = expand_file_path(file)?;
        ensure!(
            path.is_absolute()
                && !path
                    .components()
                    .any(|part| part == std::path::Component::ParentDir),
            "use an absolute path without '..' for {}",
            file.display()
        );
        let resolved = ResolvedPath::new(&path)?;
        let path = resolved.path();
        ensure!(
            seen.insert(path.to_path_buf()),
            "duplicate watch: {}",
            path.display()
        );
        resolved
            .check_existing_credential(uid)
            .with_context(|| format!("cannot guard {}", path.display()))?;
        config.watch.push(WatchEntry {
            path: path
                .to_str()
                .context("watch path must be UTF-8")?
                .to_owned(),
            default_action: None,
        });
    }
    Ok(toml::to_string_pretty(&config)?)
}

fn agent_environment(uid: u32) -> anyhow::Result<String> {
    let runtime = format!("/run/user/{uid}");
    let mut env =
        format!("XDG_RUNTIME_DIR={runtime}\nDBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus\n");
    let mut display = false;
    for key in ["DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY"] {
        if let Some(value) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            let value = value.to_str().context("display settings must be UTF-8")?;
            ensure!(
                !value.contains(['\'', '\n', '\r']),
                "invalid {key} for agent.env"
            );
            env.push_str(&format!("{key}='{value}'\n"));
            display |= key != "XAUTHORITY";
        }
    }
    ensure!(
        display,
        "run setup from your desktop with sudo --preserve-env=DISPLAY,WAYLAND_DISPLAY,XAUTHORITY or use manual setup"
    );
    Ok(env)
}

fn install_config(etc: &Path, name: &str, config: &str, agent: &str) -> anyhow::Result<()> {
    let dir = etc.join("file-guard");
    validate_trusted_directory(&dir)?;
    let lock = File::open(&dir)?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
    let defaults = format!("{DEFAULTS}\nFILE_GUARD_USER={name}\n");
    let mut changes = Vec::new();
    for (path, original, desired, mode) in [
        (dir.join("agent.env"), None, agent, 0o600),
        (
            etc.join("default/file-guard"),
            Some(DEFAULTS),
            defaults.as_str(),
            0o644,
        ),
        (dir.join("config.toml"), Some(CONFIG), config, 0o644),
    ] {
        let current = match read_operator_config(&path) {
            Ok(contents) => Some(contents),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && original.is_none() => None,
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        if current.as_deref() == Some(desired) {
            continue;
        }
        ensure!(
            current.as_deref() == original,
            "refusing to overwrite customized {}; use manual setup",
            path.display()
        );
        let parent = path.parent().unwrap();
        let mut staged = tempfile::NamedTempFile::new_in(parent)?;
        staged.write_all(desired.as_bytes())?;
        staged
            .as_file()
            .set_permissions(Permissions::from_mode(mode))?;
        staged.as_file().sync_all()?;
        changes.push((staged, path));
    }
    for (staged, path) in changes {
        staged.persist(&path)?;
        File::open(path.parent().unwrap())?.sync_all()?;
    }
    Ok(())
}

pub fn run(files: &[PathBuf], apply: bool) -> anyhow::Result<()> {
    let user = crate::config_runtime::target_user()?;
    let uid = user.as_ref().map_or_else(nix::unistd::getuid, |u| u.uid);
    let config = watch_config(files, uid.as_raw())?;
    if !apply {
        print!("{config}");
        return Ok(());
    }
    ensure!(
        rustix::process::geteuid().is_root(),
        "setup --apply requires sudo"
    );
    let user = user
        .filter(|u| !u.uid.is_root())
        .context("run setup with sudo from a non-root account")?;
    let name = user.name;
    ensure!(
        name.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)),
        "use manual setup for this systemd instance name"
    );
    ensure!(
        Path::new("/run/systemd/system").is_dir() && Path::new("/dev/fuse").exists(),
        "setup --apply requires systemd and /dev/fuse"
    );
    ensure!(
        Path::new("/usr/bin/zenity").is_file() || Path::new("/usr/bin/kdialog").is_file(),
        "install zenity or kdialog to enable desktop prompts"
    );
    ensure!(
        crate::control::running_pid()?.is_none(),
        "file-guard is already running; use manual configuration"
    );
    let agent = agent_environment(uid.as_raw())?;
    install_config(Path::new("/etc"), &name, &config, &agent)?;
    let socket = format!("file-guard-agent@{name}.socket");
    for action in ["start", "enable"] {
        for unit in [socket.as_str(), "file-guard.service"] {
            let status = Command::new("/usr/bin/systemctl")
                .args([action, unit])
                .status()?;
            ensure!(
                status.success(),
                "configuration saved, but systemctl {action} {unit} failed; inspect systemctl status {unit}"
            );
        }
    }
    crate::control::status()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DefaultAction;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn preview_only_uses_metadata_and_adds_no_rules() {
        let temp = crate::testing::temp_dir("preview");
        let file = temp.path().join("credential with \"quotes\"");
        fs::write(&file, "demo-only").unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o000)).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let preview = watch_config(std::slice::from_ref(&file), uid).unwrap();
        assert!(!preview.contains("demo-only"));
        let config: Config = toml::from_str(&preview).unwrap();
        assert_eq!(config.settings.default_action, DefaultAction::Deny);
        assert_eq!(config.watch.len(), 1);
        assert_eq!(config.watch[0].path, file.to_str().unwrap());
        assert!(config.rule.is_empty());
    }

    #[test]
    fn rejects_missing_duplicate_linked_and_foreign_files() {
        let temp = crate::testing::temp_dir("preview");
        let file = temp.path().join("credential");
        let link = temp.path().join("link");
        let uid = rustix::process::geteuid().as_raw();
        let files = std::slice::from_ref(&file);
        assert!(watch_config(files, uid).is_err());
        fs::write(&file, "").unwrap();
        assert!(watch_config(&[file.clone(), file.clone()], uid).is_err());
        assert!(watch_config(files, uid + 1).is_err());
        symlink(&file, &link).unwrap();
        assert!(watch_config(std::slice::from_ref(&link), uid).is_err());
        fs::remove_file(&link).unwrap();
        fs::hard_link(&file, &link).unwrap();
        assert!(watch_config(files, uid).is_err());
    }

    #[test]
    fn setup_checks_all_destinations_before_installing_and_can_resume() {
        let temp = crate::testing::temp_dir("setup");
        let etc = temp.path();
        let dir = etc.join("file-guard");
        fs::create_dir(&dir).unwrap();
        fs::create_dir(etc.join("default")).unwrap();
        let config = dir.join("config.toml");
        let defaults = etc.join("default/file-guard");
        let agent = dir.join("agent.env");
        let install = || install_config(etc, "alice", "[settings]\n", "DISPLAY=':0'\n");
        fs::write(&defaults, DEFAULTS).unwrap();
        fs::write(&config, "custom").unwrap();
        assert!(install().is_err());
        assert_eq!(fs::read_to_string(&config).unwrap(), "custom");
        assert_eq!(fs::read_to_string(&defaults).unwrap(), DEFAULTS);
        assert!(!agent.exists());
        fs::write(&config, CONFIG).unwrap();
        symlink(&config, &agent).unwrap();
        assert!(install().is_err());
        fs::remove_file(&agent).unwrap();
        install().unwrap();
        install().unwrap();
        assert_eq!(fs::read_to_string(config).unwrap(), "[settings]\n");
        assert_eq!(
            fs::read_to_string(defaults)
                .unwrap()
                .lines()
                .filter(|line| *line == "FILE_GUARD_USER=alice")
                .count(),
            1
        );
        assert_eq!(fs::read_to_string(&agent).unwrap(), "DISPLAY=':0'\n");
        assert_eq!(
            fs::metadata(agent).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
