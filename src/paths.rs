use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;

pub const APP_NAME: &str = "hillstone-scc-cli";
pub const DEFAULT_PORT_FILE: &str = "/tmp/HillstoneSecureConnectipc";
pub const SERVICE_BINARY_NAME: &str = "HillstoneSecureConnectService";

#[derive(Debug, Clone, Serialize)]
pub struct AppPaths {
    pub system_mode: bool,
    pub config_file: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub credentials_dir: PathBuf,
    pub systemd_credentials_dir: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub log_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub resource_dir: PathBuf,
    pub service_binary: Option<PathBuf>,
    pub port_file: PathBuf,
}

#[derive(Debug, Clone, Default)]
pub struct PathOverrides {
    pub config_file: Option<PathBuf>,
    pub system: Option<bool>,
    pub service_binary: Option<PathBuf>,
    pub resource_dir: Option<PathBuf>,
    pub port_file: Option<PathBuf>,
}

impl AppPaths {
    pub fn resolve(overrides: &PathOverrides) -> Self {
        let env_system = env::var("HILLSTONE_SCC_SYSTEM")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let has_home = env::var_os("HOME").map(|v| !v.is_empty()).unwrap_or(false);
        let system_mode = overrides.system.unwrap_or(env_system || !has_home);

        let home = env::var_os("HOME").map(PathBuf::from);
        let uid = current_uid();

        let (config_dir, data_dir, state_dir, cache_dir, runtime_dir) = if system_mode {
            (
                PathBuf::from(format!("/etc/{APP_NAME}")),
                PathBuf::from(format!("/var/lib/{APP_NAME}")),
                PathBuf::from(format!("/var/log/{APP_NAME}")),
                PathBuf::from(format!("/var/cache/{APP_NAME}")),
                PathBuf::from(format!("/run/{APP_NAME}")),
            )
        } else {
            let xdg_config = non_empty_env_path("XDG_CONFIG_HOME")
                .or_else(|| home.as_ref().map(|h| h.join(".config")))
                .unwrap_or_else(|| PathBuf::from("/etc"));
            let xdg_data = non_empty_env_path("XDG_DATA_HOME")
                .or_else(|| home.as_ref().map(|h| h.join(".local/share")))
                .unwrap_or_else(|| PathBuf::from("/var/lib"));
            let xdg_state = non_empty_env_path("XDG_STATE_HOME")
                .or_else(|| home.as_ref().map(|h| h.join(".local/state")))
                .unwrap_or_else(|| PathBuf::from("/var/log"));
            let xdg_cache = non_empty_env_path("XDG_CACHE_HOME")
                .or_else(|| home.as_ref().map(|h| h.join(".cache")))
                .unwrap_or_else(|| PathBuf::from("/var/cache"));
            let xdg_runtime = non_empty_env_path("XDG_RUNTIME_DIR")
                .unwrap_or_else(|| PathBuf::from(format!("/tmp/{APP_NAME}-{uid}")));

            (
                xdg_config.join(APP_NAME),
                xdg_data.join(APP_NAME),
                xdg_state.join(APP_NAME),
                xdg_cache.join(APP_NAME),
                xdg_runtime.join(APP_NAME),
            )
        };

        let log_dir = if system_mode {
            state_dir.clone()
        } else {
            state_dir.join("logs")
        };

        let config_file = overrides
            .config_file
            .clone()
            .or_else(|| non_empty_env_path("HILLSTONE_SCC_CONFIG"))
            .unwrap_or_else(|| {
                let primary = config_dir.join("config.toml");
                if system_mode || primary.exists() {
                    primary
                } else {
                    let fhs_fallback = PathBuf::from(format!("/etc/{APP_NAME}/config.toml"));
                    if fhs_fallback.exists() {
                        fhs_fallback
                    } else {
                        primary
                    }
                }
            });

        let resource_dir = overrides
            .resource_dir
            .clone()
            .or_else(|| non_empty_env_path("HILLSTONE_SCC_RESOURCE_DIR"))
            .unwrap_or_else(|| discover_resource_dir(&data_dir));

        let service_binary = overrides
            .service_binary
            .clone()
            .or_else(|| non_empty_env_path("HILLSTONE_SCC_SERVICE_BIN"))
            .or_else(discover_service_binary);

        let port_file = overrides
            .port_file
            .clone()
            .or_else(|| non_empty_env_path("HILLSTONE_SCC_PORT_FILE"))
            .unwrap_or_else(|| PathBuf::from(DEFAULT_PORT_FILE));

        let credentials_dir = data_dir.join("credentials");
        let systemd_credentials_dir = non_empty_env_path("CREDENTIALS_DIRECTORY");

        Self {
            system_mode,
            config_file,
            config_dir,
            data_dir,
            credentials_dir,
            systemd_credentials_dir,
            state_dir,
            log_dir,
            cache_dir,
            runtime_dir,
            resource_dir,
            service_binary,
            port_file,
        }
    }

    /// Create user/system directories with restrictive permissions in user mode.
    pub fn ensure_dirs(&self) -> io::Result<()> {
        let private_dirs = [
            &self.config_dir,
            &self.credentials_dir,
            &self.state_dir,
            &self.log_dir,
            &self.runtime_dir,
        ];
        for dir in private_dirs {
            ensure_dir(dir, !self.system_mode)?;
        }
        ensure_dir(&self.data_dir, false)?;
        ensure_dir(&self.cache_dir, false)?;
        Ok(())
    }
}

fn non_empty_env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key).and_then(|val| {
        if val.is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }
    })
}

fn discover_resource_dir(user_data_dir: &Path) -> PathBuf {
    let mut candidates = vec![
        user_data_dir.join("resources"),
        PathBuf::from(format!("/usr/share/{APP_NAME}/resources")),
        PathBuf::from("/opt/HillstoneSecureConnect/resources"),
    ];
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("../share").join(APP_NAME).join("resources"));
            candidates.push(dir.join("../../unpacked/files/resources"));
        }
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("unpacked/files/resources"));
        candidates.push(cwd.join("../unpacked/files/resources"));
    }

    for candidate in candidates {
        if candidate.is_dir() {
            return candidate;
        }
    }

    user_data_dir.join("resources")
}

fn discover_service_binary() -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from(format!("/usr/lib/{APP_NAME}/{SERVICE_BINARY_NAME}")),
        PathBuf::from(format!("/usr/local/lib/{APP_NAME}/{SERVICE_BINARY_NAME}")),
        PathBuf::from(format!("/usr/libexec/hillstone-scc/{SERVICE_BINARY_NAME}")),
        PathBuf::from(format!(
            "/usr/local/libexec/hillstone-scc/{SERVICE_BINARY_NAME}"
        )),
        PathBuf::from(format!(
            "/opt/HillstoneSecureConnect/bin/{SERVICE_BINARY_NAME}"
        )),
    ];
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(SERVICE_BINARY_NAME));
            candidates.push(dir.join("../../unpacked/files/bin").join(SERVICE_BINARY_NAME));
        }
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("unpacked/files/bin").join(SERVICE_BINARY_NAME));
        candidates.push(cwd.join("../unpacked/files/bin").join(SERVICE_BINARY_NAME));
    }

    candidates.into_iter().find(|p| p.is_file())
}

fn current_uid() -> String {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(uid) = rest.split_whitespace().next() {
                    return uid.to_owned();
                }
            }
        }
    }
    env::var("UID")
        .or_else(|_| env::var("USER"))
        .unwrap_or_else(|_| "unknown".to_owned())
}

pub fn ensure_dir(path: &Path, mode_0700: bool) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    if mode_0700 {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn write_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(contents)?;
        file.flush()?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_mode_uses_fhs_paths() {
        let paths = AppPaths::resolve(&PathOverrides {
            system: Some(true),
            config_file: None,
            service_binary: None,
            resource_dir: None,
            port_file: None,
        });
        assert!(paths.system_mode);
        assert_eq!(paths.config_dir, PathBuf::from("/etc/hillstone-scc-cli"));
        assert_eq!(paths.config_file, PathBuf::from("/etc/hillstone-scc-cli/config.toml"));
        assert_eq!(paths.data_dir, PathBuf::from("/var/lib/hillstone-scc-cli"));
        assert_eq!(
            paths.credentials_dir,
            PathBuf::from("/var/lib/hillstone-scc-cli/credentials")
        );
        assert_eq!(paths.state_dir, PathBuf::from("/var/log/hillstone-scc-cli"));
        assert_eq!(paths.log_dir, PathBuf::from("/var/log/hillstone-scc-cli"));
        assert_eq!(paths.cache_dir, PathBuf::from("/var/cache/hillstone-scc-cli"));
        assert_eq!(paths.runtime_dir, PathBuf::from("/run/hillstone-scc-cli"));
        assert_eq!(paths.port_file, PathBuf::from(DEFAULT_PORT_FILE));
    }

    #[test]
    fn explicit_overrides_take_precedence() {
        let overrides = PathOverrides {
            config_file: Some(PathBuf::from("/tmp/custom-config.toml")),
            system: Some(false),
            service_binary: Some(PathBuf::from("/tmp/mock-service")),
            resource_dir: Some(PathBuf::from("/tmp/mock-resources")),
            port_file: Some(PathBuf::from("/tmp/mock-port")),
        };
        let paths = AppPaths::resolve(&overrides);
        assert!(!paths.system_mode);
        assert_eq!(paths.config_file, PathBuf::from("/tmp/custom-config.toml"));
        assert_eq!(paths.service_binary, Some(PathBuf::from("/tmp/mock-service")));
        assert_eq!(paths.resource_dir, PathBuf::from("/tmp/mock-resources"));
        assert_eq!(paths.port_file, PathBuf::from("/tmp/mock-port"));
    }

    #[test]
    fn user_mode_uses_xdg_layout() {
        let paths = AppPaths::resolve(&PathOverrides {
            system: Some(false),
            ..Default::default()
        });
        assert!(!paths.system_mode);
        assert!(paths.config_dir.ends_with(APP_NAME));
        assert!(paths.data_dir.ends_with(APP_NAME));
        assert!(paths.cache_dir.ends_with(APP_NAME));
        assert!(paths.log_dir.ends_with("logs"));
    }
}
