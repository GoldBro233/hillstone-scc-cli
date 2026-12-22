use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};

use crate::paths::{write_private_file, AppPaths};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub ipc: IpcConfig,
    pub service: ServiceConfig,
    pub defaults: DefaultsConfig,
    pub profiles: HashMap<String, ProfileConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IpcConfig {
    pub host: String,
    pub port: Option<u16>,
    pub port_file: Option<PathBuf>,
    pub heartbeat_ms: u64,
    pub timeout_ms: u64,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_owned(),
            port: None,
            port_file: None,
            heartbeat_ms: 1000,
            timeout_ms: 10_000,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceConfig {
    pub binary: Option<PathBuf>,
    pub resource_dir: Option<PathBuf>,
    pub auto_start: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DefaultsConfig {
    pub profile: String,
    pub log_level: String,
    pub system: Option<bool>,
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            profile: "default".to_owned(),
            log_level: "info".to_owned(),
            system: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileConfig {
    pub server: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub password_env: Option<String>,
    pub password_file: Option<PathBuf>,
    pub auth_type: Option<String>,
    pub auth_server_display_name: Option<String>,
    pub desc: Option<String>,
    pub sslvpn_only: Option<bool>,
    pub ui_admin: Option<bool>,
    pub enable_gmssl: Option<bool>,
    pub enable_spa: Option<bool>,
    pub spa_port: Option<u16>,
    pub enable_verify_server_cert: Option<bool>,
    pub accept_server_cert: Option<bool>,
    pub enable_auto_reconnect: Option<bool>,
    pub enable_link_select: Option<bool>,
    pub optimal_channel: Option<bool>,
    pub gateway_detect: Option<bool>,
    pub preferred_gateway_name: Option<String>,
    pub comm_optim_mode: Option<i32>,
    pub heartbeat_timeout: Option<u32>,
    pub cert_type: Option<String>,
    pub cert_path: Option<PathBuf>,
    pub cert_name: Option<String>,
    pub cert_alias: Option<String>,
    pub pin: Option<String>,
    pub pin_env: Option<String>,
    pub pin_file: Option<PathBuf>,
    pub use_keyring: Option<bool>,
    pub log_level: Option<String>,
}

impl AppConfig {
    pub fn load_optional(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::load(path)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file '{}'", path.display()))?;
        let cfg: Self = toml::from_str(&content)
            .with_context(|| format!("failed to parse TOML config file '{}'", path.display()))?;
        Ok(cfg)
    }

    pub fn profile(&self, name: &str) -> Option<&ProfileConfig> {
        self.profiles.get(name)
    }
}

/// Priority: CLI value -> stdin -> CLI file -> CLI env -> config file -> config env -> config value.
pub struct SecretSources<'a> {
    pub label: &'a str,
    pub cli_value: Option<&'a str>,
    pub cli_stdin: bool,
    pub cli_file: Option<&'a Path>,
    pub cli_env: Option<&'a str>,
    pub cfg_file: Option<&'a Path>,
    pub cfg_env: Option<&'a str>,
    pub cfg_value: Option<&'a str>,
}

pub fn resolve_secret(sources: SecretSources<'_>) -> Result<Option<String>> {
    if let Some(val) = sources.cli_value {
        return Ok(Some(val.to_owned()));
    }
    if sources.cli_stdin {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .with_context(|| format!("failed to read {} from stdin", sources.label))?;
        return Ok(Some(strip_trailing_newline(buf)));
    }
    if let Some(path) = sources.cli_file {
        return Ok(Some(read_secret_file(path, sources.label)?));
    }
    if let Some(var) = sources.cli_env {
        let val = env::var(var).with_context(|| {
            format!(
                "environment variable '{var}' for {} is not set",
                sources.label
            )
        })?;
        return Ok(Some(val));
    }
    if let Some(path) = sources.cfg_file {
        return Ok(Some(read_secret_file(path, sources.label)?));
    }
    if let Some(var) = sources.cfg_env {
        let val = env::var(var).with_context(|| {
            format!(
                "environment variable '{var}' (from config) for {} is not set",
                sources.label
            )
        })?;
        return Ok(Some(val));
    }
    Ok(sources.cfg_value.map(str::to_owned))
}

fn read_secret_file(path: &Path, label: &str) -> Result<String> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read {label} file '{}'", path.display()))?;
    Ok(strip_trailing_newline(raw))
}

fn strip_trailing_newline(mut s: String) -> String {
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    s
}

pub fn render_example_config(paths: &AppPaths) -> String {
    let service_line = match &paths.service_binary {
        Some(p) => format!("binary = \"{}\"", p.display()),
        None => "# binary = \"/usr/lib/hillstone-scc-cli/HillstoneSecureConnectService\"".to_owned(),
    };
    let resource_line = format!("resource_dir = \"{}\"", paths.resource_dir.display());
    let port_file_line = format!("port_file = \"{}\"", paths.port_file.display());
    let system_val = paths.system_mode;

    format!(
        r#"# hillstone-scc-cli configuration
#
# User (XDG):   $XDG_CONFIG_HOME/hillstone-scc-cli/config.toml
# System (FHS): /etc/hillstone-scc-cli/config.toml
# Keep file permissions at 0600 if storing credentials.
# Recommended: save password via `hillstone-scc-cli -p default cred set`
# (uses Freedesktop Secret Service or a 0700/0600 credential file, or systemd $CREDENTIALS_DIRECTORY).

[ipc]
host = "127.0.0.1"
# Optional fixed port; leave commented to discover from port_file dynamically
# port = 35421
{port_file_line}
heartbeat_ms = 1000
timeout_ms = 10000

[service]
{service_line}
{resource_line}
auto_start = false

[defaults]
profile = "default"
log_level = "info"
system = {system_val}

[profiles.default]
server = "vpn.example.com"
port = 4433
username = "alice"
# Recommended: store secrets via `hillstone-scc-cli -p default cred set`
# Set use_keyring = false to skip Freedesktop Secret Service lookup in headless setups.
# use_keyring = true
# Alternatives:
# password_env = "HILLSTONE_VPN_PASSWORD"
# password_file = "/run/credentials/hillstone-scc-default-password"
# password = ""  # discouraged: plaintext in config.toml
auth_type = "pwd"
# auth_server_display_name = ""
desc = "Default Hillstone VPN Profile"
sslvpn_only = false
ui_admin = false
enable_gmssl = false
enable_spa = false
spa_port = 0
enable_verify_server_cert = true
accept_server_cert = false
enable_auto_reconnect = false
enable_link_select = false
optimal_channel = false
gateway_detect = false
# preferred_gateway_name = ""
comm_optim_mode = 0
heartbeat_timeout = 30
# cert_type = ""
# cert_path = ""
# cert_name = ""
# cert_alias = ""
# pin_env = "HILLSTONE_VPN_PIN"
# pin_file = ""
# pin = ""
# log_level = "info"
"#
    )
}

pub fn write_initial_config(paths: &AppPaths, target: &Path, force: bool) -> Result<()> {
    if target.exists() && !force {
        return Err(anyhow!(
            "config file '{}' already exists (use --force to overwrite)",
            target.display()
        ));
    }
    let content = render_example_config(paths);
    write_private_file(target, content.as_bytes())
        .with_context(|| format!("failed to write config file '{}'", target.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::PathOverrides;

    #[test]
    fn parses_profile_config_and_defaults() {
        let raw = r#"
[ipc]
host = "127.0.0.1"
heartbeat_ms = 500

[defaults]
profile = "corp"

[profiles.corp]
server = "vpn.corp.local"
port = 4433
username = "bob"
password = "pw"
enable_gmssl = true
preferred_gateway_name = "gw-east"
"#;
        let cfg: AppConfig = toml::from_str(raw).unwrap();
        assert_eq!(cfg.ipc.host, "127.0.0.1");
        assert_eq!(cfg.ipc.heartbeat_ms, 500);
        assert_eq!(cfg.ipc.timeout_ms, 10_000);
        assert_eq!(cfg.defaults.profile, "corp");

        let p = cfg.profile("corp").unwrap();
        assert_eq!(p.server.as_deref(), Some("vpn.corp.local"));
        assert_eq!(p.port, Some(4433));
        assert_eq!(p.enable_gmssl, Some(true));
        assert_eq!(p.preferred_gateway_name.as_deref(), Some("gw-east"));
    }

    #[test]
    fn secret_priority_prefers_cli_then_file_then_env_then_config() {
        let tmp = std::env::temp_dir().join(format!("hsc-secret-test-{}", std::process::id()));
        fs::write(&tmp, "from-file\n").unwrap();

        let env_key = "HILLSTONE_SCC_TEST_SECRET_ENV";
        env::set_var(env_key, "from-env");

        let v1 = resolve_secret(SecretSources {
            label: "password",
            cli_value: Some("from-cli"),
            cli_stdin: false,
            cli_file: Some(&tmp),
            cli_env: Some(env_key),
            cfg_file: None,
            cfg_env: None,
            cfg_value: Some("from-cfg"),
        })
        .unwrap();
        assert_eq!(v1.as_deref(), Some("from-cli"));

        let v2 = resolve_secret(SecretSources {
            label: "password",
            cli_value: None,
            cli_stdin: false,
            cli_file: Some(&tmp),
            cli_env: Some(env_key),
            cfg_file: None,
            cfg_env: None,
            cfg_value: Some("from-cfg"),
        })
        .unwrap();
        assert_eq!(v2.as_deref(), Some("from-file"));

        let v3 = resolve_secret(SecretSources {
            label: "password",
            cli_value: None,
            cli_stdin: false,
            cli_file: None,
            cli_env: Some(env_key),
            cfg_file: None,
            cfg_env: None,
            cfg_value: Some("from-cfg"),
        })
        .unwrap();
        assert_eq!(v3.as_deref(), Some("from-env"));

        let v4 = resolve_secret(SecretSources {
            label: "password",
            cli_value: None,
            cli_stdin: false,
            cli_file: None,
            cli_env: None,
            cfg_file: None,
            cfg_env: None,
            cfg_value: Some("from-cfg"),
        })
        .unwrap();
        assert_eq!(v4.as_deref(), Some("from-cfg"));

        env::remove_var(env_key);
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn example_config_parses_cleanly() {
        let paths = AppPaths::resolve(&PathOverrides {
            system: Some(true),
            ..Default::default()
        });
        let rendered = render_example_config(&paths);
        let parsed: AppConfig = toml::from_str(&rendered).unwrap();
        assert_eq!(parsed.defaults.profile, "default");
        assert!(parsed.profile("default").is_some());
    }
}
