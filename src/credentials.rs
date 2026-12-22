use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use clap::ValueEnum;
use keyring::Entry;
use serde::Serialize;
use tracing::warn;

use crate::paths::{ensure_dir, write_private_file, APP_NAME};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretKind {
    Password,
    Pin,
}

impl SecretKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Pin => "pin",
        }
    }
}

impl fmt::Display for SecretKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CredentialBackend {
    Auto,
    Keyring,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DeleteBackend {
    All,
    Keyring,
    File,
}

#[derive(Debug, Clone, Serialize)]
pub struct CredentialStatusReport {
    pub profile: String,
    pub kind: SecretKind,
    pub keyring_key: String,
    pub keyring_state: String,
    pub systemd_credential_path: Option<String>,
    pub systemd_credential_present: bool,
    pub file_path: String,
    pub file_present: bool,
    pub file_mode: Option<String>,
    pub file_insecure: bool,
    pub config_password_file: Option<String>,
    pub config_password_env: Option<String>,
    pub config_env_is_set: Option<bool>,
    pub config_plaintext_present: bool,
}

pub fn validate_profile_name(profile: &str) -> Result<()> {
    if profile.is_empty() {
        return Err(anyhow!("profile name must not be empty"));
    }
    if profile == "." || profile == ".." || profile.contains("..") {
        return Err(anyhow!("invalid profile name '{profile}'"));
    }
    if profile
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err(anyhow!("invalid profile name '{profile}'"));
    }
    Ok(())
}

pub fn keyring_account(profile: &str, kind: SecretKind) -> Result<String> {
    validate_profile_name(profile)?;
    Ok(format!("{profile}:{}", kind.as_str()))
}

pub fn credential_file_path(credentials_dir: &Path, profile: &str, kind: SecretKind) -> Result<PathBuf> {
    validate_profile_name(profile)?;
    Ok(credentials_dir.join(format!("{profile}.{}", kind.as_str())))
}

pub fn find_systemd_credential(
    systemd_creds_dir: Option<&Path>,
    profile: &str,
    kind: SecretKind,
) -> Result<Option<PathBuf>> {
    validate_profile_name(profile)?;
    let Some(dir) = systemd_creds_dir else {
        return Ok(None);
    };
    let scoped = dir.join(format!("hillstone-scc-{profile}-{}", kind.as_str()));
    if scoped.is_file() {
        return Ok(Some(scoped));
    }
    let generic = dir.join(kind.as_str());
    if generic.is_file() {
        return Ok(Some(generic));
    }
    Ok(None)
}

pub fn read_systemd_credential(
    systemd_creds_dir: Option<&Path>,
    profile: &str,
    kind: SecretKind,
) -> Result<Option<(PathBuf, String)>> {
    let Some(path) = find_systemd_credential(systemd_creds_dir, profile, kind)? else {
        return Ok(None);
    };
    let val = read_secret_file(&path, kind.as_str())?;
    Ok(Some((path, val)))
}

pub fn read_secret_file(path: &Path, label: &str) -> Result<String> {
    warn_if_insecure_permissions(path, label);
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read {label} file '{}'", path.display()))?;
    Ok(strip_trailing_newline(raw))
}

pub fn file_store_set(
    credentials_dir: &Path,
    profile: &str,
    kind: SecretKind,
    secret: &str,
) -> Result<PathBuf> {
    let path = credential_file_path(credentials_dir, profile, kind)?;
    ensure_dir(credentials_dir, true).with_context(|| {
        format!(
            "failed to create credentials directory '{}'",
            credentials_dir.display()
        )
    })?;
    write_private_file(&path, secret.as_bytes()).with_context(|| {
        format!(
            "failed to write {kind} file '{}'",
            path.display()
        )
    })?;
    Ok(path)
}

pub fn file_store_get(
    credentials_dir: &Path,
    profile: &str,
    kind: SecretKind,
) -> Result<Option<(PathBuf, String)>> {
    let path = credential_file_path(credentials_dir, profile, kind)?;
    if !path.is_file() {
        return Ok(None);
    }
    let secret = read_secret_file(&path, &format!("{kind} credential"))?;
    Ok(Some((path, secret)))
}

pub fn file_store_delete(
    credentials_dir: &Path,
    profile: &str,
    kind: SecretKind,
) -> Result<bool> {
    let path = credential_file_path(credentials_dir, profile, kind)?;
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(&path)
        .with_context(|| format!("failed to remove credential file '{}'", path.display()))?;
    Ok(true)
}

pub fn keyring_set(profile: &str, kind: SecretKind, secret: &str) -> Result<()> {
    let account = keyring_account(profile, kind)?;
    let entry = Entry::new(APP_NAME, &account)
        .with_context(|| format!("failed to open Secret Service entry '{account}'"))?;
    entry.set_password(secret).with_context(|| {
        format!(
            "failed to store {kind} in Freedesktop Secret Service (is a keyring daemon such as gnome-keyring or kwallet running and unlocked?)"
        )
    })?;
    Ok(())
}

pub enum KeyringLookup {
    Found(String),
    NotFound,
    Unavailable(String),
}

pub fn keyring_get(profile: &str, kind: SecretKind) -> KeyringLookup {
    let account = match keyring_account(profile, kind) {
        Ok(a) => a,
        Err(err) => return KeyringLookup::Unavailable(err.to_string()),
    };
    let entry = match Entry::new(APP_NAME, &account) {
        Ok(e) => e,
        Err(err) => return KeyringLookup::Unavailable(err.to_string()),
    };
    match entry.get_password() {
        Ok(secret) => KeyringLookup::Found(secret),
        Err(keyring::Error::NoEntry) => KeyringLookup::NotFound,
        Err(err) => KeyringLookup::Unavailable(err.to_string()),
    }
}

pub fn keyring_delete(profile: &str, kind: SecretKind) -> Result<bool> {
    let account = keyring_account(profile, kind)?;
    let entry = Entry::new(APP_NAME, &account)
        .with_context(|| format!("failed to open Secret Service entry '{account}'"))?;
    match entry.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(err) => Err(anyhow!(
            "failed to delete {kind} from Freedesktop Secret Service: {err}"
        )),
    }
}

pub fn store_credential(
    backend: CredentialBackend,
    system_mode: bool,
    credentials_dir: &Path,
    profile: &str,
    kind: SecretKind,
    secret: &str,
) -> Result<String> {
    match backend {
        CredentialBackend::Keyring => {
            keyring_set(profile, kind, secret)?;
            Ok(format!(
                "keyring ({APP_NAME} / {})",
                keyring_account(profile, kind)?
            ))
        }
        CredentialBackend::File => {
            let path = file_store_set(credentials_dir, profile, kind, secret)?;
            Ok(format!("file ({}, mode 0600)", path.display()))
        }
        CredentialBackend::Auto => {
            if !system_mode {
                match keyring_set(profile, kind, secret) {
                    Ok(()) => {
                        return Ok(format!(
                            "keyring ({APP_NAME} / {})",
                            keyring_account(profile, kind)?
                        ));
                    }
                    Err(err) => {
                        warn!(
                            error = %err,
                            "Freedesktop Secret Service unavailable; falling back to 0600 credential file"
                        );
                    }
                }
            }
            let path = file_store_set(credentials_dir, profile, kind, secret)?;
            Ok(format!("file ({}, mode 0600)", path.display()))
        }
    }
}

/// Returns `(mode_octal, is_insecure)` for a Unix file path when accessible.
pub fn file_permission_info(path: &Path) -> (Option<String>, bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            let insecure = (mode & 0o077) != 0;
            return (Some(format!("{mode:04o}")), insecure);
        }
        (None, false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        (None, false)
    }
}

pub fn warn_if_insecure_permissions(path: &Path, label: &str) {
    let (mode, insecure) = file_permission_info(path);
    if insecure {
        warn!(
            path = %path.display(),
            mode = mode.as_deref().unwrap_or("unknown"),
            "{label} has overly permissive permissions; run `chmod 600 '{}'`",
            path.display()
        );
    }
}

pub fn strip_trailing_newline(mut s: String) -> String {
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hsc-cred-test-{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rejects_invalid_profile_names() {
        for bad in ["", ".", "..", "../escape", "a/b", "a\\b", "bad\0name"] {
            assert!(validate_profile_name(bad).is_err(), "expected error for {bad:?}");
        }
        assert!(validate_profile_name("seu-cxxy").is_ok());
        assert!(validate_profile_name("work_vpn.1").is_ok());
    }

    #[test]
    fn file_store_round_trips_with_strict_permissions() {
        let dir = temp_dir("store").join("credentials");
        let path = file_store_set(&dir, "corp", SecretKind::Password, "s3cr3t-pw").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        let got = file_store_get(&dir, "corp", SecretKind::Password)
            .unwrap()
            .unwrap();
        assert_eq!(got.0, path);
        assert_eq!(got.1, "s3cr3t-pw");

        assert!(file_store_delete(&dir, "corp", SecretKind::Password).unwrap());
        assert!(!file_store_delete(&dir, "corp", SecretKind::Password).unwrap());
        assert!(file_store_get(&dir, "corp", SecretKind::Password)
            .unwrap()
            .is_none());

        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn systemd_credentials_prefers_profile_scoped_then_generic() {
        let dir = temp_dir("systemd");
        fs::write(dir.join("password"), "generic-pw\n").unwrap();

        let (p1, v1) = read_systemd_credential(Some(&dir), "corp", SecretKind::Password)
            .unwrap()
            .unwrap();
        assert_eq!(p1, dir.join("password"));
        assert_eq!(v1, "generic-pw");

        fs::write(dir.join("hillstone-scc-corp-password"), "scoped-pw\n").unwrap();
        let (p2, v2) = read_systemd_credential(Some(&dir), "corp", SecretKind::Password)
            .unwrap()
            .unwrap();
        assert_eq!(p2, dir.join("hillstone-scc-corp-password"));
        assert_eq!(v2, "scoped-pw");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn detects_insecure_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("perm");
        let file = dir.join("secret");
        fs::write(&file, "pw").unwrap();

        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let (mode, insecure) = file_permission_info(&file);
        assert_eq!(mode.as_deref(), Some("0644"));
        assert!(insecure);

        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let (mode, insecure) = file_permission_info(&file);
        assert_eq!(mode.as_deref(), Some("0600"));
        assert!(!insecure);

        let _ = fs::remove_dir_all(&dir);
    }
}
