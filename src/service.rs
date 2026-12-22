use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::{sleep, Instant};
use tracing::info;

use crate::ipc::resolve_ipc_endpoint;
use crate::paths::AppPaths;

#[derive(Debug, Clone, Serialize)]
pub struct ServiceStatus {
    pub binary: Option<String>,
    pub port_file: String,
    pub port_file_exists: bool,
    pub endpoint: Option<String>,
    pub reachable: bool,
    pub error: Option<String>,
}

pub async fn check_service_status(
    paths: &AppPaths,
    host: &str,
    explicit_port: Option<u16>,
    timeout: Duration,
) -> ServiceStatus {
    let binary = paths
        .service_binary
        .as_ref()
        .map(|p| p.display().to_string());
    let port_file_exists = paths.port_file.exists();

    let (endpoint, reachable, error) = match resolve_ipc_endpoint(host, explicit_port, &paths.port_file)
    {
        Ok((h, p)) => {
            let addr = format!("{h}:{p}");
            match tokio::time::timeout(timeout, TcpStream::connect(&addr)).await {
                Ok(Ok(_stream)) => (Some(addr), true, None),
                Ok(Err(err)) => (Some(addr), false, Some(err.to_string())),
                Err(_) => (Some(addr), false, Some("TCP connect timed out".to_owned())),
            }
        }
        Err(err) => (None, false, Some(err.to_string())),
    };

    ServiceStatus {
        binary,
        port_file: paths.port_file.display().to_string(),
        port_file_exists,
        endpoint,
        reachable,
        error,
    }
}

pub async fn start_service(
    paths: &AppPaths,
    host: &str,
    explicit_port: Option<u16>,
    wait_timeout: Duration,
) -> Result<ServiceStatus> {
    let status = check_service_status(paths, host, explicit_port, Duration::from_millis(500)).await;
    if status.reachable {
        info!(endpoint = ?status.endpoint, "HillstoneSecureConnectService is already running");
        return Ok(status);
    }

    let binary = paths.service_binary.as_deref().ok_or_else(|| {
        anyhow!(
            "HillstoneSecureConnectService binary not found; specify --service-bin or [service].binary in config"
        )
    })?;

    if !binary.is_file() {
        return Err(anyhow!(
            "HillstoneSecureConnectService binary '{}' does not exist",
            binary.display()
        ));
    }

    info!(binary = %binary.display(), "starting HillstoneSecureConnectService");
    let mut cmd = Command::new(binary);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn '{}'", binary.display()))?;

    // Service daemonizes via daemon()/fork(); reap the short-lived parent if it exits promptly.
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;

    let deadline = Instant::now() + wait_timeout;
    loop {
        let status =
            check_service_status(paths, host, explicit_port, Duration::from_millis(500)).await;
        if status.reachable {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(anyhow!(
                "timed out after {wait_timeout:?} waiting for IPC server at '{}' (last error: {})",
                paths.port_file.display(),
                status.error.unwrap_or_else(|| "unknown".to_owned())
            ));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

pub async fn stop_service() -> Result<String> {
    let systemctl_res = Command::new("systemctl")
        .args(["stop", "HillstoneSecureConnect.service"])
        .output()
        .await;

    match systemctl_res {
        Ok(out) if out.status.success() => {
            Ok("stopped HillstoneSecureConnect.service via systemctl".to_owned())
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            Err(anyhow!(
                "systemctl stop failed ({}): {}. If started manually, terminate the HillstoneSecureConnectService process (e.g. `sudo pkill -TERM HillstoneSecureConnectService`).",
                out.status,
                if stderr.is_empty() {
                    "no stderr output"
                } else {
                    &stderr
                }
            ))
        }
        Err(err) => Err(anyhow!(
            "failed to invoke systemctl ({err}). Terminate the HillstoneSecureConnectService process manually (e.g. `sudo pkill -TERM HillstoneSecureConnectService`)."
        )),
    }
}

pub fn render_systemd_unit(binary: Option<&Path>) -> String {
    let exec_start = binary
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "/usr/lib/hillstone-scc-cli/HillstoneSecureConnectService".to_owned());
    format!(
        r#"[Unit]
Description=Hillstone Secure Connect Core VPN Service (Headless)
After=network-online.target
Wants=network-online.target

[Service]
Type=forking
KillMode=process
Restart=on-failure
RestartSec=3s
ExecStart={exec_start}
ExecReload=/bin/kill -HUP $MAINPID
ExecStop=/bin/kill -s QUIT $MAINPID
RuntimeDirectory=hillstone-scc-cli
RuntimeDirectoryMode=0755
StateDirectory=hillstone-scc-cli
LogsDirectory=hillstone-scc-cli
# Optional for headless systemd-creds secret injection into CLI units:
# LoadCredentialEncrypted=hillstone-scc-default-password:/etc/credstore.encrypted/hillstone-scc-default-password
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
"#
    )
}
