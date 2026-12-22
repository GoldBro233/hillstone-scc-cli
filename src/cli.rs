use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::credentials::{CredentialBackend, DeleteBackend, SecretKind};

#[derive(Debug, Parser)]
#[command(
    name = "hillstone-scc-cli",
    version,
    about = "Headless local IPC CLI for Hillstone Secure Connect Service (FHS & XDG compliant)"
)]
pub struct Cli {
    /// Path to TOML configuration file
    #[arg(short, long, global = true, env = "HILLSTONE_SCC_CONFIG")]
    pub config: Option<PathBuf>,

    /// Profile name from config file
    #[arg(short, long, global = true, env = "HILLSTONE_SCC_PROFILE")]
    pub profile: Option<String>,

    /// Use system FHS directories (/etc, /var/lib, /var/log, /var/cache, /run) instead of XDG user directories
    #[arg(long, global = true, env = "HILLSTONE_SCC_SYSTEM")]
    pub system: bool,

    /// IPC server host (default: 127.0.0.1)
    #[arg(long, global = true, env = "HILLSTONE_SCC_IPC_HOST")]
    pub ipc_host: Option<String>,

    /// Explicit IPC server TCP port (overrides port file discovery)
    #[arg(long, global = true, env = "HILLSTONE_SCC_IPC_PORT")]
    pub ipc_port: Option<u16>,

    /// Path to Hillstone IPC port file (default: /tmp/HillstoneSecureConnectipc)
    #[arg(long, global = true, env = "HILLSTONE_SCC_PORT_FILE")]
    pub port_file: Option<PathBuf>,

    /// Path to HillstoneSecureConnectService binary
    #[arg(long, global = true, env = "HILLSTONE_SCC_SERVICE_BIN")]
    pub service_bin: Option<PathBuf>,

    /// Path to Hillstone resources directory (serverResourcePath)
    #[arg(long, global = true, env = "HILLSTONE_SCC_RESOURCE_DIR")]
    pub resource_dir: Option<PathBuf>,

    /// Heartbeat interval in milliseconds (service timeout is ~2s)
    #[arg(long, global = true, env = "HILLSTONE_SCC_HEARTBEAT_MS")]
    pub heartbeat_ms: Option<u64>,

    /// Request/response timeout in milliseconds
    #[arg(long, global = true, env = "HILLSTONE_SCC_TIMEOUT_MS")]
    pub timeout_ms: Option<u64>,

    /// Logging level (error, warn, info, debug, trace)
    #[arg(short, long, global = true, env = "HILLSTONE_SCC_LOG_LEVEL")]
    pub log_level: Option<String>,

    /// Emit machine-readable JSON to stdout
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start a VPN session using the target profile and optional CLI overrides
    #[command(visible_alias = "up")]
    Connect(Box<ConnectArgs>),

    /// Stop the VPN session for the target profile
    #[command(visible_alias = "down")]
    Disconnect,

    /// Query session status, statistics, config, or update state
    Status(StatusArgs),

    /// Send secondary auth, server cert acceptance, password change, or log level commands
    Auth {
        #[command(subcommand)]
        action: AuthCommand,
    },

    /// Connect to IPC server and verify heartbeat response
    Ping,

    /// Send raw JSON payload over IPC and stream replies
    Raw(RawArgs),

    /// Manage or inspect HillstoneSecureConnectService
    Service {
        #[command(subcommand)]
        action: ServiceCommand,
    },

    /// Print resolved FHS/XDG paths and whether they exist
    Paths,

    /// Write a starter TOML config file (mode 0600 on Unix)
    InitConfig(InitConfigArgs),

    /// Encode/decode HSCA0 sensitive IPC values (encryptedPassword/encryptedPinCode)
    Crypto {
        #[command(subcommand)]
        action: CryptoCommand,
    },

    /// Securely store, inspect, or delete credentials (Secret Service / systemd / 0600 file)
    #[command(visible_alias = "credential")]
    Cred {
        #[command(subcommand)]
        action: CredCommand,
    },
}

#[derive(Debug, Args)]
pub struct ConnectArgs {
    /// VPN gateway hostname or IP
    #[arg(long)]
    pub server: Option<String>,

    /// VPN gateway port (e.g. 4433)
    #[arg(long)]
    pub port: Option<u16>,

    /// Username for authentication
    #[arg(short, long)]
    pub username: Option<String>,

    /// Plaintext password (prefer --password-env, --password-file, or --password-stdin)
    #[arg(long, conflicts_with_all = ["password_stdin", "password_file", "password_env"])]
    pub password: Option<String>,

    /// Read password from the specified environment variable
    #[arg(long, conflicts_with_all = ["password", "password_stdin", "password_file"])]
    pub password_env: Option<String>,

    /// Read password from a file
    #[arg(long, conflicts_with_all = ["password", "password_stdin", "password_env"])]
    pub password_file: Option<PathBuf>,

    /// Read password from stdin
    #[arg(long, conflicts_with_all = ["password", "password_file", "password_env"])]
    pub password_stdin: bool,

    /// Authentication type (pwd, pwdWithCert, onlyUkey, cookie, none, wecom, dingtalk, piccQrcode)
    #[arg(long)]
    pub auth_type: Option<String>,

    /// Auth server display name
    #[arg(long)]
    pub auth_server_display_name: Option<String>,

    /// Profile description
    #[arg(long)]
    pub desc: Option<String>,

    /// SSLVPN-only mode
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub sslvpn_only: Option<bool>,

    /// Report UIAdmin=true to the service
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub ui_admin: Option<bool>,

    /// Enable GMSSL / TLCP国密模式
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub gmssl: Option<bool>,

    /// Enable SPA single-packet authorization
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub spa: Option<bool>,

    /// SPA port (when --spa is enabled)
    #[arg(long)]
    pub spa_port: Option<u16>,

    /// Verify server TLS certificate
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub verify_server_cert: Option<bool>,

    /// Automatically reply acceptServerCert=true if prompted
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub accept_server_cert: Option<bool>,

    /// Enable auto-reconnect on disconnect
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub auto_reconnect: Option<bool>,

    /// Enable link selection
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub link_select: Option<bool>,

    /// Enable optimal channel selection
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub optimal_channel: Option<bool>,

    /// Enable gateway detection
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub gateway_detect: Option<bool>,

    /// Preferred gateway name (sent as upstream field 'perferredGatewayName')
    #[arg(long)]
    pub preferred_gateway: Option<String>,

    /// Communication optimization mode integer
    #[arg(long)]
    pub comm_optim_mode: Option<i32>,

    /// Tunnel heartbeat timeout in seconds
    #[arg(long)]
    pub heartbeat_timeout: Option<u32>,

    /// Client certificate type
    #[arg(long)]
    pub cert_type: Option<String>,

    /// Client certificate file path
    #[arg(long)]
    pub cert_path: Option<PathBuf>,

    /// Client certificate name
    #[arg(long)]
    pub cert_name: Option<String>,

    /// Client certificate alias
    #[arg(long)]
    pub cert_alias: Option<String>,

    /// Certificate / UKey PIN (prefer --pin-env or --pin-file)
    #[arg(long, conflicts_with_all = ["pin_env", "pin_file"])]
    pub pin: Option<String>,

    /// Read certificate / UKey PIN from environment variable
    #[arg(long, conflicts_with_all = ["pin", "pin_file"])]
    pub pin_env: Option<String>,

    /// Read certificate / UKey PIN from file
    #[arg(long, conflicts_with_all = ["pin", "pin_env"])]
    pub pin_file: Option<PathBuf>,

    /// Only query supported auth types from gateway
    #[arg(long)]
    pub query_auth_type: bool,

    /// Automatically start HillstoneSecureConnectService if not reachable
    #[arg(long)]
    pub auto_start_service: bool,

    /// Send start request and exit immediately without waiting for replies
    #[arg(long)]
    pub no_wait: bool,

    /// Keep running in foreground maintaining heartbeat until Ctrl+C / SIGTERM (default)
    #[arg(long)]
    pub foreground: bool,
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// What status data to query
    #[arg(value_enum, default_value_t = StatusTarget::All)]
    pub target: StatusTarget,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum StatusTarget {
    State,
    Statistics,
    Config,
    Update,
    All,
    Service,
}

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// Submit SMS verification code
    SmsCode { code: String },
    /// Submit OTP / token verification code
    TokenCode { code: String },
    /// Submit email verification code
    EmailCode { code: String },
    /// Request the server to send an SMS verification code
    RequestSms,
    /// Request the server to send an email verification code
    RequestEmail,
    /// Accept or reject an untrusted/expired server certificate prompt
    AcceptServerCert {
        #[arg(action = clap::ArgAction::Set)]
        accept: bool,
    },
    /// Change account password on server
    ChangePassword {
        #[arg(long)]
        current_password: String,
        #[arg(long)]
        new_password: String,
    },
    /// Set runtime log level for the active profile
    LogLevel { level: String },
}

#[derive(Debug, Args)]
pub struct RawArgs {
    /// Raw JSON string (omit or pass '-' to read from stdin)
    pub payload: Option<String>,

    /// Number of JSON replies to read before exiting (0 = stream until Ctrl+C/timeout)
    #[arg(long, default_value_t = 1)]
    pub max_replies: usize,
}

#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Check port file and TCP reachability of HillstoneSecureConnectService
    Status,
    /// Launch HillstoneSecureConnectService and wait until IPC port is reachable
    Start,
    /// Stop HillstoneSecureConnect.service via systemctl
    Stop,
    /// Print an FHS-compliant systemd unit file
    PrintSystemd,
}

#[derive(Debug, Args)]
pub struct InitConfigArgs {
    /// Target path (defaults to resolved XDG/FHS config file)
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Overwrite existing config file
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Subcommand)]
pub enum CryptoCommand {
    /// Encrypt plaintext into HSCA0 Base64 format
    Encrypt { value: Option<String> },
    /// Decrypt HSCA0 Base64 value back into plaintext
    Decrypt { value: Option<String> },
}

#[derive(Debug, Subcommand)]
pub enum CredCommand {
    /// Save a credential using Secret Service keyring or 0600 file store
    Set {
        /// Secret kind to save
        #[arg(long, value_enum, default_value_t = SecretKind::Password)]
        kind: SecretKind,

        /// Storage backend (auto tries Secret Service first in user mode, then 0600 file)
        #[arg(long, value_enum, default_value_t = CredentialBackend::Auto)]
        backend: CredentialBackend,

        /// Read secret from stdin instead of prompting interactively on TTY
        #[arg(long)]
        stdin: bool,
    },
    /// Show which credential sources are configured (never prints secrets)
    Status {
        /// Secret kind to inspect
        #[arg(long, value_enum, default_value_t = SecretKind::Password)]
        kind: SecretKind,
    },
    /// Delete stored credentials for the active profile
    Delete {
        /// Secret kind to delete
        #[arg(long, value_enum, default_value_t = SecretKind::Password)]
        kind: SecretKind,

        /// Storage backend(s) to remove from
        #[arg(long, value_enum, default_value_t = DeleteBackend::All)]
        backend: DeleteBackend,
    },
}
