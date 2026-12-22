use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use serde_json::Value;
use tracing::{debug, info, warn};
use tracing_subscriber::EnvFilter;

use hillstone_scc_cli::cli::{
    AuthCommand, Cli, Command, ConnectArgs, CryptoCommand, ServiceCommand, StatusArgs, StatusTarget,
};
use hillstone_scc_cli::config::{
    resolve_secret, write_initial_config, AppConfig, ProfileConfig, SecretSources,
};
use hillstone_scc_cli::crypto::{decode_sensitive_value, encode_sensitive_value};
use hillstone_scc_cli::ipc::{IpcClient, IpcEvent};
use hillstone_scc_cli::paths::{AppPaths, PathOverrides};
use hillstone_scc_cli::protocol::{
    GetRequest, GetType, QueryStatusRequest, ServiceReply, SetRequest, SetSubtype, StartRequest,
    StopRequest, CLIENT_TYPE_SCVPN,
};
use hillstone_scc_cli::service::{
    check_service_status, render_systemd_unit, start_service, stop_service,
};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Load config using initial path resolution first so config values can fill defaults.
    let initial_paths = AppPaths::resolve(&PathOverrides {
        config_file: cli.config.clone(),
        system: if cli.system { Some(true) } else { None },
        service_binary: cli.service_bin.clone(),
        resource_dir: cli.resource_dir.clone(),
        port_file: cli.port_file.clone(),
    });
    let cfg = AppConfig::load_optional(&initial_paths.config_file)?;

    let effective_system = if cli.system {
        Some(true)
    } else {
        cfg.defaults.system
    };
    let paths = AppPaths::resolve(&PathOverrides {
        config_file: Some(initial_paths.config_file.clone()),
        system: effective_system,
        service_binary: cli.service_bin.clone().or_else(|| cfg.service.binary.clone()),
        resource_dir: cli
            .resource_dir
            .clone()
            .or_else(|| cfg.service.resource_dir.clone()),
        port_file: cli.port_file.clone().or_else(|| cfg.ipc.port_file.clone()),
    });

    let log_level = cli
        .log_level
        .as_deref()
        .unwrap_or(&cfg.defaults.log_level)
        .to_owned();
    init_tracing(&log_level);

    let profile_name = cli
        .profile
        .clone()
        .unwrap_or_else(|| cfg.defaults.profile.clone());
    let host = cli.ipc_host.as_deref().unwrap_or(&cfg.ipc.host);
    let port = cli.ipc_port.or(cfg.ipc.port);
    let heartbeat = Duration::from_millis(cli.heartbeat_ms.unwrap_or(cfg.ipc.heartbeat_ms));
    let timeout = Duration::from_millis(cli.timeout_ms.unwrap_or(cfg.ipc.timeout_ms));

    match cli.command {
        Command::Connect(args) => {
            cmd_connect(
                *args,
                &cfg,
                &paths,
                &profile_name,
                host,
                port,
                heartbeat,
                timeout,
                cli.json,
            )
            .await
        }
        Command::Disconnect => {
            cmd_disconnect(&paths, &profile_name, host, port, heartbeat, timeout, cli.json).await
        }
        Command::Status(args) => {
            cmd_status(
                args,
                &paths,
                &profile_name,
                host,
                port,
                heartbeat,
                timeout,
                cli.json,
            )
            .await
        }
        Command::Auth { action } => {
            cmd_auth(
                action,
                &paths,
                &profile_name,
                host,
                port,
                heartbeat,
                timeout,
                cli.json,
            )
            .await
        }
        Command::Ping => cmd_ping(&paths, host, port, heartbeat, timeout, cli.json).await,
        Command::Raw(args) => {
            cmd_raw(
                args.payload,
                args.max_replies,
                &paths,
                host,
                port,
                heartbeat,
                timeout,
                cli.json,
            )
            .await
        }
        Command::Service { action } => {
            cmd_service(action, &paths, host, port, timeout, cli.json).await
        }
        Command::Paths => cmd_paths(&paths, cli.json),
        Command::InitConfig(args) => cmd_init_config(&paths, args.output, args.force),
        Command::Crypto { action } => cmd_crypto(action),
    }
}

fn init_tracing(level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(level))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_target(false)
        .try_init();
}

#[allow(clippy::too_many_arguments)]
async fn cmd_connect(
    args: ConnectArgs,
    cfg: &AppConfig,
    paths: &AppPaths,
    profile_name: &str,
    host: &str,
    port: Option<u16>,
    heartbeat: Duration,
    timeout: Duration,
    json_out: bool,
) -> Result<()> {
    paths.ensure_dirs().with_context(|| {
        format!(
            "failed to create runtime/config directories under '{}'",
            paths.data_dir.display()
        )
    })?;

    let profile = cfg.profile(profile_name).cloned().unwrap_or_default();
    let req = build_start_request(profile_name, &profile, &args, paths, &cfg.defaults.log_level)?;
    let req_val = req.to_value()?;

    if args.auto_start_service || cfg.service.auto_start {
        let status = start_service(paths, host, port, timeout).await?;
        info!(endpoint = ?status.endpoint, "service ready");
    }

    let mut client = IpcClient::connect(host, port, &paths.port_file, heartbeat).await?;
    info!(endpoint = %client.endpoint(), profile = %profile_name, server = %req.server, port = req.port, "sending start request");
    debug!(payload = %redact_start_log(&req_val), "IPC start request");
    client.send_json(&req_val).await?;

    if args.no_wait {
        if json_out {
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "sent": true,
                    "profile": profile_name,
                    "endpoint": client.endpoint(),
                }))?
            );
        } else {
            println!("Start request sent for profile '{profile_name}' via {}", client.endpoint());
        }
        client.quit().await;
        return Ok(());
    }

    let accept_cert = args
        .accept_server_cert
        .or(profile.accept_server_cert)
        .unwrap_or(false);
    let _foreground = args.foreground || !args.no_wait;

    loop {
        tokio::select! {
            sig = shutdown_signal() => {
                info!(signal = sig, "received shutdown signal, disconnecting VPN");
                let stop = StopRequest::new(profile_name).to_value()?;
                if let Err(err) = client.send_json(&stop).await {
                    warn!(error = %err, "failed to send stop request during shutdown");
                } else if let Ok(reply) = client.recv_json(Duration::from_secs(3)).await {
                    print_reply(&reply, json_out);
                }
                client.quit().await;
                break;
            }
            ev = client.recv_event() => {
                match ev {
                    Some(IpcEvent::Json(val)) => {
                        print_reply(&val, json_out);
                        if let Some(follow_up) = maybe_handle_interactive(&val, profile_name, accept_cert)? {
                            client.send_json(&follow_up).await?;
                        }
                    }
                    Some(IpcEvent::Heartbeat | IpcEvent::Ack) => {}
                    Some(IpcEvent::Quit | IpcEvent::Closed) | None => {
                        info!("IPC connection closed by service");
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

fn build_start_request(
    profile_name: &str,
    profile: &ProfileConfig,
    args: &ConnectArgs,
    paths: &AppPaths,
    default_log_level: &str,
) -> Result<StartRequest> {
    let server = args
        .server
        .clone()
        .or_else(|| profile.server.clone())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!("missing gateway server; pass --server or set [profiles.{profile_name}].server")
        })?;
    let port = args
        .port
        .or(profile.port)
        .filter(|&p| p > 0)
        .ok_or_else(|| {
            anyhow!("missing gateway port; pass --port or set [profiles.{profile_name}].port")
        })?;
    let auth_type = args
        .auth_type
        .clone()
        .or_else(|| profile.auth_type.clone())
        .unwrap_or_else(|| "pwd".to_owned());

    let user = args
        .username
        .clone()
        .or_else(|| profile.username.clone());

    let password_plain = resolve_secret(SecretSources {
        label: "password",
        cli_value: args.password.as_deref(),
        cli_stdin: args.password_stdin,
        cli_file: args.password_file.as_deref(),
        cli_env: args.password_env.as_deref(),
        cfg_file: profile.password_file.as_deref(),
        cfg_env: profile.password_env.as_deref(),
        cfg_value: profile.password.as_deref(),
    })?;
    let encrypted_password = match password_plain {
        Some(pw) if !pw.is_empty() => Some(encode_sensitive_value(&pw)?),
        Some(_) => Some(String::new()),
        None => None,
    };

    let pin_plain = resolve_secret(SecretSources {
        label: "pin",
        cli_value: args.pin.as_deref(),
        cli_stdin: false,
        cli_file: args.pin_file.as_deref(),
        cli_env: args.pin_env.as_deref(),
        cfg_file: profile.pin_file.as_deref(),
        cfg_env: profile.pin_env.as_deref(),
        cfg_value: profile.pin.as_deref(),
    })?;
    let encrypted_pin_code = match pin_plain {
        Some(pin) if !pin.is_empty() => Some(encode_sensitive_value(&pin)?),
        Some(_) => Some(String::new()),
        None => None,
    };

    let cert_path = args
        .cert_path
        .as_ref()
        .or(profile.cert_path.as_ref())
        .map(|p| p.display().to_string());

    let req = StartRequest {
        msg_type: "start".to_owned(),
        client_type: CLIENT_TYPE_SCVPN.to_owned(),
        sslvpn_only: args
            .sslvpn_only
            .or(profile.sslvpn_only)
            .unwrap_or(false),
        ui_admin: args.ui_admin.or(profile.ui_admin).unwrap_or(false),
        profile_name: profile_name.to_owned(),
        reset_pwd_request: false,
        need_query_auth_type: args.query_auth_type,
        process_id: std::process::id(),
        desc: args
            .desc
            .clone()
            .or_else(|| profile.desc.clone())
            .unwrap_or_else(|| profile_name.to_owned()),
        server,
        port,
        user_data_path: paths.data_dir.display().to_string(),
        user_config_path: paths.config_dir.display().to_string(),
        server_resource_path: paths.resource_dir.display().to_string(),
        auth_type,
        auth_server_display_name: args
            .auth_server_display_name
            .clone()
            .or_else(|| profile.auth_server_display_name.clone()),
        user,
        encrypted_password,
        encrypted_pin_code,
        cert_type: args.cert_type.clone().or_else(|| profile.cert_type.clone()),
        cert_path,
        cert_name: args.cert_name.clone().or_else(|| profile.cert_name.clone()),
        cert_alias: args.cert_alias.clone().or_else(|| profile.cert_alias.clone()),
        pkcs12_cert_file_data: None,
        is_support_cng: Some(false),
        enable_gmssl: args.gmssl.or(profile.enable_gmssl),
        enable_auto_reconnect: args.auto_reconnect.or(profile.enable_auto_reconnect),
        enable_auto_update: Some(false),
        has_promoted_update: Some(false),
        enable_link_select: args.link_select.or(profile.enable_link_select),
        comm_optim_mode: args.comm_optim_mode.or(profile.comm_optim_mode),
        heartbeat_timeout: args.heartbeat_timeout.or(profile.heartbeat_timeout),
        log_level: profile
            .log_level
            .clone()
            .or_else(|| Some(default_log_level.to_owned())),
        enable_spa: args.spa.or(profile.enable_spa),
        spa_port: args.spa_port.or(profile.spa_port),
        optimal_channel: args.optimal_channel.or(profile.optimal_channel),
        gateway_detect: args.gateway_detect.or(profile.gateway_detect),
        preferred_gateway_name: args
            .preferred_gateway
            .clone()
            .or_else(|| profile.preferred_gateway_name.clone()),
        enable_verify_server_cert: args
            .verify_server_cert
            .or(profile.enable_verify_server_cert),
        system_text_code: "utf-8".to_owned(),
    };
    Ok(req)
}

fn redact_start_log(val: &Value) -> Value {
    let mut cloned = val.clone();
    if let Some(obj) = cloned.as_object_mut() {
        for key in ["encryptedPassword", "encryptedPinCode", "pkcs12CertFileData"] {
            if obj.get(key).is_some() {
                obj.insert(key.to_owned(), Value::String("<redacted>".to_owned()));
            }
        }
    }
    cloned
}

fn maybe_handle_interactive(
    val: &Value,
    profile_name: &str,
    auto_accept_cert: bool,
) -> Result<Option<Value>> {
    let subtype = val.get("subtype").and_then(Value::as_str).unwrap_or("");
    if subtype == "acceptServerCert" {
        if auto_accept_cert {
            info!(profile = %profile_name, "auto-accepting server certificate prompt");
            return Ok(Some(SetRequest::accept_server_cert(profile_name, true).to_value()?));
        }
        if io::stdin().is_terminal() {
            let answer = prompt_line("Server certificate prompt. Accept? [y/N]: ")?;
            let accept = matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes");
            return Ok(Some(
                SetRequest::accept_server_cert(profile_name, accept).to_value()?,
            ));
        }
        warn!("server certificate prompt received in non-interactive mode; pass --accept-server-cert");
        return Ok(None);
    }

    if subtype == "auth" && io::stdin().is_terminal() {
        let prompt = val
            .get("tokenPromptMsg")
            .and_then(Value::as_str)
            .unwrap_or("");
        let code = val.get("statusCodeDes").and_then(Value::as_str).unwrap_or("");
        let lower = format!("{prompt} {code}").to_ascii_lowercase();
        let target = if lower.contains("sms") {
            Some((SetSubtype::SmsCode, "Enter SMS verification code: "))
        } else if lower.contains("email") {
            Some((SetSubtype::EmailCode, "Enter email verification code: "))
        } else if lower.contains("token") || lower.contains("otp") {
            Some((SetSubtype::TokenCode, "Enter token/OTP code: "))
        } else {
            None
        };

        if let Some((set_sub, label)) = target {
            let entered = prompt_line(label)?;
            if !entered.is_empty() {
                return Ok(Some(
                    SetRequest::second_auth_code(profile_name, set_sub, entered).to_value()?,
                ));
            }
        }
    }

    Ok(None)
}

fn prompt_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

async fn cmd_disconnect(
    paths: &AppPaths,
    profile_name: &str,
    host: &str,
    port: Option<u16>,
    heartbeat: Duration,
    timeout: Duration,
    json_out: bool,
) -> Result<()> {
    let mut client = IpcClient::connect(host, port, &paths.port_file, heartbeat).await?;
    let stop = StopRequest::new(profile_name).to_value()?;
    client.send_json(&stop).await?;

    match client.recv_json(timeout).await {
        Ok(reply) => print_reply(&reply, json_out),
        Err(err) => warn!(error = %err, "no reply received after stop request"),
    }
    client.quit().await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_status(
    args: StatusArgs,
    paths: &AppPaths,
    profile_name: &str,
    host: &str,
    port: Option<u16>,
    heartbeat: Duration,
    timeout: Duration,
    json_out: bool,
) -> Result<()> {
    let mut client = IpcClient::connect(host, port, &paths.port_file, heartbeat).await?;
    let requests: Vec<Value> = match args.target {
        StatusTarget::State => vec![GetRequest::new(profile_name, GetType::State).to_value()?],
        StatusTarget::Statistics => {
            vec![GetRequest::new(profile_name, GetType::Statistics).to_value()?]
        }
        StatusTarget::Config => vec![GetRequest::new(profile_name, GetType::Config).to_value()?],
        StatusTarget::Update => vec![GetRequest::new(profile_name, GetType::Update).to_value()?],
        StatusTarget::Service => vec![QueryStatusRequest::new().to_value()?],
        StatusTarget::All => vec![
            QueryStatusRequest::new().to_value()?,
            GetRequest::new(profile_name, GetType::State).to_value()?,
            GetRequest::new(profile_name, GetType::Statistics).to_value()?,
            GetRequest::new(profile_name, GetType::Config).to_value()?,
        ],
    };

    let mut replies = Vec::new();
    for req in requests {
        client.send_json(&req).await?;
        match client.recv_json(timeout).await {
            Ok(reply) => {
                if json_out {
                    replies.push(reply);
                } else {
                    print_reply(&reply, false);
                }
            }
            Err(err) => {
                warn!(error = %err, "timed out waiting for status reply");
                break;
            }
        }
    }

    if json_out {
        if replies.len() == 1 {
            println!("{}", serde_json::to_string_pretty(&replies[0])?);
        } else {
            println!("{}", serde_json::to_string_pretty(&replies)?);
        }
    }

    client.quit().await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_auth(
    action: AuthCommand,
    paths: &AppPaths,
    profile_name: &str,
    host: &str,
    port: Option<u16>,
    heartbeat: Duration,
    timeout: Duration,
    json_out: bool,
) -> Result<()> {
    let req = match action {
        AuthCommand::SmsCode { code } => {
            SetRequest::second_auth_code(profile_name, SetSubtype::SmsCode, code)
        }
        AuthCommand::TokenCode { code } => {
            SetRequest::second_auth_code(profile_name, SetSubtype::TokenCode, code)
        }
        AuthCommand::EmailCode { code } => {
            SetRequest::second_auth_code(profile_name, SetSubtype::EmailCode, code)
        }
        AuthCommand::RequestSms => SetRequest::base(profile_name, SetSubtype::RequestSmsCode),
        AuthCommand::RequestEmail => SetRequest::base(profile_name, SetSubtype::RequestEmailCode),
        AuthCommand::AcceptServerCert { accept } => {
            SetRequest::accept_server_cert(profile_name, accept)
        }
        AuthCommand::ChangePassword {
            current_password,
            new_password,
        } => SetRequest::change_password(profile_name, current_password, new_password),
        AuthCommand::LogLevel { level } => SetRequest::set_log_level(profile_name, level),
    };

    let mut client = IpcClient::connect(host, port, &paths.port_file, heartbeat).await?;
    client.send_json(&req.to_value()?).await?;
    match client.recv_json(timeout).await {
        Ok(reply) => print_reply(&reply, json_out),
        Err(err) => warn!(error = %err, "no reply received after auth/set request"),
    }
    client.quit().await;
    Ok(())
}

async fn cmd_ping(
    paths: &AppPaths,
    host: &str,
    port: Option<u16>,
    heartbeat: Duration,
    timeout: Duration,
    json_out: bool,
) -> Result<()> {
    let mut client = IpcClient::connect(host, port, &paths.port_file, heartbeat).await?;
    let endpoint = client.endpoint().to_owned();
    let rtt = client.ping(timeout).await?;
    client.quit().await;

    if json_out {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "ok": true,
                "endpoint": endpoint,
                "rtt_ms": rtt.as_secs_f64() * 1000.0,
            }))?
        );
    } else {
        println!(
            "pong from {endpoint} (rtt={:.2}ms)",
            rtt.as_secs_f64() * 1000.0
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_raw(
    payload_arg: Option<String>,
    max_replies: usize,
    paths: &AppPaths,
    host: &str,
    port: Option<u16>,
    heartbeat: Duration,
    timeout: Duration,
    json_out: bool,
) -> Result<()> {
    let raw_str = match payload_arg.as_deref() {
        Some("-") | None => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .context("failed to read JSON payload from stdin")?;
            buf
        }
        Some(s) => s.to_owned(),
    };
    let val: Value =
        serde_json::from_str(&raw_str).context("raw payload is not valid JSON")?;

    let mut client = IpcClient::connect(host, port, &paths.port_file, heartbeat).await?;
    client.send_json(&val).await?;

    let mut received = 0usize;
    loop {
        if max_replies > 0 && received >= max_replies {
            break;
        }
        if max_replies == 0 {
            tokio::select! {
                _ = shutdown_signal() => break,
                ev = client.recv_event() => match ev {
                    Some(IpcEvent::Json(reply)) => {
                        let _ = json_out;
                        print_reply(&reply, true);
                        received += 1;
                    }
                    Some(IpcEvent::Heartbeat | IpcEvent::Ack) => {}
                    Some(IpcEvent::Quit | IpcEvent::Closed) | None => break,
                }
            }
        } else {
            let reply = client.recv_json(timeout).await?;
            let _ = json_out;
            print_reply(&reply, true);
            received += 1;
        }
    }

    client.quit().await;
    Ok(())
}

async fn cmd_service(
    action: ServiceCommand,
    paths: &AppPaths,
    host: &str,
    port: Option<u16>,
    timeout: Duration,
    json_out: bool,
) -> Result<()> {
    match action {
        ServiceCommand::Status => {
            let status =
                check_service_status(paths, host, port, Duration::from_millis(1000)).await;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!(
                    "binary:    {}",
                    status.binary.as_deref().unwrap_or("<not found>")
                );
                println!(
                    "port_file: {} (exists={})",
                    status.port_file, status.port_file_exists
                );
                println!(
                    "endpoint:  {}",
                    status.endpoint.as_deref().unwrap_or("<unresolved>")
                );
                println!("reachable: {}", status.reachable);
                if let Some(err) = status.error {
                    println!("error:     {err}");
                }
            }
            Ok(())
        }
        ServiceCommand::Start => {
            let status = start_service(paths, host, port, timeout).await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!(
                    "Service started and reachable at {}",
                    status.endpoint.as_deref().unwrap_or("<unknown>")
                );
            }
            Ok(())
        }
        ServiceCommand::Stop => {
            let msg = stop_service().await?;
            if json_out {
                println!("{}", serde_json::to_string(&serde_json::json!({ "message": msg }))?);
            } else {
                println!("{msg}");
            }
            Ok(())
        }
        ServiceCommand::PrintSystemd => {
            print!("{}", render_systemd_unit(paths.service_binary.as_deref()));
            Ok(())
        }
    }
}

fn cmd_paths(paths: &AppPaths, json_out: bool) -> Result<()> {
    if json_out {
        println!("{}", serde_json::to_string_pretty(paths)?);
        return Ok(());
    }

    let mode = if paths.system_mode {
        "system (FHS)"
    } else {
        "user (XDG)"
    };
    println!("mode:         {mode}");
    println!(
        "config_file:  {} (exists={})",
        paths.config_file.display(),
        paths.config_file.exists()
    );
    println!(
        "config_dir:   {} (exists={})",
        paths.config_dir.display(),
        paths.config_dir.exists()
    );
    println!(
        "data_dir:     {} (exists={})",
        paths.data_dir.display(),
        paths.data_dir.exists()
    );
    println!(
        "state_dir:    {} (exists={})",
        paths.state_dir.display(),
        paths.state_dir.exists()
    );
    println!(
        "log_dir:      {} (exists={})",
        paths.log_dir.display(),
        paths.log_dir.exists()
    );
    println!(
        "cache_dir:    {} (exists={})",
        paths.cache_dir.display(),
        paths.cache_dir.exists()
    );
    println!(
        "runtime_dir:  {} (exists={})",
        paths.runtime_dir.display(),
        paths.runtime_dir.exists()
    );
    println!(
        "resource_dir: {} (exists={})",
        paths.resource_dir.display(),
        paths.resource_dir.exists()
    );
    println!(
        "service_bin:  {}",
        paths
            .service_binary
            .as_ref()
            .map(|p| format!("{} (exists={})", p.display(), p.exists()))
            .unwrap_or_else(|| "<not found>".to_owned())
    );
    println!(
        "port_file:    {} (exists={})",
        paths.port_file.display(),
        paths.port_file.exists()
    );
    Ok(())
}

fn cmd_init_config(paths: &AppPaths, output: Option<PathBuf>, force: bool) -> Result<()> {
    let target = output.unwrap_or_else(|| paths.config_file.clone());
    write_initial_config(paths, &target, force)?;
    println!("Wrote starter config to {} (mode 0600 on Unix)", target.display());
    Ok(())
}

fn cmd_crypto(action: CryptoCommand) -> Result<()> {
    let read_val = |opt: Option<String>| -> Result<String> {
        match opt {
            Some(v) => Ok(v),
            None => {
                let mut buf = String::new();
                io::stdin().read_to_string(&mut buf)?;
                while buf.ends_with('\n') || buf.ends_with('\r') {
                    buf.pop();
                }
                Ok(buf)
            }
        }
    };

    match action {
        CryptoCommand::Encrypt { value } => {
            let plain = read_val(value)?;
            println!("{}", encode_sensitive_value(&plain)?);
        }
        CryptoCommand::Decrypt { value } => {
            let enc = read_val(value)?;
            println!("{}", decode_sensitive_value(&enc)?);
        }
    }
    Ok(())
}

fn print_reply(val: &Value, json_out: bool) {
    if json_out {
        match serde_json::to_string(val) {
            Ok(s) => println!("{s}"),
            Err(_) => println!("{val}"),
        }
    } else {
        let reply = ServiceReply::from_value(val.clone());
        println!("{}", reply.format_human());
    }
}

async fn shutdown_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => "SIGINT",
            _ = sigterm.recv() => "SIGTERM",
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "SIGINT"
    }
}
