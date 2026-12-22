use std::fs;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::net::TcpListener;

use hillstone_scc_cli::crypto::{decode_sensitive_value, encode_sensitive_value};
use hillstone_scc_cli::ipc::IpcClient;
use hillstone_scc_cli::protocol::{
    read_frame, write_frame, GetRequest, GetType, IpcFrame, IpcMsgType, StartRequest, StopRequest,
    CLIENT_TYPE_SCVPN,
};

#[tokio::test]
async fn mock_service_full_ipc_lifecycle() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let port_file = std::env::temp_dir().join(format!("hsc-mock-port-{}-{port}", std::process::id()));
    fs::write(&port_file, format!("{port}\n")).unwrap();

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (mut reader, mut writer) = stream.into_split();

        let mut saw_heartbeat = false;
        let mut saw_start = false;
        let mut saw_get_state = false;
        let mut saw_stop = false;
        let mut saw_quit = false;

        while let Ok(frame) = read_frame(&mut reader).await {
            match frame.msg_type {
                IpcMsgType::Heartbeat => {
                    // Match real HillstoneSecureConnectService, which does not echo Heartbeat frames.
                    saw_heartbeat = true;
                }
                IpcMsgType::Ack => {}
                IpcMsgType::Quit => {
                    saw_quit = true;
                    break;
                }
                IpcMsgType::Common => {
                    let msg: Value = frame.parse_json().unwrap();
                    match msg.get("type").and_then(Value::as_str) {
                        Some("start") => {
                            saw_start = true;
                            assert_eq!(msg["clientType"], "scvpn");
                            assert_eq!(msg["profileName"], "corp");
                            assert_eq!(msg["port"], 4433);
                            assert_eq!(msg["perferredGatewayName"], "gw-primary");
                            let enc = msg["encryptedPassword"].as_str().unwrap();
                            assert_eq!(decode_sensitive_value(enc).unwrap(), "top-secret-pw!");

                            let reply_status = json!({
                                "type": "reply",
                                "subtype": "connectStatus",
                                "profileName": "corp",
                                "connectStatus": 2,
                                "statusCode": 0,
                                "statusCodeDes": "connected"
                            });
                            write_frame(&mut writer, &IpcFrame::common_json(&reply_status).unwrap())
                                .await
                                .unwrap();
                        }
                        Some("get") => {
                            if msg.get("subtype").and_then(Value::as_str) == Some("queryStatus") {
                                let reply = json!({
                                    "type": "reply",
                                    "subtype": "serviceState",
                                    "state": 0,
                                    "vnicDriverType": 3
                                });
                                write_frame(&mut writer, &IpcFrame::common_json(&reply).unwrap())
                                    .await
                                    .unwrap();
                            } else {
                                saw_get_state = true;
                                assert_eq!(msg["getType"], "state");
                                let reply = json!({
                                    "type": "reply",
                                    "subtype": "pushStatus",
                                    "profileName": "corp",
                                    "status": "online"
                                });
                                write_frame(&mut writer, &IpcFrame::common_json(&reply).unwrap())
                                    .await
                                    .unwrap();
                            }
                        }
                        Some("stop") => {
                            saw_stop = true;
                            let reply = json!({
                                "type": "reply",
                                "subtype": "connectStatus",
                                "profileName": "corp",
                                "connectStatus": 0,
                                "statusCode": 0,
                                "statusCodeDes": "disconnected"
                            });
                            write_frame(&mut writer, &IpcFrame::common_json(&reply).unwrap())
                                .await
                                .unwrap();
                        }
                        other => panic!("unexpected msg type: {other:?}"),
                    }
                }
            }
        }

        assert!(saw_heartbeat, "expected at least one heartbeat frame");
        assert!(saw_start, "expected start frame");
        assert!(saw_get_state, "expected get state frame");
        assert!(saw_stop, "expected stop frame");
        assert!(saw_quit, "expected quit frame");
    });

    let mut client = IpcClient::connect(
        "127.0.0.1",
        None,
        &port_file,
        Duration::from_millis(200),
    )
    .await
    .unwrap();

    // 1. Ping (heartbeat round-trip)
    let rtt = client.ping(Duration::from_secs(2)).await.unwrap();
    assert!(rtt < Duration::from_secs(2));

    // 2. Start
    let start = StartRequest {
        msg_type: "start".to_owned(),
        client_type: CLIENT_TYPE_SCVPN.to_owned(),
        sslvpn_only: false,
        ui_admin: false,
        profile_name: "corp".to_owned(),
        reset_pwd_request: false,
        need_query_auth_type: false,
        process_id: std::process::id(),
        desc: "Corp VPN".to_owned(),
        server: "vpn.example.com".to_owned(),
        port: 4433,
        user_data_path: "/var/lib/hillstone-scc-cli".to_owned(),
        user_config_path: "/etc/hillstone-scc-cli".to_owned(),
        server_resource_path: "/usr/share/hillstone-scc-cli/resources".to_owned(),
        auth_type: "pwd".to_owned(),
        auth_server_display_name: None,
        user: Some("alice".to_owned()),
        encrypted_password: Some(encode_sensitive_value("top-secret-pw!").unwrap()),
        encrypted_pin_code: None,
        cert_type: None,
        cert_path: None,
        cert_name: None,
        cert_alias: None,
        pkcs12_cert_file_data: None,
        is_support_cng: Some(false),
        enable_gmssl: Some(false),
        enable_auto_reconnect: Some(false),
        enable_auto_update: Some(false),
        has_promoted_update: Some(false),
        enable_link_select: None,
        comm_optim_mode: Some(0),
        heartbeat_timeout: Some(30),
        log_level: Some("info".to_owned()),
        enable_spa: Some(false),
        spa_port: Some(0),
        optimal_channel: None,
        gateway_detect: None,
        preferred_gateway_name: Some("gw-primary".to_owned()),
        enable_verify_server_cert: Some(true),
        system_text_code: "utf-8".to_owned(),
    };
    client.send_json(&start.to_value().unwrap()).await.unwrap();
    let start_reply = client.recv_json(Duration::from_secs(2)).await.unwrap();
    assert_eq!(start_reply["subtype"], "connectStatus");
    assert_eq!(start_reply["statusCodeDes"], "connected");

    // 3. Status query
    client
        .send_json(&GetRequest::new("corp", GetType::State).to_value().unwrap())
        .await
        .unwrap();
    let status_reply = client.recv_json(Duration::from_secs(2)).await.unwrap();
    assert_eq!(status_reply["subtype"], "pushStatus");
    assert_eq!(status_reply["status"], "online");

    // 4. Stop
    client
        .send_json(&StopRequest::new("corp").to_value().unwrap())
        .await
        .unwrap();
    let stop_reply = client.recv_json(Duration::from_secs(2)).await.unwrap();
    assert_eq!(stop_reply["statusCodeDes"], "disconnected");

    // Ensure the background heartbeat task (200ms interval) emits at least one frame before Quit.
    tokio::time::sleep(Duration::from_millis(260)).await;

    // 5. Graceful Quit
    client.quit().await;

    server_task.await.unwrap();
    let _ = fs::remove_file(&port_file);
}
