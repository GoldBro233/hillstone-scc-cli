use std::process::Stdio;
use std::time::Duration;

use hillstone_scc_cli::protocol::{read_frame, write_frame, IpcFrame, IpcMsgType};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::process::Command;

enum End {
    KeepOpen,
    Close,
    Terminate,
}

/// Runs `connect` against a mock service that reports `states` and then does
/// `end`; returns the exit code, stderr and whether a `stop` request arrived.
async fn run_connect(name: &str, states: &[&str], end: End) -> (Option<i32>, String, bool) {
    let home = std::env::temp_dir().join(format!("hsc-exit-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hillstone-scc-cli"));
    cmd.env_clear()
        .env("HOME", &home)
        .env("TEST_PW", "pw")
        .args(["--ipc-port", &port.to_string(), "connect"])
        .args(["--server", "vpn.example.com", "--port", "4433"])
        .args(["--username", "alice", "--password-env", "TEST_PW"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = cmd.spawn().unwrap();
    let pid = child.id().unwrap();

    let (stream, _) = listener.accept().await.unwrap();
    let (mut reader, mut writer) = stream.into_split();
    loop {
        let frame = read_frame(&mut reader).await.unwrap();
        if frame.msg_type == IpcMsgType::Common {
            assert_eq!(frame.parse_json().unwrap()["type"], "start");
            break;
        }
    }
    for state in states {
        let reply = json!({
            "subtype": "connectStatus", "profileName": "default",
            "statusCode": 1, "statusCodeDes": state,
        });
        write_frame(&mut writer, &IpcFrame::common_json(&reply).unwrap())
            .await
            .unwrap();
    }
    let mut writer = Some(writer);
    match end {
        End::KeepOpen => {}
        End::Close => {
            writer.take();
            // Dropping both halves closes the socket.
            drop(reader);
            let out = wait(child).await;
            let _ = std::fs::remove_dir_all(&home);
            return (out.0, out.1, false);
        }
        End::Terminate => {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let status = Command::new("kill").arg(pid.to_string()).status().await;
            assert!(status.unwrap().success());
        }
    }
    let served = tokio::spawn(async move {
        let mut stopped = false;
        while let Ok(frame) = read_frame(&mut reader).await {
            if frame.msg_type == IpcMsgType::Common {
                stopped |= frame.parse_json().unwrap()["type"] == "stop";
            }
        }
        stopped
    });
    let (code, stderr) = wait(child).await;
    drop(writer);
    let _ = std::fs::remove_dir_all(&home);
    (code, stderr, served.await.unwrap())
}

async fn wait(child: tokio::process::Child) -> (Option<i32>, String) {
    let out = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .expect("connect did not exit")
        .unwrap();
    (out.status.code(), String::from_utf8(out.stderr).unwrap())
}

#[tokio::test]
async fn offline_exits_with_failure_and_reason() {
    for (state, reason) in [
        ("SSL_CONNECT_CLOSE_UNEXPECTLY", "offline (SSL_CONNECT_CLOSE_UNEXPECTLY)"),
        ("GATEWAY_UNREACHABLE", "offline (GATEWAY_UNREACHABLE)"),
        ("VNIC_ERR_IP_SET_FAILED", "offline (VNIC_ERR_IP_SET_FAILED)"),
        // Ordinary progress is not a reason.
        ("KEY_EXCHANGE_DATA", "offline\n"),
    ] {
        let states = ["CONNECTING", state, "OFFLINE"];
        let (code, stderr, _) = run_connect(state, &states, End::KeepOpen).await;
        assert_eq!(code, Some(1), "{stderr}");
        assert!(stderr.contains(reason), "{stderr}");
    }
}

#[tokio::test]
async fn rejected_credentials_have_their_own_exit_code() {
    for state in ["ERR_AUTH_USER_OR_PASS", "ERR_AUTH_USER_ACCOUNT_LOCK", "ERR_PASSWORD_EXPIRED"] {
        let states = ["CONNECTING", state, "OFFLINE"];
        let (code, stderr, _) = run_connect(state, &states, End::KeepOpen).await;
        assert_eq!(code, Some(77), "{stderr}");
        assert!(stderr.contains(state), "{stderr}");
    }
}

#[tokio::test]
async fn reconnecting_session_stays_attached_until_terminated() {
    let states = [
        "CONNECTING", "ONLINE", "HEARTBEAT_TIMEOUT", "PREPARE_RECONNECTING", "RECONNECTING", "ONLINE",
    ];
    let (code, stderr, stopped) = run_connect("reconnect", &states, End::Terminate).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stopped, "no stop request sent");
}

#[tokio::test]
async fn closed_ipc_connection_is_a_failure() {
    let (code, stderr, _) = run_connect("closed", &["CONNECTING", "ONLINE"], End::Close).await;
    assert_eq!(code, Some(1), "{stderr}");
}
