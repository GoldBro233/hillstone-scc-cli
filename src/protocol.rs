use std::io;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const IPC_PREAMBLE: &[u8; 4] = b"deaf";
pub const IPC_HEADER_LEN: usize = 12;
pub const MAX_IPC_PAYLOAD_LEN: usize = 16 * 1024 * 1024;
pub const CLIENT_TYPE_SCVPN: &str = "scvpn";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum IpcMsgType {
    Heartbeat = 0,
    Quit = 1,
    Common = 2,
    Ack = 3,
}

impl TryFrom<u32> for IpcMsgType {
    type Error = ProtocolError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Heartbeat),
            1 => Ok(Self::Quit),
            2 => Ok(Self::Common),
            3 => Ok(Self::Ack),
            other => Err(ProtocolError::UnknownMsgType(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcFrame {
    pub msg_type: IpcMsgType,
    pub payload: Vec<u8>,
}

impl IpcFrame {
    pub fn heartbeat() -> Self {
        Self {
            msg_type: IpcMsgType::Heartbeat,
            payload: Vec::new(),
        }
    }

    pub fn quit() -> Self {
        Self {
            msg_type: IpcMsgType::Quit,
            payload: Vec::new(),
        }
    }

    pub fn ack() -> Self {
        Self {
            msg_type: IpcMsgType::Ack,
            payload: Vec::new(),
        }
    }

    pub fn common_json(value: &Value) -> Result<Self, ProtocolError> {
        let bytes = serde_json::to_vec(value)?;
        if bytes.len() > MAX_IPC_PAYLOAD_LEN {
            return Err(ProtocolError::PayloadTooLarge(bytes.len()));
        }
        Ok(Self {
            msg_type: IpcMsgType::Common,
            payload: bytes,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        if self.payload.len() > MAX_IPC_PAYLOAD_LEN {
            return Err(ProtocolError::PayloadTooLarge(self.payload.len()));
        }
        let len = u32::try_from(self.payload.len())
            .map_err(|_| ProtocolError::PayloadTooLarge(self.payload.len()))?;
        let mut buf = Vec::with_capacity(IPC_HEADER_LEN + self.payload.len());
        buf.extend_from_slice(IPC_PREAMBLE);
        buf.extend_from_slice(&(self.msg_type as u32).to_le_bytes());
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(&self.payload);
        Ok(buf)
    }

    pub fn parse_json(&self) -> Result<Value, ProtocolError> {
        Ok(serde_json::from_slice(&self.payload)?)
    }
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid IPC preamble: expected b\"deaf\", got {0:?}")]
    InvalidPreamble([u8; 4]),
    #[error("unknown IPC message type: {0}")]
    UnknownMsgType(u32),
    #[error("IPC payload too large: {0} bytes")]
    PayloadTooLarge(usize),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<IpcFrame, ProtocolError> {
    let mut header = [0u8; IPC_HEADER_LEN];
    reader.read_exact(&mut header).await?;

    let preamble: [u8; 4] = header[0..4].try_into().expect("slice len is 4");
    if &preamble != IPC_PREAMBLE {
        return Err(ProtocolError::InvalidPreamble(preamble));
    }

    let msg_type_raw = u32::from_le_bytes(header[4..8].try_into().expect("slice len is 4"));
    let msg_type = IpcMsgType::try_from(msg_type_raw)?;

    let payload_len = u32::from_le_bytes(header[8..12].try_into().expect("slice len is 4")) as usize;
    if payload_len > MAX_IPC_PAYLOAD_LEN {
        return Err(ProtocolError::PayloadTooLarge(payload_len));
    }

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload).await?;
    }

    Ok(IpcFrame { msg_type, payload })
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &IpcFrame,
) -> Result<(), ProtocolError> {
    let bytes = frame.encode()?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GetType {
    State,
    Statistics,
    Config,
    Update,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartRequest {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub client_type: String,
    pub sslvpn_only: bool,
    #[serde(rename = "UIAdmin")]
    pub ui_admin: bool,
    pub profile_name: String,
    pub reset_pwd_request: bool,
    pub need_query_auth_type: bool,
    #[serde(rename = "processID")]
    pub process_id: u32,
    pub desc: String,
    pub server: String,
    pub port: u16,
    pub user_data_path: String,
    pub user_config_path: String,
    pub server_resource_path: String,
    pub auth_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_server_display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_pin_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkcs12_cert_file_data: Option<String>,
    #[serde(rename = "isSupportCNG", skip_serializing_if = "Option::is_none")]
    pub is_support_cng: Option<bool>,
    #[serde(rename = "enableGMSSL", skip_serializing_if = "Option::is_none")]
    pub enable_gmssl: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_auto_reconnect: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_auto_update: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_promoted_update: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_link_select: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comm_optim_mode: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heartbeat_timeout: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
    #[serde(rename = "enableSPA", skip_serializing_if = "Option::is_none")]
    pub enable_spa: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spa_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optimal_channel: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_detect: Option<bool>,
    /// Upstream protocol spells this field `perferredGatewayName`.
    #[serde(rename = "perferredGatewayName", skip_serializing_if = "Option::is_none")]
    pub preferred_gateway_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_verify_server_cert: Option<bool>,
    pub system_text_code: String,
}

impl StartRequest {
    pub fn to_value(&self) -> Result<Value, ProtocolError> {
        Ok(serde_json::to_value(self)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StopRequest {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub client_type: String,
    pub profile_name: String,
}

impl StopRequest {
    pub fn new(profile_name: impl Into<String>) -> Self {
        Self {
            msg_type: "stop".to_owned(),
            client_type: CLIENT_TYPE_SCVPN.to_owned(),
            profile_name: profile_name.into(),
        }
    }

    pub fn to_value(&self) -> Result<Value, ProtocolError> {
        Ok(serde_json::to_value(self)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetRequest {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub client_type: String,
    pub profile_name: String,
    pub get_type: GetType,
}

impl GetRequest {
    pub fn new(profile_name: impl Into<String>, get_type: GetType) -> Self {
        Self {
            msg_type: "get".to_owned(),
            client_type: CLIENT_TYPE_SCVPN.to_owned(),
            profile_name: profile_name.into(),
            get_type,
        }
    }

    pub fn to_value(&self) -> Result<Value, ProtocolError> {
        Ok(serde_json::to_value(self)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryStatusRequest {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub subtype: String,
}

impl QueryStatusRequest {
    pub fn new() -> Self {
        Self {
            msg_type: "get".to_owned(),
            subtype: "queryStatus".to_owned(),
        }
    }

    pub fn to_value(&self) -> Result<Value, ProtocolError> {
        Ok(serde_json::to_value(self)?)
    }
}

impl Default for QueryStatusRequest {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetSubtype {
    SmsCode,
    TokenCode,
    EmailCode,
    RequestSmsCode,
    RequestEmailCode,
    AcceptServerCert,
    NewPassword,
    LogLevel,
    VnicMode,
    VnicMtu,
    HostcheckData,
    ZtnaRawData,
    ZtnaAppResource,
    CertSignData,
    VnicStatus,
    SystemStatus,
}

impl SetSubtype {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SmsCode => "smsCode",
            Self::TokenCode => "tokenCode",
            Self::EmailCode => "emailCode",
            Self::RequestSmsCode => "requestSmsCode",
            Self::RequestEmailCode => "requestEmailCode",
            Self::AcceptServerCert => "acceptServerCert",
            Self::NewPassword => "newPassword",
            Self::LogLevel => "loglevel",
            Self::VnicMode => "vnicMode",
            Self::VnicMtu => "vnicMtu",
            Self::HostcheckData => "hostcheckData",
            Self::ZtnaRawData => "ztnarawdata",
            Self::ZtnaAppResource => "ztnaappresource",
            Self::CertSignData => "certSignData",
            Self::VnicStatus => "vnicStatus",
            Self::SystemStatus => "systemStatus",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetRequest {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub client_type: String,
    pub profile_name: String,
    pub subtype: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_auth_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
}

impl SetRequest {
    pub fn base(profile_name: impl Into<String>, subtype: SetSubtype) -> Self {
        Self {
            msg_type: "set".to_owned(),
            client_type: CLIENT_TYPE_SCVPN.to_owned(),
            profile_name: profile_name.into(),
            subtype: subtype.as_str().to_owned(),
            second_auth_code: None,
            result: None,
            current_password: None,
            new_password: None,
            log_level: None,
        }
    }

    pub fn second_auth_code(
        profile_name: impl Into<String>,
        subtype: SetSubtype,
        code: impl Into<String>,
    ) -> Self {
        let mut req = Self::base(profile_name, subtype);
        req.second_auth_code = Some(code.into());
        req
    }

    pub fn accept_server_cert(profile_name: impl Into<String>, accept: bool) -> Self {
        let mut req = Self::base(profile_name, SetSubtype::AcceptServerCert);
        req.result = Some(accept);
        req
    }

    pub fn change_password(
        profile_name: impl Into<String>,
        current_password: impl Into<String>,
        new_password: impl Into<String>,
    ) -> Self {
        let mut req = Self::base(profile_name, SetSubtype::NewPassword);
        req.current_password = Some(current_password.into());
        req.new_password = Some(new_password.into());
        req
    }

    pub fn set_log_level(profile_name: impl Into<String>, level: impl Into<String>) -> Self {
        let mut req = Self::base(profile_name, SetSubtype::LogLevel);
        req.log_level = Some(level.into());
        req
    }

    pub fn to_value(&self) -> Result<Value, ProtocolError> {
        Ok(serde_json::to_value(self)?)
    }
}

#[derive(Debug, Clone)]
pub struct ServiceReply {
    pub msg_type: Option<String>,
    pub subtype: Option<String>,
    pub profile_name: Option<String>,
    pub status_code: Option<Value>,
    pub status_code_des: Option<String>,
    pub connect_status: Option<Value>,
    pub status: Option<Value>,
    pub disconnect_reason: Option<Value>,
    pub client_private_ip: Option<String>,
    pub vnic_name: Option<String>,
    pub route_list: Option<Vec<Value>>,
    pub dns_list: Option<Vec<Value>>,
    pub error_msg_english: Option<String>,
    pub error_msg_chinese: Option<String>,
    pub token_prompt_msg: Option<String>,
    pub raw: Value,
}

impl ServiceReply {
    pub fn from_value(raw: Value) -> Self {
        Self {
            msg_type: raw.get("type").and_then(Value::as_str).map(str::to_owned),
            subtype: raw
                .get("subtype")
                .and_then(Value::as_str)
                .map(str::to_owned),
            profile_name: raw
                .get("profileName")
                .and_then(Value::as_str)
                .map(str::to_owned),
            status_code: raw.get("statusCode").cloned(),
            status_code_des: raw
                .get("statusCodeDes")
                .and_then(Value::as_str)
                .map(str::to_owned),
            connect_status: raw.get("connectStatus").cloned(),
            status: raw.get("status").cloned(),
            disconnect_reason: raw.get("disconnectReason").cloned(),
            client_private_ip: raw
                .get("clientPrivateIP")
                .and_then(Value::as_str)
                .map(str::to_owned),
            vnic_name: raw
                .get("vnicName")
                .and_then(Value::as_str)
                .map(str::to_owned),
            route_list: raw.get("routeList").and_then(Value::as_array).cloned(),
            dns_list: raw.get("dnsList").and_then(Value::as_array).cloned(),
            error_msg_english: raw
                .get("errorMsgEnglish")
                .and_then(Value::as_str)
                .map(str::to_owned),
            error_msg_chinese: raw
                .get("errorMsgChinese")
                .and_then(Value::as_str)
                .map(str::to_owned),
            token_prompt_msg: raw
                .get("tokenPromptMsg")
                .and_then(Value::as_str)
                .map(str::to_owned),
            raw,
        }
    }

    /// Name of the connection state carried by a `connectStatus` reply, e.g. `ONLINE`.
    pub fn connect_state(&self) -> Option<&str> {
        match self.subtype.as_deref() {
            Some("connectStatus") => self.status_code_des.as_deref(),
            _ => None,
        }
    }

    pub fn format_human(&self) -> String {
        let subtype = self.subtype.as_deref().unwrap_or("-");
        let profile = self.profile_name.as_deref().unwrap_or("-");

        match subtype {
            "netconfig" => {
                let ip = self.client_private_ip.as_deref().unwrap_or("-");
                let vnic = self.vnic_name.as_deref().unwrap_or("-");
                let routes = self.route_list.as_ref().map(|r| r.len()).unwrap_or(0);
                let dns = self.dns_list.as_ref().map(|d| d.len()).unwrap_or(0);
                format!(
                    "[{profile}] netconfig: vnic={vnic} ip={ip} routes={routes} dns={dns}"
                )
            }
            "errmsgbyServer" => {
                let zh = self.error_msg_chinese.as_deref().unwrap_or("");
                let en = self.error_msg_english.as_deref().unwrap_or("");
                let detail = if !zh.is_empty() && !en.is_empty() {
                    format!("{zh} / {en}")
                } else if !zh.is_empty() {
                    zh.to_owned()
                } else {
                    en.to_owned()
                };
                format!("[{profile}] server error: {detail}")
            }
            _ => {
                let mut parts = vec![format!("[{profile}] {subtype}")];
                if let Some(cs) = &self.connect_status {
                    parts.push(format!("connectStatus={cs}"));
                }
                if let Some(st) = &self.status {
                    parts.push(format!("status={st}"));
                }
                if let Some(code) = &self.status_code {
                    parts.push(format!("code={code}"));
                }
                if let Some(des) = &self.status_code_des {
                    if !des.is_empty() {
                        parts.push(format!("desc={des}"));
                    }
                }
                if let Some(reason) = &self.disconnect_reason {
                    parts.push(format!("reason={reason}"));
                }
                if let Some(prompt) = &self.token_prompt_msg {
                    if !prompt.is_empty() {
                        parts.push(format!("prompt={prompt}"));
                    }
                }
                parts.join(" ")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn frame_encode_and_read_round_trip() {
        let val = serde_json::json!({"type": "stop", "clientType": "scvpn", "profileName": "work"});
        let frame = IpcFrame::common_json(&val).unwrap();
        let encoded = frame.encode().unwrap();

        assert_eq!(&encoded[0..4], b"deaf");
        assert_eq!(u32::from_le_bytes(encoded[4..8].try_into().unwrap()), 2);
        assert_eq!(
            u32::from_le_bytes(encoded[8..12].try_into().unwrap()) as usize,
            frame.payload.len()
        );

        let mut cursor = Cursor::new(encoded);
        let decoded = read_frame(&mut cursor).await.unwrap();
        assert_eq!(decoded, frame);
        assert_eq!(decoded.parse_json().unwrap(), val);
    }

    #[tokio::test]
    async fn invalid_preamble_rejected() {
        let bad = b"nope\x00\x00\x00\x00\x00\x00\x00\x00";
        let mut cursor = Cursor::new(&bad[..]);
        let err = read_frame(&mut cursor).await.unwrap_err();
        assert!(matches!(err, ProtocolError::InvalidPreamble(_)));
    }

    #[test]
    fn start_request_uses_upstream_spelling_and_types() {
        let req = StartRequest {
            msg_type: "start".to_owned(),
            client_type: CLIENT_TYPE_SCVPN.to_owned(),
            sslvpn_only: false,
            ui_admin: false,
            profile_name: "corp".to_owned(),
            reset_pwd_request: false,
            need_query_auth_type: false,
            process_id: 1234,
            desc: "Corp VPN".to_owned(),
            server: "vpn.example.com".to_owned(),
            port: 4433,
            user_data_path: "/var/lib/hillstone-scc-cli".to_owned(),
            user_config_path: "/etc/hillstone-scc-cli".to_owned(),
            server_resource_path: "/usr/share/hillstone-scc-cli/resources".to_owned(),
            auth_type: "pwd".to_owned(),
            auth_server_display_name: None,
            user: Some("alice".to_owned()),
            encrypted_password: Some("abc".to_owned()),
            encrypted_pin_code: None,
            cert_type: None,
            cert_path: None,
            cert_name: None,
            cert_alias: None,
            pkcs12_cert_file_data: None,
            is_support_cng: None,
            enable_gmssl: Some(false),
            enable_auto_reconnect: Some(true),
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
            preferred_gateway_name: Some("gw-1".to_owned()),
            enable_verify_server_cert: Some(true),
            system_text_code: "utf-8".to_owned(),
        };

        let val = req.to_value().unwrap();
        assert_eq!(val["type"], "start");
        assert_eq!(val["clientType"], "scvpn");
        assert_eq!(val["port"], 4433);
        assert_eq!(val["processID"], 1234);
        assert_eq!(val["UIAdmin"], false);
        assert_eq!(val["perferredGatewayName"], "gw-1");
        assert!(val.get("preferredGatewayName").is_none());
        assert_eq!(val["authType"], "pwd");
        assert_eq!(val["systemTextCode"], "utf-8");
    }

    #[test]
    fn set_and_get_requests_serialize_correctly() {
        let stop = StopRequest::new("corp").to_value().unwrap();
        assert_eq!(
            stop,
            serde_json::json!({"type": "stop", "clientType": "scvpn", "profileName": "corp"})
        );

        let get = GetRequest::new("corp", GetType::Statistics)
            .to_value()
            .unwrap();
        assert_eq!(
            get,
            serde_json::json!({"type": "get", "clientType": "scvpn", "profileName": "corp", "getType": "statistics"})
        );

        let qs = QueryStatusRequest::new().to_value().unwrap();
        assert_eq!(qs, serde_json::json!({"type": "get", "subtype": "queryStatus"}));

        let sms = SetRequest::second_auth_code("corp", SetSubtype::SmsCode, "123456")
            .to_value()
            .unwrap();
        assert_eq!(sms["subtype"], "smsCode");
        assert_eq!(sms["secondAuthCode"], "123456");

        let cert = SetRequest::accept_server_cert("corp", true)
            .to_value()
            .unwrap();
        assert_eq!(cert["subtype"], "acceptServerCert");
        assert_eq!(cert["result"], true);
    }
}
