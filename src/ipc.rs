use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::protocol::{read_frame, write_frame, IpcFrame, IpcMsgType, ProtocolError};

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("failed to read IPC port file '{path}': {source}")]
    PortFileRead {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid port '{raw}' in IPC port file '{path}'")]
    InvalidPort { path: String, raw: String },
    #[error("failed to connect to IPC server at {addr}: {source}")]
    Connect {
        addr: String,
        source: std::io::Error,
    },
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("IPC connection closed")]
    Closed,
    #[error("timed out waiting for IPC message after {0:?}")]
    Timeout(Duration),
}

pub fn read_port_file(port_file: &Path) -> Result<u16, IpcError> {
    let raw = fs::read_to_string(port_file).map_err(|source| IpcError::PortFileRead {
        path: port_file.display().to_string(),
        source,
    })?;
    let trimmed = raw.trim();
    let port: u16 = trimmed.parse().map_err(|_| IpcError::InvalidPort {
        path: port_file.display().to_string(),
        raw: trimmed.to_owned(),
    })?;
    if port == 0 {
        return Err(IpcError::InvalidPort {
            path: port_file.display().to_string(),
            raw: trimmed.to_owned(),
        });
    }
    Ok(port)
}

pub fn resolve_ipc_endpoint(
    host: &str,
    explicit_port: Option<u16>,
    port_file: &Path,
) -> Result<(String, u16), IpcError> {
    let port = match explicit_port {
        Some(p) if p > 0 => p,
        Some(_) => {
            return Err(IpcError::InvalidPort {
                path: "<cli/config>".to_owned(),
                raw: "0".to_owned(),
            });
        }
        None => read_port_file(port_file)?,
    };
    Ok((host.to_owned(), port))
}

#[derive(Debug, Clone)]
pub enum IpcEvent {
    Json(Value),
    Heartbeat,
    Ack,
    Quit,
    Closed,
}

pub struct IpcClient {
    endpoint: String,
    outbound_tx: mpsc::Sender<IpcFrame>,
    events_rx: mpsc::Receiver<IpcEvent>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl IpcClient {
    pub async fn connect(
        host: &str,
        explicit_port: Option<u16>,
        port_file: &Path,
        heartbeat_interval: Duration,
    ) -> Result<Self, IpcError> {
        let (resolved_host, port) = resolve_ipc_endpoint(host, explicit_port, port_file)?;
        let endpoint = format!("{resolved_host}:{port}");
        debug!(%endpoint, "connecting to Hillstone IPC server");

        let stream = TcpStream::connect(&endpoint)
            .await
            .map_err(|source| IpcError::Connect {
                addr: endpoint.clone(),
                source,
            })?;
        let _ = stream.set_nodelay(true);

        let (mut reader, mut writer) = stream.into_split();
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<IpcFrame>(64);
        let (events_tx, events_rx) = mpsc::channel::<IpcEvent>(128);
        let (shutdown_tx, shutdown_rx_writer) = watch::channel(false);
        let mut shutdown_rx_reader = shutdown_tx.subscribe();
        let mut shutdown_rx_hb = shutdown_tx.subscribe();

        let writer_task = tokio::spawn(async move {
            let mut shutdown_rx = shutdown_rx_writer;
            loop {
                tokio::select! {
                    biased;
                    maybe_frame = outbound_rx.recv() => {
                        match maybe_frame {
                            Some(frame) => {
                                trace!(msg_type = ?frame.msg_type, len = frame.payload.len(), "sending IPC frame");
                                if let Err(err) = write_frame(&mut writer, &frame).await {
                                    warn!(error = %err, "IPC write failed");
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        let events_tx_reader = events_tx.clone();
        let reader_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = read_frame(&mut reader) => {
                        match res {
                            Ok(frame) => {
                                trace!(msg_type = ?frame.msg_type, len = frame.payload.len(), "received IPC frame");
                                let event = match frame.msg_type {
                                    IpcMsgType::Heartbeat => IpcEvent::Heartbeat,
                                    IpcMsgType::Ack => IpcEvent::Ack,
                                    IpcMsgType::Quit => IpcEvent::Quit,
                                    IpcMsgType::Common => match frame.parse_json() {
                                        Ok(val) => IpcEvent::Json(val),
                                        Err(err) => {
                                            warn!(error = %err, "failed to parse incoming IPC JSON payload");
                                            continue;
                                        }
                                    },
                                };
                                let is_quit = matches!(event, IpcEvent::Quit);
                                if events_tx_reader.send(event).await.is_err() || is_quit {
                                    break;
                                }
                            }
                            Err(err) => {
                                debug!(error = %err, "IPC reader stopped");
                                let _ = events_tx_reader.send(IpcEvent::Closed).await;
                                break;
                            }
                        }
                    }
                    _ = shutdown_rx_reader.changed() => {
                        if *shutdown_rx_reader.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        let hb_tx = outbound_tx.clone();
        let heartbeat_task = tokio::spawn(async move {
            let interval_dur = heartbeat_interval.max(Duration::from_millis(100));
            let mut ticker = tokio::time::interval(interval_dur);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if hb_tx.send(IpcFrame::heartbeat()).await.is_err() {
                            break;
                        }
                    }
                    _ = shutdown_rx_hb.changed() => {
                        if *shutdown_rx_hb.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(Self {
            endpoint,
            outbound_tx,
            events_rx,
            shutdown_tx,
            tasks: vec![writer_task, reader_task, heartbeat_task],
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub async fn send_json(&self, value: &Value) -> Result<(), IpcError> {
        let frame = IpcFrame::common_json(value)?;
        self.outbound_tx
            .send(frame)
            .await
            .map_err(|_| IpcError::Closed)
    }

    pub async fn send_heartbeat(&self) -> Result<(), IpcError> {
        self.outbound_tx
            .send(IpcFrame::heartbeat())
            .await
            .map_err(|_| IpcError::Closed)
    }

    pub async fn recv_event(&mut self) -> Option<IpcEvent> {
        self.events_rx.recv().await
    }

    pub async fn recv_json(&mut self, timeout: Duration) -> Result<Value, IpcError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(IpcError::Timeout(timeout));
            }
            match tokio::time::timeout(remaining, self.events_rx.recv()).await {
                Ok(Some(IpcEvent::Json(val))) => return Ok(val),
                Ok(Some(IpcEvent::Heartbeat | IpcEvent::Ack)) => continue,
                Ok(Some(IpcEvent::Quit | IpcEvent::Closed)) | Ok(None) => {
                    return Err(IpcError::Closed);
                }
                Err(_) => return Err(IpcError::Timeout(timeout)),
            }
        }
    }

    pub async fn ping(&mut self, timeout: Duration) -> Result<Duration, IpcError> {
        let start = Instant::now();
        self.send_heartbeat().await?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(IpcError::Timeout(timeout));
            }
            match tokio::time::timeout(remaining, self.events_rx.recv()).await {
                Ok(Some(IpcEvent::Heartbeat | IpcEvent::Ack)) => return Ok(start.elapsed()),
                Ok(Some(IpcEvent::Json(_))) => continue,
                Ok(Some(IpcEvent::Quit | IpcEvent::Closed)) | Ok(None) => {
                    return Err(IpcError::Closed);
                }
                Err(_) => return Err(IpcError::Timeout(timeout)),
            }
        }
    }

    /// Gracefully sends a Quit frame and stops background tasks.
    pub async fn quit(mut self) {
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let _ = self.outbound_tx.send(IpcFrame::quit()).await;
        // Yield briefly so the writer task flushes Quit before shutdown signal.
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = done_tx.send(());
        });
        let _ = done_rx.await;
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

impl Drop for IpcClient {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}
