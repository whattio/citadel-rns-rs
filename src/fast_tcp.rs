//! High-throughput Reticulum HDLC-over-TCP interfaces (`FastTcpClient` / `FastTcpServer`)
//! with optional Lock 1 **IFAC (Interface Access Code)** dark-network packet masking.
//!
//! - When `ifac_key` is `None`: 100% wire-compatible with standard Reticulum HDLC-over-TCP (`0x7E`/`0x7D`/`0x20`).
//! - When `ifac_key` is `Some`: every frame is authenticated (`HMAC-SHA256`) and XOR-masked with a
//!   per-packet keystream; unauthenticated scanners/peers are silently dropped before `Packet::deserialize`.

use crate::security::IfacKey;
use reticulum::buffer::{InputBuffer, OutputBuffer};
use reticulum::iface::hdlc::Hdlc;
use reticulum::iface::{Interface, InterfaceContext, InterfaceManager, RxMessage};
use reticulum::packet::Packet;
use reticulum::serde::Serialize;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

const HDLC_FLAG: u8 = 0x7e;
const HDLC_ESC: u8 = 0x7d;
const HDLC_MASK: u8 = 0x20;
const MAX_FRAME_LEN: usize = 4096;

pub struct FastTcpClient {
    addr: String,
    stream: Option<TcpStream>,
    ifac: Option<Arc<IfacKey>>,
}

impl FastTcpClient {
    pub fn new<T: Into<String>>(addr: T) -> Self {
        Self {
            addr: addr.into(),
            stream: None,
            ifac: None,
        }
    }

    pub fn new_with_ifac<T: Into<String>>(addr: T, ifac: Option<Arc<IfacKey>>) -> Self {
        Self {
            addr: addr.into(),
            stream: None,
            ifac,
        }
    }

    pub fn new_from_stream<T: Into<String>>(addr: T, stream: TcpStream) -> Self {
        Self {
            addr: addr.into(),
            stream: Some(stream),
            ifac: None,
        }
    }

    pub fn new_from_stream_with_ifac<T: Into<String>>(
        addr: T,
        stream: TcpStream,
        ifac: Option<Arc<IfacKey>>,
    ) -> Self {
        Self {
            addr: addr.into(),
            stream: Some(stream),
            ifac,
        }
    }

    pub async fn spawn(context: InterfaceContext<Self>) {
        let iface_stop = context.channel.stop.clone();
        let (addr, ifac) = {
            let guard = context.inner.lock().unwrap();
            (guard.addr.clone(), guard.ifac.clone())
        };
        let iface_address = context.channel.address;
        let mut initial_stream = { context.inner.lock().unwrap().stream.take() };

        let (rx_channel, mut tx_channel) = context.channel.split();

        // Decouple Reticulum-rs's `InterfaceManager` from slow/stalled/offline TCP sockets.
        // `drain_task` ALWAYS drains `tx_channel` immediately (never awaiting TCP I/O):
        //  - When connected, forwards via non-blocking `try_send` into a 256-frame per-peer queue.
        //  - If that queue saturates, trips `stall_notify` so the stalled peer is dropped immediately
        //    without ever back-pressuring `InterfaceManager` or freezing other healthy peers.
        //  - When disconnected/reconnecting, discards stale frames immediately.
        type WireTarget = (tokio::sync::mpsc::Sender<Packet>, Arc<tokio::sync::Notify>);
        let active_wire_tx: Arc<std::sync::Mutex<Option<WireTarget>>> =
            Arc::new(std::sync::Mutex::new(None));
        let drain_stop = context.cancel.child_token();
        let drain_task = {
            let drain_stop = drain_stop.clone();
            let active_wire_tx = Arc::clone(&active_wire_tx);
            let peer_label = addr.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = drain_stop.cancelled() => break,
                        res = tx_channel.recv() => {
                            let Some(message) = res else { break; };
                            let maybe_target = { active_wire_tx.lock().unwrap().clone() };
                            if let Some((wtx, stall_notify)) = maybe_target {
                                match wtx.try_send(message.packet) {
                                    Ok(()) => {}
                                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                        warn!(addr = %peer_label, "fast_tcp: TX queue saturated (256 frames) — dropping stalled peer");
                                        *active_wire_tx.lock().unwrap() = None;
                                        stall_notify.notify_one();
                                    }
                                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                        *active_wire_tx.lock().unwrap() = None;
                                    }
                                }
                            }
                        }
                    }
                }
            })
        };

        let mut keep_reconnecting = true;
        'outer: loop {
            if !keep_reconnecting || context.cancel.is_cancelled() {
                break;
            }

            let stream_res = match initial_stream.take() {
                Some(s) => {
                    keep_reconnecting = false;
                    Ok(s)
                }
                None => {
                    let connect_fut = tokio::time::timeout(
                        std::time::Duration::from_secs(8),
                        TcpStream::connect(addr.clone()),
                    );
                    tokio::select! {
                        biased;
                        _ = context.cancel.cancelled() => break,
                        res = connect_fut => match res {
                            Ok(r) => r,
                            Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out")),
                        },
                    }
                }
            };

            let stream = match stream_res {
                Ok(s) => s,
                Err(_) => {
                    info!(addr = %addr, "fast_tcp: couldn't connect, retrying in 2s");
                    tokio::select! {
                        biased;
                        _ = context.cancel.cancelled() => break 'outer,
                        _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
                    }
                    continue;
                }
            };

            let _ = stream.set_nodelay(true);
            info!(
                addr = %addr,
                ifac = ifac.as_ref().map(|k| k.fingerprint()).unwrap_or("off"),
                "fast_tcp: connected (TCP_NODELAY + O(1) HDLC)"
            );

            let cancel = context.cancel.clone();
            let stop = cancel.child_token();
            let (mut read_stream, mut write_stream) = stream.into_split();

            let (wire_tx, mut wire_rx) = tokio::sync::mpsc::channel::<Packet>(256);
            let stall_notify = Arc::new(tokio::sync::Notify::new());
            *active_wire_tx.lock().unwrap() = Some((wire_tx, Arc::clone(&stall_notify)));

            let mut rx_task = {
                let stop = stop.clone();
                let rx_channel = rx_channel.clone();
                let ifac_rx = ifac.clone();
                let peer_label = addr.clone();
                tokio::spawn(async move {
                    let mut tcp_buf = [0u8; 16384];
                    let mut frame_buf = Vec::with_capacity(1024);
                    let mut in_frame = false;
                    let mut escape = false;
                    let mut ifac_bad_frames: u32 = 0;

                    'rx_loop: loop {
                        tokio::select! {
                            biased;
                            _ = stop.cancelled() => break 'rx_loop,
                            res = read_stream.read(&mut tcp_buf) => {
                                match res {
                                    Ok(0) => {
                                        warn!(addr = %peer_label, "fast_tcp: connection closed");
                                        stop.cancel();
                                        break 'rx_loop;
                                    }
                                    Ok(n) => {
                                        for &b in &tcp_buf[..n] {
                                            if b == HDLC_FLAG {
                                                if in_frame && !frame_buf.is_empty() {
                                                    let decoded_opt = match &ifac_rx {
                                                        Some(key) => {
                                                            match key.open_frame(&frame_buf) {
                                                                Some(plain) => Some(plain),
                                                                None => {
                                                                    ifac_bad_frames = ifac_bad_frames.saturating_add(1);
                                                                    if ifac_bad_frames == 1 || ifac_bad_frames % 25 == 0 {
                                                                        warn!(peer = %peer_label, dropped = ifac_bad_frames, "[CITADEL-IFAC-DROP] Rejected unauthenticated frame");
                                                                    }
                                                                    None
                                                                }
                                                            }
                                                        }
                                                        None => Some(frame_buf.clone()),
                                                    };
                                                    if let Some(plain_buf) = decoded_opt {
                                                        if let Ok(packet) = Packet::deserialize(&mut InputBuffer::new(&plain_buf)) {
                                                            tokio::select! {
                                                                biased;
                                                                _ = stop.cancelled() => break 'rx_loop,
                                                                _ = rx_channel.send(RxMessage { address: iface_address, packet }) => {}
                                                            }
                                                        }
                                                    }
                                                    frame_buf.clear();
                                                    escape = false;
                                                } else {
                                                    in_frame = true;
                                                    escape = false;
                                                    frame_buf.clear();
                                                }
                                            } else if in_frame {
                                                if escape {
                                                    escape = false;
                                                    if frame_buf.len() < MAX_FRAME_LEN {
                                                        frame_buf.push(b ^ HDLC_MASK);
                                                    }
                                                } else if b == HDLC_ESC {
                                                    escape = true;
                                                } else if frame_buf.len() < MAX_FRAME_LEN {
                                                    frame_buf.push(b);
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        warn!(addr = %peer_label, "fast_tcp: read error: {e}");
                                        stop.cancel();
                                        break 'rx_loop;
                                    }
                                }
                            }
                        }
                    }
                })
            };

            let mut tx_task = {
                let stop = stop.clone();
                let ifac_tx = ifac.clone();
                let peer_label = addr.clone();
                let stall_notify = Arc::clone(&stall_notify);
                tokio::spawn(async move {
                    const BUF_SZ: usize = core::mem::size_of::<Packet>() * 2 + 64;
                    let mut tx_buf = [0u8; BUF_SZ];
                    let mut hdlc_buf = [0u8; BUF_SZ * 2];

                    loop {
                        tokio::select! {
                            biased;
                            _ = stop.cancelled() => break,
                            _ = stall_notify.notified() => {
                                stop.cancel();
                                break;
                            }
                            maybe_packet = wire_rx.recv() => {
                                let Some(packet) = maybe_packet else {
                                    stop.cancel();
                                    break;
                                };
                                let mut out = OutputBuffer::new(&mut tx_buf);
                                if packet.serialize(&mut out).is_ok() {
                                    let wire_slice_owned;
                                    let frame_payload: &[u8] = match &ifac_tx {
                                        Some(key) => {
                                            wire_slice_owned = key.seal_frame(out.as_slice());
                                            &wire_slice_owned
                                        }
                                        None => out.as_slice(),
                                    };
                                    let mut hdlc_out = OutputBuffer::new(&mut hdlc_buf);
                                    if Hdlc::encode(frame_payload, &mut hdlc_out).is_ok() {
                                        let write_res = tokio::time::timeout(
                                            std::time::Duration::from_secs(3),
                                            write_stream.write_all(hdlc_out.as_slice()),
                                        )
                                        .await;
                                        match write_res {
                                            Ok(Ok(())) => {}
                                            _ => {
                                                warn!(addr = %peer_label, "fast_tcp: write timeout or error — dropping stalled peer");
                                                stop.cancel();
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                })
            };

            // As soon as EITHER half exits (timeout, EOF, or saturation), detach the wire queue,
            // cancel the peer token, and ensure the other half cannot hang closing the socket.
            tokio::select! {
                _ = &mut tx_task => {
                    *active_wire_tx.lock().unwrap() = None;
                    stop.cancel();
                    if tokio::time::timeout(std::time::Duration::from_millis(200), &mut rx_task).await.is_err() {
                        rx_task.abort();
                    }
                }
                _ = &mut rx_task => {
                    *active_wire_tx.lock().unwrap() = None;
                    stop.cancel();
                    if tokio::time::timeout(std::time::Duration::from_millis(200), &mut tx_task).await.is_err() {
                        tx_task.abort();
                    }
                }
            }
            info!(addr = %addr, "fast_tcp: disconnected");
        }

        *active_wire_tx.lock().unwrap() = None;
        drain_stop.cancel();
        let _ = drain_task.await;
        iface_stop.cancel();
    }
}

impl Interface for FastTcpClient {
    fn mtu() -> usize {
        2048
    }
}

pub struct FastTcpServer {
    addr: String,
    iface_manager: Arc<tokio::sync::Mutex<InterfaceManager>>,
    ifac: Option<Arc<IfacKey>>,
}

impl FastTcpServer {
    pub fn new<T: Into<String>>(
        addr: T,
        iface_manager: Arc<tokio::sync::Mutex<InterfaceManager>>,
    ) -> Self {
        Self {
            addr: addr.into(),
            iface_manager,
            ifac: None,
        }
    }

    pub fn new_with_ifac<T: Into<String>>(
        addr: T,
        iface_manager: Arc<tokio::sync::Mutex<InterfaceManager>>,
        ifac: Option<Arc<IfacKey>>,
    ) -> Self {
        Self {
            addr: addr.into(),
            iface_manager,
            ifac,
        }
    }

    pub async fn spawn(context: InterfaceContext<Self>) {
        let (addr, iface_manager, ifac) = {
            let guard = context.inner.lock().unwrap();
            (
                guard.addr.clone(),
                guard.iface_manager.clone(),
                guard.ifac.clone(),
            )
        };
        let (_, mut tx_channel) = context.channel.split();
        let cancel = context.cancel.clone();

        let drain_task = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = tx_channel.recv() => {
                            if res.is_none() { break; }
                        }
                    }
                }
            })
        };

        loop {
            if cancel.is_cancelled() {
                break;
            }
            let listener = match TcpListener::bind(addr.clone()).await {
                Ok(l) => l,
                Err(e) => {
                    warn!(addr = %addr, "fast_tcp_server: bind failed ({e}), retrying in 5s");
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    continue;
                }
            };
            info!(
                addr = %addr,
                ifac = ifac.as_ref().map(|k| k.fingerprint()).unwrap_or("off"),
                "fast_tcp_server: listening (TCP_NODELAY + O(1) HDLC)"
            );

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = listener.accept() => {
                        if let Ok((stream, peer)) = res {
                            let _ = stream.set_nodelay(true);
                            info!(peer = %peer, addr = %addr, "fast_tcp_server: accepted peer");
                            let mgr_arc = iface_manager.clone();
                            let ifac_clone = ifac.clone();
                            tokio::spawn(async move {
                                let mut mgr = mgr_arc.lock().await;
                                mgr.spawn(
                                    FastTcpClient::new_from_stream_with_ifac(peer.to_string(), stream, ifac_clone),
                                    FastTcpClient::spawn,
                                );
                            });
                        }
                    }
                }
            }
        }

        let _ = drain_task.await;
    }
}

impl Interface for FastTcpServer {
    fn mtu() -> usize {
        2048
    }
}
