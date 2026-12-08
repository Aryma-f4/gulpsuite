//! Minimal Chrome DevTools Protocol client over the repo's own WebSocket codec (`crate::ws`).
//!
//! Handles the client side of the upgrade handshake, masked client frames, message reassembly
//! across continuation frames, ping/pong, and request/reply matching by id.

use crate::ws::{self, opcode, Frame};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc, oneshot, watch};

const CALL_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSED: &str = "DevTools connection closed";

/// A protocol event (a message with no `id`).
#[derive(Clone, Debug)]
pub struct CdpEvent {
    pub method: String,
    pub params: Value,
    pub session_id: Option<String>,
}

type Pending = HashMap<u64, oneshot::Sender<Result<Value, String>>>;

struct Inner {
    next_id: AtomicU64,
    pending: Mutex<Pending>,
    closed: AtomicBool,
    out: mpsc::UnboundedSender<Vec<u8>>,
    /// Dropped on shutdown so event receivers see `RecvError::Closed`.
    events: Mutex<Option<broadcast::Sender<CdpEvent>>>,
    closed_tx: watch::Sender<bool>,
}

impl Inner {
    /// Marks the connection closed and fails every pending call.
    fn shut_down(&self) {
        let drained: Vec<_> = {
            let mut pending = self.pending.lock().unwrap();
            self.closed.store(true, Ordering::SeqCst);
            pending.drain().collect()
        };
        self.events.lock().unwrap().take();
        self.closed_tx.send_replace(true);
        for (_, sender) in drained {
            let _ = sender.send(Err(CLOSED.to_string()));
        }
    }
}

/// A DevTools connection.
pub struct Cdp {
    inner: Arc<Inner>,
    reader: tokio::task::JoinHandle<()>,
    _writer: tokio::task::JoinHandle<()>,
}

/// Sends commands on a [`Cdp`] connection from a spawned task. Cheap to clone, and it does not
/// keep the connection alive: once the `Cdp` is dropped, calls fail with "DevTools connection
/// closed".
#[derive(Clone)]
pub struct CdpHandle {
    inner: std::sync::Weak<Inner>,
}

impl CdpHandle {
    /// As [`Cdp::call`].
    pub async fn call(
        &self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let inner = self.inner.upgrade().ok_or_else(|| CLOSED.to_string())?;
        call_on(&inner, session_id, method, params).await
    }
}

/// Removes a pending call when its future is dropped before a reply arrives.
struct PendingGuard<'a> {
    inner: &'a Inner,
    id: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.inner.pending.lock().unwrap().remove(&self.id);
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    if SystemRandom::new().fill(&mut out).is_err() {
        // Loopback masking need not be strong, but must vary: fall back to time + a counter.
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mut seed = nanos ^ COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
        for byte in out.iter_mut() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *byte = (seed >> 24) as u8;
        }
    }
    out
}

fn encode_client(frame: &Frame) -> Vec<u8> {
    ws::encode(frame, Some(random_bytes::<4>()))
}

fn parse_ws_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("ws://")
        .ok_or_else(|| format!("unsupported DevTools URL: {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6
            .split_once(']')
            .ok_or_else(|| format!("bad host in {url}"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| format!("bad port in {url}"))?,
            None => 80,
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (
                h,
                p.parse::<u16>().map_err(|_| format!("bad port in {url}"))?,
            ),
            None => (authority, 80),
        }
    };
    if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
        return Err(format!("DevTools endpoint must be loopback, got {host:?}"));
    }
    Ok((host.to_string(), port, path.to_string()))
}

impl Cdp {
    /// Connects to `ws://host:port/devtools/...` and completes the WebSocket handshake.
    pub async fn connect(ws_url: &str) -> Result<Cdp, String> {
        tokio::time::timeout(CONNECT_TIMEOUT, Self::connect_inner(ws_url))
            .await
            .map_err(|_| "DevTools connect timed out".to_string())?
    }

    async fn connect_inner(ws_url: &str) -> Result<Cdp, String> {
        let (host, port, path) = parse_ws_url(ws_url)?;
        let mut stream = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| format!("DevTools connect failed: {e}"))?;
        let _ = stream.set_nodelay(true);

        let key = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(random_bytes::<16>())
        };
        let host_header = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| format!("DevTools handshake failed: {e}"))?;

        // Read the response head; anything after it already belongs to the frame stream.
        let mut buffer: Vec<u8> = Vec::new();
        let head_end = loop {
            if let Some(i) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            if buffer.len() > 16 * 1024 {
                return Err("DevTools handshake response too large".into());
            }
            let mut chunk = [0u8; 4096];
            let n = tokio::time::timeout(CALL_TIMEOUT, stream.read(&mut chunk))
                .await
                .map_err(|_| "DevTools handshake timed out".to_string())?
                .map_err(|e| format!("DevTools handshake failed: {e}"))?;
            if n == 0 {
                return Err("DevTools handshake failed: connection closed".into());
            }
            buffer.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buffer[..head_end]).to_string();
        if head.lines().next().unwrap_or("").split_whitespace().nth(1) != Some("101") {
            return Err(format!(
                "DevTools handshake refused: {}",
                head.lines().next().unwrap_or("")
            ));
        }
        let parsed = ws::handshake(&head);
        if !parsed.upgrade || parsed.accept.as_deref() != Some(ws::accept_for(&key).as_str()) {
            return Err("DevTools handshake failed: bad Sec-WebSocket-Accept".into());
        }
        buffer.drain(..head_end);

        let (read_half, mut write_half) = stream.into_split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (events, _) = broadcast::channel(4096);
        let inner = Arc::new(Inner {
            next_id: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            out: out_tx,
            events: Mutex::new(Some(events)),
            closed_tx: watch::channel(false).0,
        });

        // Writer task.
        // It holds only a `Weak` so it cannot keep the connection state alive, and it also ends
        // when the connection is marked closed (queued frames are flushed first).
        let writer_inner = Arc::downgrade(&inner);
        let mut closed_rx = inner.closed_tx.subscribe();
        let writer = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    next = out_rx.recv() => {
                        let Some(bytes) = next else { break };
                        if write_half.write_all(&bytes).await.is_err() {
                            break;
                        }
                    }
                    _ = async { let _ = closed_rx.wait_for(|closed| *closed).await.is_ok(); } => break,
                }
            }
            let _ = write_half.shutdown().await;
            if let Some(inner) = writer_inner.upgrade() {
                inner.shut_down();
            }
        });

        // Reader task.
        let reader_inner = inner.clone();
        let reader = tokio::spawn(async move {
            read_loop(read_half, buffer, &reader_inner).await;
            reader_inner.shut_down();
        });

        Ok(Cdp {
            inner,
            reader,
            _writer: writer,
        })
    }

    /// Sends a command and waits (up to 30 s) for its reply.
    pub async fn call(
        &self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        call_on(&self.inner, session_id, method, params).await
    }

    /// A handle for sending commands from a spawned task; see [`CdpHandle`].
    pub fn handle(&self) -> CdpHandle {
        CdpHandle {
            inner: Arc::downgrade(&self.inner),
        }
    }

    /// Subscribes to protocol events.
    ///
    /// `RecvError::Lagged` means events were dropped because the receiver fell behind; consumers
    /// must resync (for example a settle loop resets its in-flight count). `RecvError::Closed`
    /// is returned once the connection has closed.
    pub fn events(&self) -> broadcast::Receiver<CdpEvent> {
        match self.inner.events.lock().unwrap().as_ref() {
            Some(sender) => sender.subscribe(),
            None => broadcast::channel(1).1,
        }
    }

    /// Resolves once the connection is closed; usable in `select!`.
    pub async fn closed(&self) {
        let mut rx = self.inner.closed_tx.subscribe();
        let _ = rx.wait_for(|closed| *closed).await.is_ok();
    }

    #[cfg(test)]
    fn tasks_finished(&self) -> bool {
        self.reader.is_finished() && self._writer.is_finished()
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }
}

impl Drop for Cdp {
    fn drop(&mut self) {
        self.reader.abort();
        let _ = self
            .inner
            .out
            .send(encode_client(&Frame::close(Some(1000), "")));
        // The writer flushes the queued close frame, then sees the closed flag and ends.
        self.inner.shut_down();
    }
}

/// Sends a command on the connection and waits (up to 30 s) for its reply.
async fn call_on(
    inner: &Inner,
    session_id: Option<&str>,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let id = inner.next_id.fetch_add(1, Ordering::SeqCst);
    let (tx, rx) = oneshot::channel();
    {
        let mut pending = inner.pending.lock().unwrap();
        if inner.closed.load(Ordering::SeqCst) {
            return Err(CLOSED.to_string());
        }
        pending.insert(id, tx);
    }
    let _guard = PendingGuard { inner, id };
    let mut message = json!({ "id": id, "method": method, "params": params });
    if let Some(session) = session_id {
        message["sessionId"] = json!(session);
    }
    let frame = Frame::text(&message.to_string());
    if inner.out.send(encode_client(&frame)).is_err() {
        return Err(CLOSED.to_string());
    }
    match tokio::time::timeout(CALL_TIMEOUT, rx).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(CLOSED.to_string()),
        Err(_) => Err(format!("DevTools call {method} timed out")),
    }
}

async fn read_loop(
    mut read: tokio::net::tcp::OwnedReadHalf,
    mut buffer: Vec<u8>,
    inner: &Arc<Inner>,
) {
    let mut message: Option<(u8, Vec<u8>)> = None;
    loop {
        match ws::decode(&buffer) {
            Err(_) => return,
            Ok((frames, used)) => {
                buffer.drain(..used);
                for frame in frames {
                    match frame.opcode {
                        opcode::PING => {
                            let _ = inner
                                .out
                                .send(encode_client(&Frame::new(opcode::PONG, frame.payload)));
                        }
                        opcode::PONG => {}
                        opcode::CLOSE => return,
                        opcode::TEXT | opcode::BINARY => {
                            if message.is_some() {
                                return;
                            }
                            if frame.fin {
                                dispatch(inner, &frame.payload);
                            } else {
                                message = Some((frame.opcode, frame.payload));
                            }
                        }
                        opcode::CONTINUATION => {
                            let Some((op, mut data)) = message.take() else {
                                return;
                            };
                            if data.len() + frame.payload.len() > ws::MAX_MESSAGE {
                                return;
                            }
                            data.extend_from_slice(&frame.payload);
                            if frame.fin {
                                dispatch(inner, &data);
                            } else {
                                message = Some((op, data));
                            }
                        }
                        _ => return,
                    }
                }
            }
        }
        let mut chunk = [0u8; 16 * 1024];
        match read.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    }
}

fn dispatch(inner: &Inner, payload: &[u8]) {
    let Ok(value) = serde_json::from_slice::<Value>(payload) else {
        return;
    };
    if let Some(id) = value.get("id").and_then(Value::as_u64) {
        let sender = inner.pending.lock().unwrap().remove(&id);
        if let Some(sender) = sender {
            let result = match value.get("error") {
                Some(error) => Err(error
                    .get("message")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| error.to_string())),
                None => Ok(value.get("result").cloned().unwrap_or(Value::Null)),
            };
            let _ = sender.send(result);
        }
    } else if let Some(method) = value.get("method").and_then(Value::as_str) {
        let Some(events) = inner.events.lock().unwrap().clone() else {
            return;
        };
        let _ = events.send(CdpEvent {
            method: method.to_string(),
            params: value.get("params").cloned().unwrap_or(Value::Null),
            session_id: value
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_string),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// A fake DevTools server: accepts one connection, completes the handshake, and hands back
    /// the raw stream plus a leftover buffer.
    async fn fake_server() -> (String, tokio::task::JoinHandle<(TcpStream, Vec<u8>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "ws://127.0.0.1:{}/devtools/browser/test",
            listener.local_addr().unwrap().port()
        );
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let end = loop {
                let mut chunk = [0u8; 2048];
                let n = stream.read(&mut chunk).await.unwrap();
                buf.extend_from_slice(&chunk[..n]);
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
            };
            let head = String::from_utf8_lossy(&buf[..end]).to_string();
            let key = ws::handshake(&head).key.expect("client sent a key");
            let reply = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                ws::accept_for(&key)
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
            buf.drain(..end);
            (stream, buf)
        });
        (url, handle)
    }

    /// Reads whole client frames until `count` text requests were parsed.
    async fn read_requests(stream: &mut TcpStream, buf: &mut Vec<u8>, count: usize) -> Vec<Value> {
        let mut out = Vec::new();
        while out.len() < count {
            let (frames, used) = ws::decode(buf).unwrap();
            buf.drain(..used);
            for f in frames {
                assert!(f.masked, "client frames must be masked");
                if f.opcode == opcode::TEXT {
                    out.push(serde_json::from_slice(&f.payload).unwrap());
                }
            }
            if out.len() < count {
                let mut chunk = [0u8; 4096];
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&chunk[..n]);
            }
        }
        out
    }

    async fn send(stream: &mut TcpStream, value: Value) {
        stream
            .write_all(&ws::encode(&Frame::text(&value.to_string()), None))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn call_matches_reply_by_id() {
        let (url, server) = fake_server().await;
        let cdp = Arc::new(Cdp::connect(&url).await.unwrap());
        let (mut stream, mut buf) = server.await.unwrap();
        let a = {
            let c = cdp.clone();
            tokio::spawn(async move { c.call(None, "A.one", json!({})).await })
        };
        let b = {
            let c = cdp.clone();
            tokio::spawn(async move { c.call(Some("S1"), "B.two", json!({"x": 1})).await })
        };
        let reqs = read_requests(&mut stream, &mut buf, 2).await;
        for r in reqs.iter().rev() {
            let m = r["method"].as_str().unwrap();
            send(&mut stream, json!({"id": r["id"], "result": {"echo": m}})).await;
        }
        assert_eq!(a.await.unwrap().unwrap()["echo"], "A.one");
        assert_eq!(b.await.unwrap().unwrap()["echo"], "B.two");
        let ids: Vec<u64> = reqs.iter().map(|r| r["id"].as_u64().unwrap()).collect();
        assert_ne!(ids[0], ids[1]);
        let two = reqs.iter().find(|r| r["method"] == "B.two").unwrap();
        assert_eq!(two["sessionId"], "S1");
    }

    #[tokio::test]
    async fn error_reply_is_err() {
        let (url, server) = fake_server().await;
        let cdp = Cdp::connect(&url).await.unwrap();
        let (mut stream, mut buf) = server.await.unwrap();
        let call = tokio::spawn(async move { cdp.call(None, "Bad.method", json!({})).await });
        let reqs = read_requests(&mut stream, &mut buf, 1).await;
        send(&mut stream, json!({"id": reqs[0]["id"], "error": {"code": -32601, "message": "'Bad.method' wasn't found"}})).await;
        assert_eq!(
            call.await.unwrap().unwrap_err(),
            "'Bad.method' wasn't found"
        );
    }

    #[tokio::test]
    async fn events_are_broadcast_with_session_id() {
        let (url, server) = fake_server().await;
        let cdp = Cdp::connect(&url).await.unwrap();
        let mut events = cdp.events();
        let (mut stream, _buf) = server.await.unwrap();
        send(&mut stream, json!({"method": "Page.loadEventFired", "params": {"timestamp": 1.5}, "sessionId": "SESS"})).await;
        // A ping must be answered, and a fragmented large message must reassemble.
        stream
            .write_all(&ws::encode(&Frame::new(opcode::PING, b"hi".to_vec()), None))
            .await
            .unwrap();
        let big = "x".repeat(200_000);
        let text = json!({"method": "Big.event", "params": {"data": big}}).to_string();
        let (first, rest) = text.as_bytes().split_at(70_000);
        let (mid, last) = rest.split_at(70_000);
        for f in [
            Frame::fragment(opcode::TEXT, first.to_vec()),
            Frame::continuation(mid.to_vec()),
            Frame {
                fin: true,
                opcode: opcode::CONTINUATION,
                masked: false,
                payload: last.to_vec(),
            },
        ] {
            stream.write_all(&ws::encode(&f, None)).await.unwrap();
        }
        let ev = events.recv().await.unwrap();
        assert_eq!(ev.method, "Page.loadEventFired");
        assert_eq!(ev.session_id.as_deref(), Some("SESS"));
        assert_eq!(ev.params["timestamp"], 1.5);
        let ev = events.recv().await.unwrap();
        assert_eq!(ev.method, "Big.event");
        assert_eq!(ev.params["data"].as_str().unwrap().len(), 200_000);
        assert_eq!(ev.session_id, None);
        // Pong from the client.
        let mut buf = Vec::new();
        let pong = loop {
            let mut chunk = [0u8; 256];
            let n = stream.read(&mut chunk).await.unwrap();
            buf.extend_from_slice(&chunk[..n]);
            let (frames, _) = ws::decode(&buf).unwrap();
            if let Some(f) = frames.into_iter().next() {
                break f;
            }
        };
        assert_eq!(pong.opcode, opcode::PONG);
        assert_eq!(pong.payload, b"hi");
    }

    async fn wait_until(mut done: impl FnMut() -> bool) -> bool {
        for _ in 0..100 {
            if done() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        done()
    }

    #[tokio::test]
    async fn server_close_ends_tasks_and_wakes_event_readers() {
        let (url, server) = fake_server().await;
        let cdp = Cdp::connect(&url).await.unwrap();
        let mut events = cdp.events();
        let (stream, _buf) = server.await.unwrap();
        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), cdp.closed())
            .await
            .expect("closed() resolves");
        let got = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("recv must not hang");
        assert!(
            matches!(got, Err(broadcast::error::RecvError::Closed)),
            "{got:?}"
        );
        assert!(
            wait_until(|| cdp.tasks_finished()).await,
            "reader and writer must end"
        );
        assert!(cdp.is_closed());
    }

    #[tokio::test]
    async fn dropping_cdp_ends_the_connection() {
        let (url, server) = fake_server().await;
        let cdp = Cdp::connect(&url).await.unwrap();
        let (mut stream, mut buf) = server.await.unwrap();
        drop(cdp);
        // The server sees the close frame and then EOF: the socket halves were released.
        let eof = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let mut chunk = [0u8; 256];
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
        })
        .await;
        assert!(eof.is_ok(), "socket must be closed after drop");
        let (frames, _) = ws::decode(&buf).unwrap();
        assert_eq!(frames[0].opcode, opcode::CLOSE);
    }

    #[tokio::test]
    async fn cancelled_call_removes_its_pending_entry() {
        let (url, server) = fake_server().await;
        let cdp = Cdp::connect(&url).await.unwrap();
        let _server = server.await.unwrap();
        let _ = tokio::time::timeout(
            Duration::from_millis(50),
            cdp.call(None, "Never.replies", json!({})),
        )
        .await;
        assert!(cdp.inner.pending.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_handle_calls_until_the_connection_is_dropped() {
        let (url, server) = fake_server().await;
        let cdp = Cdp::connect(&url).await.unwrap();
        let handle = cdp.handle();
        let (mut stream, mut buf) = server.await.unwrap();
        let call = {
            let handle = handle.clone();
            tokio::spawn(async move { handle.call(Some("S"), "H.one", json!({})).await })
        };
        let reqs = read_requests(&mut stream, &mut buf, 1).await;
        assert_eq!(reqs[0]["sessionId"], "S");
        send(
            &mut stream,
            json!({"id": reqs[0]["id"], "result": {"ok": true}}),
        )
        .await;
        assert_eq!(call.await.unwrap().unwrap()["ok"], true);
        drop(cdp);
        assert_eq!(
            handle
                .call(None, "After.drop", json!({}))
                .await
                .unwrap_err(),
            "DevTools connection closed"
        );
    }

    #[test]
    fn only_loopback_urls_are_accepted() {
        assert_eq!(
            parse_ws_url("ws://[::1]:9222/devtools/browser/x").unwrap(),
            ("::1".into(), 9222, "/devtools/browser/x".into())
        );
        assert!(parse_ws_url("ws://127.0.0.1:1/x").is_ok());
        assert!(parse_ws_url("ws://localhost:1/x").is_ok());
        assert!(parse_ws_url("ws://example.com:9222/x").is_err());
        assert!(parse_ws_url("ws://10.0.0.1:9222/x").is_err());
    }

    #[tokio::test]
    async fn cdp_disconnect_ends_pending_calls() {
        let (url, server) = fake_server().await;
        let cdp = Arc::new(Cdp::connect(&url).await.unwrap());
        let (mut stream, mut buf) = server.await.unwrap();
        let c = cdp.clone();
        let call = tokio::spawn(async move { c.call(None, "Slow.method", json!({})).await });
        read_requests(&mut stream, &mut buf, 1).await;
        drop(stream);
        assert_eq!(
            call.await.unwrap().unwrap_err(),
            "DevTools connection closed"
        );
        assert!(cdp.is_closed());
        assert_eq!(
            cdp.call(None, "After.close", json!({})).await.unwrap_err(),
            "DevTools connection closed"
        );
    }
}
