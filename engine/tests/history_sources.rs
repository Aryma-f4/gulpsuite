//! Proxy history is the operator's traffic. What a tool sends (Scanner probes, the scan's own
//! browser, Intruder, Repeater) is marked as tool traffic, so it can go to the Logger without
//! flooding Proxy history. Localhost fixtures only.
use gulpsuite::proxy::{Event, Proxy};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::broadcast::Receiver,
    time::{timeout, Duration},
};

/// An origin that answers every request with a small `200` and closes.
async fn origin() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read_u8().await {
                        Ok(byte) => head.push(byte),
                        Err(_) => return,
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            });
        }
    });
    port
}

/// Sends one request through a proxy listener on `proxy_port` and reads the reply to the end.
async fn through(proxy_port: u16, origin_port: u16, path: &str) {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let head = format!(
        "GET http://127.0.0.1:{origin_port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply).await;
}

/// The `tool` mark of the next recorded transaction for `path`.
async fn tool_mark(events: &mut Receiver<Event>, path: &str) -> bool {
    timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(Event::Tx { target, tool, .. }) = events.recv().await {
                if target.ends_with(path) {
                    return tool;
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no transaction recorded for {path}"))
}

#[tokio::test]
async fn operator_traffic_is_proxy_history_and_tool_traffic_is_marked() {
    let origin_port = origin().await;
    let (proxy, mut events) = Proxy::new();
    let proxy_port = proxy.start(0).await.unwrap();

    through(proxy_port, origin_port, "/browse").await;
    assert!(
        !tool_mark(&mut events, "/browse").await,
        "a request through the operator's listener belongs in Proxy history"
    );

    let raw = format!("GET /probe HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n");
    proxy.one_shot("127.0.0.1", origin_port, &raw, 3_000).await.unwrap();
    assert!(
        tool_mark(&mut events, "/probe").await,
        "a request a tool sends (Scanner, Intruder, Repeater) is tool traffic"
    );

    let scan = proxy
        .start_scan_listener(gulpsuite::scanner::Scope::default())
        .await
        .unwrap();
    through(scan.port(), origin_port, "/crawled").await;
    assert!(
        tool_mark(&mut events, "/crawled").await,
        "the scan's own browser goes through the scan listener, so its traffic is tool traffic"
    );

    proxy.record_tx(
        "GET".into(),
        format!("http://127.0.0.1:{origin_port}/recorded"),
        0,
        String::new(),
        String::new(),
        false,
    );
    assert!(tool_mark(&mut events, "/recorded").await, "a tool's recorded failure is tool traffic");
}
