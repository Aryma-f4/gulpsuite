//! Match and replace: the rules must rewrite traffic on its way through the proxy.

use std::time::Duration;

use gulpsuite::proxy::Event;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime")
}

/// A origin server that echoes the request head back, so a rewritten header is visible.
async fn start_echo_origin() -> u16 {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 16384];
                let Ok(n) = socket.read(&mut buf).await else { return };
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = format!("{request}");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    port
}

#[test]
fn a_rule_rewrites_the_request_that_reaches_the_server() {
    let rt = runtime();
    let port = rt.block_on(start_echo_origin());
    let (proxy, _events) = gulpsuite::proxy::Proxy::new();
    let bound = rt.block_on(proxy.start(0)).expect("proxy starts");

    proxy
        .set_rules("set_header \"X-Test\" \"rewritten\"\nremove_header \"X-Drop\"")
        .expect("rules parse");

    // Send a request through the proxy; the echo comes back with the rewritten head.
    let response = rt.block_on(async {
        proxy
            .one_shot(
                "127.0.0.1",
                port,
                "GET / HTTP/1.1\r\nHost: example.test\r\nX-Drop: gone\r\n\r\n",
                8000,
            )
            .await
    });
    let (status, text) = response.expect("response");
    assert_eq!(status, 200);
    assert!(text.contains("X-Test: rewritten"), "rule did not apply: {text}");
    assert!(!text.contains("X-Drop"), "removal rule did not apply: {text}");

    rt.block_on(proxy.stop());
    let _ = bound;
}

#[test]
fn rules_off_leaves_the_request_alone() {
    let rt = runtime();
    let port = rt.block_on(start_echo_origin());
    let (proxy, _events) = gulpsuite::proxy::Proxy::new();
    rt.block_on(proxy.start(0)).expect("proxy starts");

    let (_, text) = rt
        .block_on(async {
            proxy
                .one_shot(
                    "127.0.0.1",
                    port,
                    "GET / HTTP/1.1\r\nHost: example.test\r\nX-Test: original\r\n\r\n",
                    8000,
                )
                .await
        })
        .expect("response");
    assert!(text.contains("X-Test: original"), "no rules should mean no change: {text}");

    rt.block_on(proxy.stop());
}

#[test]
fn a_broken_script_is_refused_and_leaves_the_rules_off() {
    let (proxy, _events) = gulpsuite::proxy::Proxy::new();
    assert!(proxy.set_rules("set_header \"X-Test\"").is_err());
    assert!(!proxy.has_rules(), "a refused script must not be installed");
    proxy.set_rules("set_header \"X-Test\" \"1\"").expect("valid script");
    assert!(proxy.has_rules());
    proxy.clear_rules();
    assert!(!proxy.has_rules());
}

#[test]
fn the_rules_reach_the_listener_not_only_one_shot() {
    let rt = runtime();
    let port = rt.block_on(start_echo_origin());
    let (proxy, mut events) = gulpsuite::proxy::Proxy::new();
    let bound = rt.block_on(proxy.start(0)).expect("proxy starts");
    proxy.set_rules("set_header \"X-Live\" \"yes\"").expect("rules parse");

    // Talk to the proxy itself, so the request goes through the full listener path.
    let buf = rt.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", bound))
            .await
            .expect("connect");
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("write");
        let mut buf = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), client.read_to_string(&mut buf)).await;
        buf
    });
    assert!(buf.contains("X-Live: yes"), "the listener path did not apply the rules: {buf}");

    // And the proxy saw the traffic.
    let seen = rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(200), events.recv()).await {
                Ok(Ok(Event::Tx { .. })) => return true,
                Ok(Ok(_)) => {}
                Ok(Err(_)) => break,
                Err(_) => {}
            }
        }
        false
    });
    assert!(seen, "the proxy should have recorded the request");
    rt.block_on(proxy.stop());
}

/// An origin that echoes the whole request, body included, reading until `Content-Length` is met.
async fn start_full_echo_origin() -> u16 {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut request = Vec::new();
                let mut buf = vec![0u8; 4096];
                loop {
                    let text = String::from_utf8_lossy(&request).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length = head
                            .lines()
                            .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                            .unwrap_or(0);
                        if body.len() >= length {
                            break;
                        }
                    }
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    request.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.write_all(&request).await;
            });
        }
    });
    port
}

/// Sends one raw request through the proxy as a client would and returns everything that comes back.
fn through_proxy(proxy_port: u16, request: &str) -> String {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", proxy_port)).expect("connect to proxy");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(request.as_bytes()).expect("write request");
    let mut out = String::new();
    let _ = stream.read_to_string(&mut out);
    out
}

#[test]
fn table_rules_rewrite_request_headers_request_body_and_response_headers() {
    use gulpsuite::proxy::{RulePart, TrafficRule};
    let rt = runtime();
    let port = rt.block_on(start_full_echo_origin());
    let (proxy, _events) = gulpsuite::proxy::Proxy::new();
    proxy.set_intercept(false);
    let proxy_port = rt.block_on(proxy.start(0)).expect("proxy starts");
    let host = format!("127.0.0.1:{port}");
    let request = format!(
        "POST http://{host}/login HTTP/1.1\r\nHost: {host}\r\nUser-Agent: real-agent\r\nReferer: http://from.test/\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\nrole=user"
    );

    // Without rules the origin sees the request as sent.
    let plain = through_proxy(proxy_port, &request);
    assert!(plain.contains("User-Agent: real-agent") && plain.contains("role=user"), "{plain}");
    assert!(plain.contains("Content-Type: text/plain"), "{plain}");

    proxy.set_traffic_rules(vec![
        TrafficRule::new(RulePart::RequestHeader, "^User-Agent:.*$", "User-Agent: emulated", true).unwrap(),
        TrafficRule::new(RulePart::RequestHeader, "^Referer:.*$", "", true).unwrap(),
        TrafficRule::new(RulePart::RequestBody, "role=user", "role=administrator", false).unwrap(),
        TrafficRule::new(RulePart::ResponseHeader, "^Content-Type:.*$", "Content-Type: text/rewritten", true).unwrap(),
    ]);
    let rewritten = through_proxy(proxy_port, &request);
    // The echo origin returns the request it received as the response body.
    assert!(rewritten.contains("User-Agent: emulated"), "request header not replaced: {rewritten}");
    assert!(!rewritten.contains("Referer:"), "request header not removed: {rewritten}");
    assert!(rewritten.contains("role=administrator"), "request body not rewritten: {rewritten}");
    assert!(rewritten.contains("Content-Length: 18\r\n"), "body length not kept in step: {rewritten}");
    // The response head the client receives is the rewritten one, and the body still arrives whole.
    assert!(rewritten.starts_with("HTTP/1.1 200 OK\r\nContent-Type: text/rewritten\r\n"), "{rewritten}");
    assert!(rewritten.ends_with("role=administrator"), "response body cut short: {rewritten}");

    proxy.set_traffic_rules(Vec::new());
    let cleared = through_proxy(proxy_port, &request);
    assert!(cleared.contains("User-Agent: real-agent") && cleared.contains("role=user"), "{cleared}");
    rt.block_on(proxy.stop());
}
