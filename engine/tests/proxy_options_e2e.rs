//! The Proxy settings that used to be decoration, exercised through the real listener: redirection,
//! keep-alive and `Connection: close` handling, the built-in portal switch, and the bind address.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use gulpsuite::proxy::{Proxy, ProxyOptions};

/// A persistent origin that answers every request with the request head it received.
fn start_echo_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let mut pending = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    while !pending.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => pending.extend_from_slice(&buf[..n]),
                        }
                    }
                    let end = pending.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    let head: Vec<u8> = pending.drain(..end).collect();
                    let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", head.len());
                    if stream.write_all(response.as_bytes()).is_err() || stream.write_all(&head).is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

fn start_proxy(options: ProxyOptions) -> (tokio::runtime::Runtime, Proxy, u16) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let (proxy, _events) = Proxy::new();
    proxy.set_intercept(false);
    proxy.set_options(options);
    let port = runtime.block_on(proxy.start(0)).expect("proxy bind");
    (runtime, proxy, port)
}

fn connect(port: u16) -> TcpStream {
    let stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to proxy");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream
}

/// Reads one `Content-Length` response and returns `(head, body)`, leaving the socket open.
fn read_response(stream: &mut TcpStream) -> (String, String) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte).expect("response head arrives");
        assert!(n == 1, "connection closed before a response head: {:?}", String::from_utf8_lossy(&head));
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).to_string();
    let length: usize = head
        .lines()
        .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
        .expect("content-length");
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).expect("response body arrives");
    (head, String::from_utf8_lossy(&body).to_string())
}

/// True when the proxy has closed the connection rather than leaving it open for another request.
fn is_closed(stream: &mut TcpStream) -> bool {
    stream.set_read_timeout(Some(Duration::from_millis(600))).unwrap();
    let mut rest = [0u8; 1];
    matches!(stream.read(&mut rest), Ok(0))
}

const KEEP: &str = "Proxy-Connection: keep-alive\r\nConnection: keep-alive\r\n";

#[test]
fn redirect_sends_every_request_to_the_configured_origin() {
    let origin = start_echo_origin();
    let (_runtime, _proxy, port) = start_proxy(ProxyOptions {
        redirect_host: Some("127.0.0.1".into()),
        redirect_port: Some(origin),
        ..Default::default()
    });
    let mut client = connect(port);
    // The named host does not exist, so only the redirect can make this request succeed.
    client
        .write_all(b"GET http://no-such-host.invalid/admin?x=1 HTTP/1.1\r\nHost: no-such-host.invalid\r\n\r\n")
        .unwrap();
    let (head, echoed) = read_response(&mut client);
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    assert!(echoed.contains("Host: no-such-host.invalid"), "the Host header is left as the client sent it: {echoed}");
    assert!(echoed.contains("/admin?x=1"), "{echoed}");
}

#[test]
fn default_options_keep_the_connection_and_strip_proxy_headers() {
    let origin = start_echo_origin();
    let (_runtime, _proxy, port) = start_proxy(ProxyOptions::default());
    let mut client = connect(port);
    let request = format!("GET http://127.0.0.1:{origin}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\n{KEEP}\r\n");
    client.write_all(request.as_bytes()).unwrap();
    let (_, echoed) = read_response(&mut client);
    assert!(!echoed.to_ascii_lowercase().contains("proxy-connection"), "Proxy-* headers stay at the proxy: {echoed}");
    assert!(echoed.contains("Connection: keep-alive"), "{echoed}");
    assert!(!is_closed(&mut client), "a keep-alive client keeps its connection");
}

#[test]
fn keep_alive_off_closes_both_sides_after_each_response() {
    let origin = start_echo_origin();
    let (_runtime, _proxy, port) = start_proxy(ProxyOptions { keep_alive: false, ..Default::default() });
    let mut client = connect(port);
    let request = format!("GET http://127.0.0.1:{origin}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\n{KEEP}\r\n");
    client.write_all(request.as_bytes()).unwrap();
    let (_, echoed) = read_response(&mut client);
    assert!(echoed.contains("Connection: close"), "the origin is told the connection ends: {echoed}");
    assert!(!echoed.contains("Connection: keep-alive"), "{echoed}");
    assert!(is_closed(&mut client), "the client connection ends with the response");
}

#[test]
fn close_response_tells_the_client_and_ends_the_connection() {
    let origin = start_echo_origin();
    let (_runtime, _proxy, port) = start_proxy(ProxyOptions { close_response: true, ..Default::default() });
    let mut client = connect(port);
    let request = format!("GET http://127.0.0.1:{origin}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\n{KEEP}\r\n");
    client.write_all(request.as_bytes()).unwrap();
    let (head, echoed) = read_response(&mut client);
    assert!(head.contains("Connection: close\r\n"), "{head}");
    assert!(echoed.contains("GET "), "the body still arrives whole: {echoed}");
    assert!(is_closed(&mut client));
}

#[test]
fn the_web_interface_switch_decides_who_answers_http_gulp() {
    let origin = start_echo_origin();
    let redirect = ProxyOptions { redirect_host: Some("127.0.0.1".into()), redirect_port: Some(origin), ..Default::default() };
    let portal_request = b"GET http://gulp/ HTTP/1.1\r\nHost: gulp\r\nConnection: close\r\n\r\n";

    let (_runtime, _proxy, port) = start_proxy(redirect.clone());
    let mut client = connect(port);
    client.write_all(portal_request).unwrap();
    let mut served = String::new();
    let _ = client.read_to_string(&mut served);
    assert!(!served.contains("GET http://gulp/"), "the portal answers, not the origin: {served}");
    assert!(served.starts_with("HTTP/1.1 200"), "{served}");

    let (_runtime, _proxy, port) = start_proxy(ProxyOptions { web_interface: false, ..redirect });
    let mut client = connect(port);
    client.write_all(portal_request).unwrap();
    let (_, echoed) = read_response(&mut client);
    assert!(echoed.contains("Host: gulp"), "with the portal off the request is forwarded like any other: {echoed}");
}

#[test]
fn the_listener_binds_the_configured_address_and_restarts_on_the_same_port() {
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let (proxy, _events) = Proxy::new();
    assert_eq!(proxy.bind_address().to_string(), "127.0.0.1", "loopback unless told otherwise");

    proxy.set_bind_address("0.0.0.0".parse().unwrap());
    let port = runtime.block_on(proxy.start(0)).expect("bind all interfaces");
    assert!(TcpStream::connect(("127.0.0.1", port)).is_ok(), "all interfaces includes loopback");

    // Stop must free the socket before it returns, or changing a listener setting could not
    // restart it on its own port.
    runtime.block_on(proxy.stop());
    proxy.set_bind_address("127.0.0.1".parse().unwrap());
    let again = runtime.block_on(proxy.start(port)).expect("the same port is free again at once");
    assert_eq!(again, port);
    assert!(TcpStream::connect(("127.0.0.1", port)).is_ok());

    // An address this machine does not have is reported, not replaced with another one.
    runtime.block_on(proxy.stop());
    proxy.set_bind_address("203.0.113.77".parse().unwrap());
    assert!(runtime.block_on(proxy.start(0)).is_err());
}
