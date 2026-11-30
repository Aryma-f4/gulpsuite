//! Persistent connections through the real proxy: a client that asks to keep its connection alive
//! gets its next request served on the same socket, and the proxy reuses its origin connection
//! instead of dialling (and, over TLS, handshaking) once per request.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use gulpsuite::proxy::Proxy;

/// A keep-alive origin that numbers its responses. With `drop_after_each` it closes the socket
/// after every response without announcing it, like an origin whose idle timeout has passed.
fn start_origin(drop_after_each: bool) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let served = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            count.fetch_add(1, Ordering::SeqCst);
            let served = served.clone();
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
                    pending.drain(..end);
                    let body = format!("response-{}", served.fetch_add(1, Ordering::SeqCst) + 1);
                    let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                    if stream.write_all(response.as_bytes()).is_err() {
                        return;
                    }
                    if drop_after_each {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                        return;
                    }
                }
            });
        }
    });
    (port, accepted)
}

fn start_proxy() -> (tokio::runtime::Runtime, Proxy, u16) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let (proxy, _events) = Proxy::new();
    proxy.set_intercept(false);
    let port = runtime.block_on(proxy.start(0)).expect("proxy bind");
    (runtime, proxy, port)
}

fn connect(proxy_port: u16) -> TcpStream {
    let stream = TcpStream::connect(("127.0.0.1", proxy_port)).expect("connect to proxy");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream
}

fn send(stream: &mut TcpStream, origin: u16, path: &str, connection: &str) {
    let host = format!("127.0.0.1:{origin}");
    let request = format!("GET http://{host}{path} HTTP/1.1\r\nHost: {host}\r\n{connection}\r\n");
    stream.write_all(request.as_bytes()).expect("write request");
}

/// Reads exactly one `Content-Length` response, leaving the socket ready for the next.
fn read_response(stream: &mut TcpStream) -> String {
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
    String::from_utf8_lossy(&body).to_string()
}

#[test]
fn a_keep_alive_client_reuses_its_socket_and_the_origin_connection() {
    let (origin, accepted) = start_origin(false);
    let (_runtime, _proxy, proxy_port) = start_proxy();
    let mut client = connect(proxy_port);
    for (n, path) in ["/a", "/b", "/c"].into_iter().enumerate() {
        send(&mut client, origin, path, "Connection: keep-alive\r\n");
        assert_eq!(read_response(&mut client), format!("response-{}", n + 1));
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "three requests must share one origin connection");
}

#[test]
fn a_kept_origin_connection_that_went_stale_is_redialled() {
    let (origin, accepted) = start_origin(true);
    let (_runtime, _proxy, proxy_port) = start_proxy();
    let mut client = connect(proxy_port);
    send(&mut client, origin, "/a", "Connection: keep-alive\r\n");
    assert_eq!(read_response(&mut client), "response-1");
    // Give the origin's close time to reach the proxy, so the reuse really meets a dead socket.
    std::thread::sleep(Duration::from_millis(100));
    send(&mut client, origin, "/b", "Connection: keep-alive\r\n");
    assert_eq!(read_response(&mut client), "response-2", "the request must be resent on a fresh connection");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

#[test]
fn a_client_that_does_not_ask_for_keep_alive_still_sees_the_connection_close() {
    let (origin, _accepted) = start_origin(false);
    let (_runtime, _proxy, proxy_port) = start_proxy();
    let mut client = connect(proxy_port);
    send(&mut client, origin, "/a", "");
    assert_eq!(read_response(&mut client), "response-1");
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).expect("the proxy closes instead of leaving the client waiting");
    assert!(rest.is_empty());
}
