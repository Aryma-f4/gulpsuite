//! End-to-end scanner test against a deliberately vulnerable local server.
//!
//! Unit tests prove each check fires on a canned response. This proves the whole chain — build a
//! request, send it through the proxy, parse the response, detect, report — works against a
//! socket.

use std::sync::Arc;

use gulpsuite::proxy::Proxy;
use gulpsuite::scanner::active::{self, InjectionPoint};
use gulpsuite::scanner::crawler;
use gulpsuite::scanner::http::parse_response;
use gulpsuite::scanner::session::{LoginMethod, ScanSession};
use gulpsuite::scanner::{Coverage, Scope, Severity, passive};

/// Per-request counter for the `/dynamic` endpoint, so its body changes every time.
static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Parses the requested sleep duration (in seconds) out of a decoded injection value: the first
/// integer following the first case-insensitive `sleep` (so `SLEEP(5)`, `pg_sleep(5)` and
/// `; sleep 5` all read as 5). Clamped to 8 seconds so a malformed payload cannot hang the test.
fn sleep_seconds(value: &str) -> u64 {
    let lower = value.to_ascii_lowercase();
    let Some(pos) = lower.find("sleep") else {
        return 0;
    };
    let after = &lower[pos + "sleep".len()..];
    let digits: String = after
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u64>().unwrap_or(0).min(8)
}

/// A tiny origin server that is vulnerable in several specific, predictable ways.
async fn start_vulnerable_origin() -> u16 {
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
                let first = request.lines().next().unwrap_or("").to_string();
                let target = first.split_whitespace().nth(1).unwrap_or("/").to_string();

                let response = if target.starts_with("/search") {
                    // Reflects the q parameter, and errors when it looks like SQL. The error names
                    // MySQL, so the finding is named by its database engine.
                    if target.contains("%27") || target.contains("OR") {
                        http(500, "text/html",
                            "<b>You have an error in your SQL syntax</b>; check the manual that corresponds to your MySQL server version for the right syntax near your input")
                    } else {
                        let q = target.split("q=").nth(1).unwrap_or("hello");
                        http(200, "text/html", &format!("<p>results for {q}</p>"))
                    }
                } else if target.starts_with("/xss") {
                    // Echoes the raw, still-encoded query value.
                    let v = target.split("q=").nth(1).unwrap_or("");
                    http(200, "text/html", &format!("<div>you said {v}</div>"))
                } else if target.starts_with("/echo") {
                    // Decodes first, so the payload comes back verbatim and executable.
                    let v = percent_decode(target.split("q=").nth(1).unwrap_or(""));
                    http(200, "text/html", &format!("<div>you said {v}</div>"))
                } else if target.starts_with("/traversal") {
                    if target.contains("etc%2Fpasswd") || target.contains("etc/passwd") {
                        http(200, "text/plain", "root:x:0:0:root:/root:/bin/bash")
                    } else {
                        http(200, "text/plain", "ok")
                    }
                } else if target.starts_with("/sleep") {
                    // Honest time-based target: if the (decoded) value asks for a sleep of N
                    // seconds, actually sleep N seconds, then return a constant body. A payload
                    // asking for 0 seconds returns immediately.
                    let value = percent_decode(target.split("id=").nth(1).unwrap_or(""));
                    let secs = sleep_seconds(&value);
                    if secs > 0 {
                        tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                    }
                    http(200, "text/plain", "row 1\nrow 2\nrow 3")
                } else if target.starts_with("/alwaysslow") {
                    // Noisy target: slow on every request regardless of the payload (including the
                    // unmodified baseline), so the four-step confirmation must reject it.
                    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
                    http(200, "text/plain", "row 1\nrow 2\nrow 3")
                } else if target.starts_with("/bool") {
                    // Honest boolean target: an always-false condition returns a different, shorter
                    // body; anything else (baseline or an always-true condition) returns the full
                    // list, matching the baseline.
                    let value = percent_decode(target.split("id=").nth(1).unwrap_or(""));
                    if value.contains("'2") || value.contains("=2") {
                        http(200, "text/html", "<p>no results</p>")
                    } else {
                        http(200, "text/html", "<ul><li>Alice</li><li>Bob</li><li>Carol</li></ul>")
                    }
                } else if target.starts_with("/dynamic") {
                    // Dynamic target: the body changes on every request, so the repeated-true step
                    // of the boolean confirmation must reject it.
                    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    http(200, "text/html", &format!("<ul><li>Alice</li><li>nonce {n}</li></ul>"))
                } else {
                    http(404, "text/html", "<h1>404</h1>")
                };
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            });
        }
    });
    port
}

/// A stored-XSS origin: `/post?comment=…` persists the decoded comment, and `/board` renders every
/// stored comment back unescaped. A marker submitted to `/post` therefore surfaces on `/board`.
async fn start_stored_xss_origin() -> u16 {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let store: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break };
            let store = store.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 16384];
                let Ok(n) = socket.read(&mut buf).await else { return };
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let first = request.lines().next().unwrap_or("").to_string();
                let target = first.split_whitespace().nth(1).unwrap_or("/").to_string();

                let response = if target.starts_with("/post") {
                    // Persist the submitted comment (decoded). Nothing is reflected here, so the
                    // only way a marker can be observed is on the page that renders the store.
                    let v = percent_decode(target.split("comment=").nth(1).unwrap_or(""));
                    if !v.is_empty() {
                        store.lock().unwrap().push(v);
                    }
                    http(200, "text/html", "<p>comment saved</p>")
                } else if target.starts_with("/board") {
                    // Render every stored comment back unescaped: the stored-XSS sink.
                    let joined = store.lock().unwrap().join("\n");
                    http(200, "text/html", &format!("<div id=board>{joined}</div>"))
                } else if target.starts_with("/safeboard") {
                    // Render every stored comment, but HTML-escaped: safe storage, no stored XSS.
                    let joined = store.lock().unwrap().join("\n");
                    let escaped = joined.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
                    http(200, "text/html", &format!("<div id=safeboard>{escaped}</div>"))
                } else {
                    http(404, "text/html", "<h1>404</h1>")
                };
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            });
        }
    });
    port
}

/// Minimal percent-decoding, enough for the payloads these tests use.
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&value[i + 1..i + 3], 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn http(status: u16, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         X-Powered-By: PHP/5.4.1\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn sql_injection_is_confirmed_against_a_live_server() {
    let port = start_vulnerable_origin().await;
    let (proxy, _events) = Proxy::new();

    let url = format!("http://127.0.0.1:{port}/search");
    let point = InjectionPoint::query(&url, "q");
    let check = active::sql_injection();

    // The baseline is clean; the payload is not.
    let (_, _, _, baseline) = point.request("hello").unwrap();
    let (host, dport, _, _) = point.request("hello").unwrap();
    let baseline = proxy.one_shot(&host, dport, &baseline, 5_000).await.unwrap();
    assert_eq!(baseline.0, 200);
    assert!(active::evaluate(&check, &url, "q", "hello", &parse_response(&baseline.1)).is_none());

    let payload = "'";
    let (_, _, _, raw) = point.request(payload).unwrap();
    let (host, dport, _, _) = point.request(payload).unwrap();
    let injected = proxy.one_shot(&host, dport, &raw, 5_000).await.unwrap();
    assert_eq!(injected.0, 500, "the server should error on a quote");

    let finding = active::evaluate(&check, &url, "q", payload, &parse_response(&injected.1))
        .expect("SQL injection was not reported");
    // The error text fingerprints MySQL, so the finding is named by its database engine.
    assert_eq!(finding.name, "SQL injection \u{2013} MySQL");
    assert_eq!(finding.severity, Severity::High);
    assert!(finding.evidence.contains('\''));
}

#[tokio::test]
async fn path_traversal_is_confirmed_against_a_live_server() {
    let port = start_vulnerable_origin().await;
    let (proxy, _events) = Proxy::new();

    let url = format!("http://127.0.0.1:{port}/traversal");
    let point = InjectionPoint::query(&url, "file");
    let check = active::path_traversal();
    let payload = "../../../../../../etc/passwd";

    let (_, _, _, raw) = point.request(payload).unwrap();
    let (host, dport, _, _) = point.request(payload).unwrap();
    let response = proxy.one_shot(&host, dport, &raw, 5_000).await.unwrap();

    let finding = active::evaluate(&check, &url, "file", payload, &parse_response(&response.1))
        .expect("path traversal was not reported");
    assert_eq!(finding.severity, Severity::High);
    assert!(finding.evidence.contains("etc/passwd"));
}

#[tokio::test]
async fn a_verbatim_xss_reflection_is_reported_at_medium() {
    let port = start_vulnerable_origin().await;
    let (proxy, _events) = Proxy::new();

    let url = format!("http://127.0.0.1:{port}/echo");
    let point = InjectionPoint::query(&url, "q");
    let check = active::cross_site_scripting();
    let payload = "<script>alert(1)</script>";

    let (_, _, _, raw) = point.request(payload).unwrap();
    let (host, dport, _, _) = point.request(payload).unwrap();
    let response = proxy.one_shot(&host, dport, &raw, 5_000).await.unwrap();
    assert!(
        response.1.contains(payload),
        "the test server should echo the payload verbatim"
    );

    let finding = active::evaluate(&check, &url, "q", payload, &parse_response(&response.1))
        .expect("verbatim reflection was not reported");
    assert_eq!(finding.name, "Cross-site scripting (reflected)");
    assert_eq!(finding.severity, Severity::Medium);
}

#[tokio::test]
async fn an_encoded_only_reflection_is_only_informational() {
    let port = start_vulnerable_origin().await;
    let (proxy, _events) = Proxy::new();

    let url = format!("http://127.0.0.1:{port}/xss");
    let point = InjectionPoint::query(&url, "q");
    let check = active::cross_site_scripting();
    let payload = "<script>alert(1)</script>";

    let (_, _, _, raw) = point.request(payload).unwrap();
    let (host, dport, _, _) = point.request(payload).unwrap();
    let response = proxy.one_shot(&host, dport, &raw, 5_000).await.unwrap();
    assert!(
        !response.1.contains(payload),
        "the test server should only echo the encoded form"
    );

    let finding = active::evaluate(&check, &url, "q", payload, &parse_response(&response.1))
        .expect("the encoded reflection should still be recorded");
    // Encoded output will not execute, so this cannot be called a medium.
    assert_eq!(finding.severity, Severity::Info);
    assert!(!finding.confidence.contains("unchanged"));
}

#[tokio::test]
async fn passive_analysis_finds_real_issues_in_a_live_response() {
    let port = start_vulnerable_origin().await;
    let (proxy, _events) = Proxy::new();

    let url = format!("http://127.0.0.1:{port}/search?q=hello");
    let point = InjectionPoint::query(&url, "q");
    let (_, _, _, raw) = point.request("hello").unwrap();
    let (host, dport, _, _) = point.request("hello").unwrap();
    let response = proxy.one_shot(&host, dport, &raw, 5_000).await.unwrap();

    let findings = passive::inspect(&url, &parse_response(&response.1));
    let names: Vec<&str> = findings.iter().map(|f| f.name.as_str()).collect();

    assert!(
        names.iter().any(|n| n.contains("Version disclosure")),
        "X-Powered-By: PHP/5.4.1 should be flagged, got {names:?}"
    );
    assert!(
        names.iter().any(|n| n.contains("Content-Security-Policy")),
        "missing CSP should be flagged, got {names:?}"
    );
}

#[tokio::test]
async fn a_clean_response_is_not_padded_with_false_positives() {
    let port = start_vulnerable_origin().await;
    let (proxy, _events) = Proxy::new();

    // /traversal?file=x returns a clean body with no version banner, so only header findings.
    let url = format!("http://127.0.0.1:{port}/traversal");
    let point = InjectionPoint::query(&url, "file");
    let (_, _, _, raw) = point.request("x").unwrap();
    let (host, dport, _, _) = point.request("x").unwrap();
    let response = proxy.one_shot(&host, dport, &raw, 5_000).await.unwrap();
    let parsed = parse_response(&response.1);

    // X-Powered-By is still there, so expect exactly that class of finding and nothing worse.
    let findings = passive::inspect(&url, &parsed);
    assert!(
        !findings.iter().any(|f| f.severity >= Severity::High),
        "nothing high should be reported on a benign page: {findings:?}"
    );
    assert!(
        !findings.iter().any(|f| f.name.contains("Stack trace")),
        "no stack trace expected"
    );
    assert!(!findings.iter().any(|f| f.name.contains("Filesystem path")));
}

#[tokio::test]
async fn an_audit_emits_per_address_rule_progress() {
    let port = start_vulnerable_origin().await;
    let (proxy, _events) = Proxy::new();
    let url = format!("http://127.0.0.1:{port}/search?q=x");
    let profile = gulpsuite::scanner::profile::ScanProfile::for_tier(
        gulpsuite::scanner::profile::Tier::Balanced,
    );
    let (tx, rx) = std::sync::mpsc::channel();
    gulpsuite::scanner::run_audit_for_test(&proxy, &[url.clone()], &profile, tx).await;
    let mut saw_done = false;
    let mut saw_counters = false;
    while let Ok(u) = rx.try_recv() {
        match u {
            gulpsuite::ui::panels::scanner::ScanUpdate::AuditItem(item) => {
                if item.url == url
                    && matches!(item.status, gulpsuite::ui::panels::scanner::AuditStatus::Done)
                {
                    assert_eq!(item.rules_run, item.rules_total);
                    assert!(item.requests > 0);
                    // Task 9 renders the per-rule detail list, so the Done item must carry one
                    // RuleResult per rule that ran.
                    assert_eq!(
                        item.rule_results.len(),
                        item.rules_total,
                        "a Done AuditItem must carry one RuleResult per rule"
                    );
                    assert!(!item.rule_results.is_empty(), "rule_results must not be empty");
                    // The origin errors on a quote, so SQL injection is a confirmed Issue here.
                    let sqli = item
                        .rule_results
                        .iter()
                        .find(|r| r.name == "SQL injection")
                        .expect("SQL injection rule should be present");
                    assert!(
                        matches!(sqli.outcome, gulpsuite::ui::panels::scanner::RuleOutcome::Issue),
                        "SQL injection should be an Issue against this vulnerable origin, got {:?}",
                        sqli.outcome
                    );
                    saw_done = true;
                }
            }
            gulpsuite::ui::panels::scanner::ScanUpdate::Counters { requests, .. } => {
                assert!(requests > 0);
                saw_counters = true;
            }
            _ => {}
        }
    }
    assert!(saw_done, "no Done AuditItem for the audited address");
    assert!(saw_counters, "no Counters update was emitted");
}

/// Runs a single rule against one address through the shared aggregator and returns the result.
async fn audit_one_rule(
    proxy: &Proxy,
    url: &str,
    tier: gulpsuite::scanner::profile::Tier,
    check: active::Check,
) -> gulpsuite::scanner::AddressAudit {
    let profile = gulpsuite::scanner::profile::ScanProfile::for_tier(tier);
    let gate = gulpsuite::scanner::pause::PauseGate::new();
    let session = Arc::new(ScanSession::new(
        proxy.clone(),
        LoginMethod::None,
        gate.clone(),
    ));
    let (tx, _rx) = std::sync::mpsc::channel();
    let ctx = gulpsuite::scanner::AuditCtx {
        proxy,
        session: &session,
        pause_gate: &gate,
        concurrency: 4,
        delay_ms: 0,
        tx: &tx,
        markers: None,
    };
    let checks = vec![check];
    gulpsuite::scanner::audit_one_address(&ctx, url, &profile, &checks).await
}

#[tokio::test]
async fn time_based_sqli_is_confirmed_against_a_live_server() {
    // The confirmation sends two real 5-second probes, so this test takes ~10s by design: the
    // spec fixes the delay at 5s and forbids special-casing tests. It is kept to a single rule and
    // a single insertion point so only the first (MySQL `SLEEP`) template confirms.
    let port = start_vulnerable_origin().await;
    let (proxy, _events) = Proxy::new();
    let url = format!("http://127.0.0.1:{port}/sleep?id=1");

    let audit = audit_one_rule(
        &proxy,
        &url,
        gulpsuite::scanner::profile::Tier::Balanced,
        active::sql_injection_time(),
    )
    .await;

    assert_eq!(audit.findings.len(), 1, "a genuine time delay must be confirmed once");
    assert_eq!(audit.findings[0].name, "SQL injection (time-based)");
    assert_eq!(audit.findings[0].severity, Severity::High);
    let rule = audit
        .rule_results
        .iter()
        .find(|r| r.id == "sqli.time")
        .expect("sqli.time rule should have run");
    assert!(
        matches!(rule.outcome, gulpsuite::ui::panels::scanner::RuleOutcome::Issue),
        "sqli.time should be an Issue against the honest sleep endpoint, got {:?}",
        rule.outcome
    );
}

#[tokio::test]
async fn a_uniformly_slow_server_produces_no_time_based_finding() {
    // A server that is slow on every request (baseline included) must not be reported: the
    // 5-second probe is no slower than the baseline, so the first confirmation step fails fast.
    let port = start_vulnerable_origin().await;
    let (proxy, _events) = Proxy::new();
    let url = format!("http://127.0.0.1:{port}/alwaysslow?id=1");

    let audit = audit_one_rule(
        &proxy,
        &url,
        gulpsuite::scanner::profile::Tier::Balanced,
        active::sql_injection_time(),
    )
    .await;

    assert!(audit.findings.is_empty(), "a uniformly slow server must not be reported");
    let rule = audit
        .rule_results
        .iter()
        .find(|r| r.id == "sqli.time")
        .expect("sqli.time rule should have run");
    assert!(
        !matches!(rule.outcome, gulpsuite::ui::panels::scanner::RuleOutcome::Issue),
        "sqli.time must not be an Issue on a uniformly slow server"
    );
}

#[tokio::test]
async fn a_boolean_pair_is_confirmed_against_a_live_server() {
    let port = start_vulnerable_origin().await;
    let (proxy, _events) = Proxy::new();
    let url = format!("http://127.0.0.1:{port}/bool?id=1");

    let audit = audit_one_rule(
        &proxy,
        &url,
        gulpsuite::scanner::profile::Tier::Fast,
        active::sql_injection_boolean(),
    )
    .await;

    assert_eq!(audit.findings.len(), 1, "a true/false difference must be confirmed once");
    assert_eq!(audit.findings[0].name, "SQL injection (boolean)");
    assert_eq!(audit.findings[0].severity, Severity::High);
    let rule = audit
        .rule_results
        .iter()
        .find(|r| r.id == "sqli.boolean")
        .expect("sqli.boolean rule should have run");
    assert!(
        matches!(rule.outcome, gulpsuite::ui::panels::scanner::RuleOutcome::Issue),
        "sqli.boolean should be an Issue against the honest boolean endpoint, got {:?}",
        rule.outcome
    );
}

#[tokio::test]
async fn a_page_that_changes_every_request_produces_no_boolean_finding() {
    // A page whose body changes on every request cannot satisfy the repeated-true step, so no
    // boolean finding is reported.
    let port = start_vulnerable_origin().await;
    let (proxy, _events) = Proxy::new();
    let url = format!("http://127.0.0.1:{port}/dynamic?id=1");

    let audit = audit_one_rule(
        &proxy,
        &url,
        gulpsuite::scanner::profile::Tier::Fast,
        active::sql_injection_boolean(),
    )
    .await;

    assert!(audit.findings.is_empty(), "a page that changes every request must not be reported");
}

#[tokio::test]
async fn the_crawler_walks_links_and_stays_in_scope() {
    // A site with an in-scope index, an in-scope page, and an off-site link that must be refused.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 8192];
                let Ok(n) = socket.read(&mut buf).await else { return };
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = if target.starts_with("/page") {
                    "<p>page</p>".to_string()
                } else {
                    format!("<a href=\"/page\">in</a><a href=\"http://offsite.invalid/x\">out</a>")
                };
                let _ = socket.write_all(http(200, "text/html", &body).as_bytes()).await;
            });
        }
    });

    let (proxy, _events) = Proxy::new();
    let scope = Scope::for_host("127.0.0.1");
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));

    let watcher = seen.clone();
    let coverage: Coverage = crawler::crawl(
        &format!("http://127.0.0.1:{port}/"),
        &scope,
        &ScanSession::new(
            proxy.clone(),
            LoginMethod::None,
            gulpsuite::scanner::pause::PauseGate::new(),
        ),
        &move |event| {
            if let crawler::Progress::Skipped { url, .. } = event {
                watcher.lock().unwrap().push(url);
            }
        },
        &gulpsuite::scanner::pause::PauseGate::new(),
    )
    .await;

    let urls: Vec<&str> = coverage.pages.iter().map(|(u, _)| u.as_str()).collect();
    assert_eq!(urls.len(), 2, "expected the index and its in-scope link, got {urls:?}");
    assert!(urls.iter().any(|u| u.ends_with("/page")));
    assert!(
        !urls.iter().any(|u| u.contains("offsite.invalid")),
        "an off-site link must never be fetched: {urls:?}"
    );
    assert!(coverage.requests_made >= 2);
}

#[tokio::test]
async fn crawler_does_not_follow_logout_links() {
    let requested = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = requested.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break };
            let log = log.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 8192];
                let Ok(n) = socket.read(&mut buf).await else { return };
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/").to_string();
                log.lock().unwrap().push(target.clone());
                let body = if target == "/" {
                    "<a href=\"/logout\">x</a><a href=\"/bye\"><b>Sign out</b></a><a href=\"/page\">in</a>"
                } else {
                    "<p>page</p>"
                };
                let _ = socket.write_all(http(200, "text/html", body).as_bytes()).await;
            });
        }
    });

    let (proxy, _events) = Proxy::new();
    let skipped = Arc::new(std::sync::Mutex::new(Vec::new()));
    let watcher = skipped.clone();
    crawler::crawl(
        &format!("http://127.0.0.1:{port}/"),
        &Scope::for_host("127.0.0.1"),
        &ScanSession::new(
            proxy.clone(),
            LoginMethod::None,
            gulpsuite::scanner::pause::PauseGate::new(),
        ),
        &move |event| {
            if let crawler::Progress::Skipped { url, reason } = event {
                watcher.lock().unwrap().push((url, reason));
            }
        },
        &gulpsuite::scanner::pause::PauseGate::new(),
    )
    .await;

    let requested = requested.lock().unwrap().clone();
    assert!(requested.iter().any(|t| t == "/page"), "{requested:?}");
    assert!(!requested.iter().any(|t| t == "/logout" || t == "/bye"), "{requested:?}");
    let skipped = skipped.lock().unwrap();
    assert!(skipped.iter().any(|(u, r)| u.ends_with("/logout") && *r == "logout"));
    assert!(skipped.iter().any(|(u, r)| u.ends_with("/bye") && *r == "logout"));
}

#[tokio::test]
async fn redirects_and_forms_to_logout_are_never_requested_and_reported_once() {
    let requested = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = requested.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break };
            let log = log.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 8192];
                let Ok(n) = socket.read(&mut buf).await else { return };
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = request.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/").to_string();
                log.lock().unwrap().push(target.clone());
                let response = match target.as_str() {
                    "/" => http(200, "text/html", "<a href=\"/hop\">a</a><a href=\"/p2\">b</a><form action=\"/logout\"><input name=\"a\"></form>"),
                    "/hop" => "HTTP/1.1 302 Found\r\nLocation: /logout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    "/p2" => http(200, "text/html", "<a href=\"/logout\">x</a>"),
                    _ => http(200, "text/html", "<p>ok</p>"),
                };
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });

    let (proxy, _events) = Proxy::new();
    let skipped = Arc::new(std::sync::Mutex::new(Vec::new()));
    let watcher = skipped.clone();
    crawler::crawl(
        &format!("http://127.0.0.1:{port}/"),
        &Scope::for_host("127.0.0.1"),
        &ScanSession::new(
            proxy.clone(),
            LoginMethod::None,
            gulpsuite::scanner::pause::PauseGate::new(),
        ),
        &move |event| {
            if let crawler::Progress::Skipped { url, reason } = event {
                watcher.lock().unwrap().push((url, reason));
            }
        },
        &gulpsuite::scanner::pause::PauseGate::new(),
    )
    .await;

    let requested = requested.lock().unwrap().clone();
    assert!(requested.iter().any(|t| t == "/hop"), "{requested:?}");
    assert!(!requested.iter().any(|t| t.starts_with("/logout")), "{requested:?}");
    let logouts = skipped.lock().unwrap().iter().filter(|(_, r)| *r == "logout").count();
    assert_eq!(logouts, 1, "{:?}", skipped.lock().unwrap());
}

#[tokio::test]
async fn a_db_named_sqli_finding_comes_through_the_full_audit() {
    // The vulnerable /search endpoint errors with a MySQL banner, so the audit reports the SQLi
    // finding named by its database engine ("SQL injection – MySQL").
    let port = start_vulnerable_origin().await;
    let (proxy, _events) = Proxy::new();
    let url = format!("http://127.0.0.1:{port}/search?q=x");

    let audit = audit_one_rule(
        &proxy,
        &url,
        gulpsuite::scanner::profile::Tier::Lightweight,
        active::sql_injection(),
    )
    .await;

    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.name == "SQL injection \u{2013} MySQL" && f.severity == Severity::High),
        "expected a MySQL-named SQL injection finding, got {:?}",
        audit.findings.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn persistent_xss_is_found_when_a_marker_surfaces_on_another_page() {
    // A marker submitted to /post is stored and later rendered unescaped on /board. The Deep-tier
    // audit injects the marker, and the post-audit re-fetch pass finds it surfaced on /board.
    let port = start_stored_xss_origin().await;
    let (proxy, _events) = Proxy::new();
    let submit = format!("http://127.0.0.1:{port}/post?comment=1");
    let board = format!("http://127.0.0.1:{port}/board");
    let profile =
        gulpsuite::scanner::profile::ScanProfile::for_tier(gulpsuite::scanner::profile::Tier::Deep);

    let (tx, rx) = std::sync::mpsc::channel();
    gulpsuite::scanner::run_audit_for_test(&proxy, &[submit.clone(), board.clone()], &profile, tx)
        .await;

    // Collect every finding streamed on Live updates (the stored-XSS pass emits there).
    let mut persistent = Vec::new();
    while let Ok(u) = rx.try_recv() {
        if let gulpsuite::ui::panels::scanner::ScanUpdate::Live { findings, .. } = u {
            persistent.extend(findings);
        }
    }

    let stored: Vec<_> = persistent
        .iter()
        .filter(|f| f.name == "Cross-site scripting (persistent)")
        .collect();
    assert_eq!(
        stored.len(),
        1,
        "exactly one stored-XSS finding expected, got {:?}",
        persistent.iter().map(|f| (&f.name, &f.url)).collect::<Vec<_>>()
    );
    let finding = stored[0];
    assert_eq!(finding.severity, Severity::High);
    assert!(
        finding.url.ends_with("/board"),
        "the finding must be reported on the page where the marker surfaced, got {}",
        finding.url
    );
    assert_eq!(finding.parameter.as_deref(), Some("comment"));
    assert!(
        finding.confidence.contains("/post"),
        "the finding should note the submitting address, got {}",
        finding.confidence
    );
}

#[tokio::test]
async fn escaped_storage_produces_no_persistent_xss_finding() {
    // The marker is stored, but /safeboard renders it HTML-escaped, so the payload cannot execute
    // and must NOT be reported — the regression guard for the escaped-storage false positive.
    let port = start_stored_xss_origin().await;
    let (proxy, _events) = Proxy::new();
    let submit = format!("http://127.0.0.1:{port}/post?comment=1");
    let safeboard = format!("http://127.0.0.1:{port}/safeboard");
    let profile =
        gulpsuite::scanner::profile::ScanProfile::for_tier(gulpsuite::scanner::profile::Tier::Deep);

    let (tx, rx) = std::sync::mpsc::channel();
    gulpsuite::scanner::run_audit_for_test(
        &proxy,
        &[submit.clone(), safeboard.clone()],
        &profile,
        tx,
    )
    .await;

    let mut persistent = Vec::new();
    while let Ok(u) = rx.try_recv() {
        if let gulpsuite::ui::panels::scanner::ScanUpdate::Live { findings, .. } = u {
            persistent.extend(findings);
        }
    }
    assert!(
        persistent
            .iter()
            .all(|f| f.name != "Cross-site scripting (persistent)"),
        "escaped storage must not be reported as stored XSS, got {:?}",
        persistent.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn a_cookie_set_on_first_visit_is_sent_on_later_requests() {
    // `/` sets `visited=1`; `/next` reflects `q` only to a visitor that carries the cookie, and
    // shows a constant page to anyone else.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 16384];
                let Ok(n) = socket.read(&mut buf).await else {
                    return;
                };
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = request
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_string();
                let visited = request.lines().any(|line| {
                    line.to_ascii_lowercase().starts_with("cookie:") && line.contains("visited=1")
                });
                let response = if target.starts_with("/next") {
                    if visited {
                        let q = percent_decode(target.split("q=").nth(1).unwrap_or(""));
                        http(200, "text/html", &format!("<div>you said {q}</div>"))
                    } else {
                        http(200, "text/html", "<p>start at the home page</p>")
                    }
                } else {
                    let body = "<a href=\"/next?q=hello\">next</a>";
                    format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: visited=1; Path=/\r\nContent-Type: text/html\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });

    let (proxy, _events) = Proxy::new();
    let gate = gulpsuite::scanner::pause::PauseGate::new();
    let session = Arc::new(ScanSession::new(
        proxy.clone(),
        LoginMethod::None,
        gate.clone(),
    ));
    let coverage = crawler::crawl(
        &format!("http://127.0.0.1:{port}/"),
        &Scope::for_host("127.0.0.1"),
        &session,
        &|_| {},
        &gate,
    )
    .await;
    let next = coverage
        .pages
        .iter()
        .map(|(url, _)| url.clone())
        .find(|url| url.contains("/next"))
        .expect("the crawl reaches /next");

    let profile = gulpsuite::scanner::profile::ScanProfile::for_tier(
        gulpsuite::scanner::profile::Tier::Balanced,
    );
    let (tx, _rx) = std::sync::mpsc::channel();
    let ctx = gulpsuite::scanner::AuditCtx {
        proxy: &proxy,
        session: &session,
        pause_gate: &gate,
        concurrency: 4,
        delay_ms: 0,
        tx: &tx,
        markers: None,
    };
    let audit = gulpsuite::scanner::audit_one_address(
        &ctx,
        &next,
        &profile,
        &[active::cross_site_scripting()],
    )
    .await;

    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.name == "Cross-site scripting (reflected)" && f.url.contains("/next")),
        "the cookie from the first visit must reach /next, got {:?}",
        audit
            .findings
            .iter()
            .map(|f| (&f.name, &f.url))
            .collect::<Vec<_>>()
    );
}

/// An origin that counts every request it receives.
async fn start_counting_origin() -> (u16, Arc<std::sync::atomic::AtomicU64>) {
    let hits = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break };
            let counter = counter.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 16384];
                let Ok(n) = socket.read(&mut buf).await else { return };
                if n == 0 {
                    return;
                }
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = socket.write_all(http(200, "text/html", "<p>ok</p>").as_bytes()).await;
            });
        }
    });
    (port, hits)
}

#[tokio::test]
async fn a_paused_scan_sends_no_requests() {
    use std::sync::atomic::Ordering;
    let (port, hits) = start_counting_origin().await;
    let (proxy, _e) = Proxy::new();
    let gate = gulpsuite::scanner::pause::PauseGate::new();
    gate.pause();
    let url = format!("http://127.0.0.1:{port}/search?q=x");
    let profile = gulpsuite::scanner::profile::ScanProfile::for_tier(
        gulpsuite::scanner::profile::Tier::Fast,
    );
    let (tx, _rx) = std::sync::mpsc::channel();
    let g = gate.clone();
    let task = tokio::spawn(async move {
        gulpsuite::scanner::run_audit_with_pause_for_test(&proxy, &[url], &profile, g, tx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0, "a paused scan must send nothing");
    gate.resume();
    let finished = tokio::time::timeout(std::time::Duration::from_secs(20), task).await;
    assert!(finished.is_ok(), "the scan finishes once resumed");
    assert!(hits.load(Ordering::SeqCst) > 0, "resuming lets probes through");
}

#[tokio::test]
async fn a_paused_crawl_fetches_nothing() {
    use std::sync::atomic::Ordering;
    let (port, hits) = start_counting_origin().await;
    let (proxy, _e) = Proxy::new();
    let gate = gulpsuite::scanner::pause::PauseGate::new();
    gate.pause();
    let scope = Scope::for_host("127.0.0.1");
    let g = gate.clone();
    let task = tokio::spawn(async move {
        let session = ScanSession::new(proxy, LoginMethod::None, g.clone());
        crawler::crawl(
            &format!("http://127.0.0.1:{port}/"),
            &scope,
            &session,
            &|_| {},
            &g,
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0, "a paused crawl must fetch nothing");
    gate.resume();
    let coverage = tokio::time::timeout(std::time::Duration::from_secs(10), task)
        .await
        .expect("crawl finishes once resumed")
        .unwrap();
    assert!(coverage.requests_made > 0 && hits.load(Ordering::SeqCst) > 0);
}

/// A site whose search page is a plain `method="get"` form, the most common reflected-XSS shape.
/// `/search` reflects `q` unescaped on GET and refuses POST, as a real GET-only endpoint does.
async fn start_get_search_form_origin() -> u16 {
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
                let first = request.lines().next().unwrap_or("").to_string();
                let method = first.split_whitespace().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/").to_string();
                let response = if target.starts_with("/search") && method == "GET" {
                    let q = target.split("q=").nth(1).unwrap_or("").split('&').next().unwrap_or("");
                    let q = percent_decode(&q.replace('+', " "));
                    http(200, "text/html", &format!("<html><body><p>Results for {q}</p></body></html>"))
                } else if target.starts_with("/search") {
                    http(405, "text/plain", "use GET")
                } else {
                    http(200, "text/html",
                        "<html><body><form action=\"/search\" method=\"get\">\
                         <input type=\"text\" name=\"q\" value=\"\">\
                         <input type=\"hidden\" name=\"lang\" value=\"en\">\
                         <input type=\"submit\" value=\"Search\"></form></body></html>")
                };
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            });
        }
    });
    port
}

#[tokio::test]
async fn reflected_xss_behind_a_get_search_form_is_found() {
    // GitHub issue #3: "even standard XSS detection does not work". A GET form must be submitted
    // as GET with its other fields in the query string; posting it gets refused and hides the XSS.
    let port = start_get_search_form_origin().await;
    let (proxy, _events) = Proxy::new();
    let url = format!("http://127.0.0.1:{port}/");

    let audit = audit_one_rule(
        &proxy,
        &url,
        gulpsuite::scanner::profile::Tier::Lightweight,
        active::cross_site_scripting(),
    )
    .await;

    let xss = audit
        .findings
        .iter()
        .find(|f| f.name == "Cross-site scripting (reflected)")
        .unwrap_or_else(|| panic!("reflected XSS behind a GET form was missed: {:?}", audit.findings));
    assert_eq!(xss.parameter.as_deref(), Some("q"));
}
