//! The vulnerability scanner: crawl a target, analyse what comes back, and inject test payloads.
//!
//! Three stages, each usable on its own:
//!   * [`crawler`] walks links and forms from a seed URL within a scope.
//!   * [`passive`] inspects a response that was fetched anyway and reports what it can prove.
//!   * [`active`] sends test payloads into parameters and forms and infers from the difference.
//!
//! Every check reports [`Finding`]s with the evidence that triggered them, because a scanner that
//! cannot show its working is a scanner nobody trusts.

pub mod active;
pub mod crawler;
pub mod http;
pub mod js_crawl;
pub mod login_form;
pub mod nuclei;
pub mod passive;
pub mod pause;
pub mod profile;
pub mod retirejs_data;
pub mod session;

use std::collections::BTreeMap;

/// How confident we are and how bad it is.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

/// One confirmed issue.
#[derive(Clone, Debug)]
pub struct Finding {
    pub name: String,
    pub severity: Severity,
    /// Where it was found.
    pub url: String,
    /// Which parameter, if any.
    pub parameter: Option<String>,
    /// The literal evidence: a header, a marker echoed back, a file path.
    pub evidence: String,
    /// How the check decided, in words a human can check.
    pub confidence: String,
}

impl Finding {
    pub fn new(
        name: &str,
        severity: Severity,
        url: &str,
        parameter: Option<String>,
        evidence: &str,
        confidence: &str,
    ) -> Self {
        Finding {
            name: name.to_string(),
            severity,
            url: url.to_string(),
            parameter,
            evidence: evidence.to_string(),
            confidence: confidence.to_string(),
        }
    }
}

/// What a crawl or scan has reached so far.
#[derive(Default, Clone)]
pub struct Coverage {
    /// URL -> status code, in discovery order.
    pub pages: Vec<(String, u16)>,
    pub requests_made: usize,
    pub findings: Vec<Finding>,
}

impl Coverage {
    pub fn hosts(&self) -> BTreeMap<String, usize> {
        let mut out = BTreeMap::new();
        for (url, _) in &self.pages {
            let host = split(url).map(|(h, _)| h).unwrap_or_default();
            *out.entry(host).or_default() += 1;
        }
        out
    }

    pub fn by_severity(&self) -> [(Severity, usize); 4] {
        let mut counts = [(Severity::High, 0), (Severity::Medium, 0), (Severity::Low, 0), (Severity::Info, 0)];
        for finding in &self.findings {
            let slot = counts.iter_mut().find(|(s, _)| *s == finding.severity);
            if let Some(slot) = slot {
                slot.1 += 1;
            }
        }
        counts
    }
}

/// Splits a scope field on commas, whitespace, or newlines, dropping empties.
fn split_entries(text: &str) -> Vec<&str> {
    text.split([',', ' ', '\t', '\n', '\r'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// True when `host` is `pattern`, treating a leading `.` as "this host or any subdomain of it".
fn host_matches(host: &str, pattern: &str) -> bool {
    match pattern.strip_prefix('.') {
        Some(base) => host == base || host.ends_with(pattern),
        None => host == pattern,
    }
}

/// Which hosts a scan is allowed to touch.
#[derive(Clone, Debug)]
pub struct Scope {
    /// Hosts (or host prefixes) that are in scope. Empty means "whatever we crawl".
    pub hosts: Vec<String>,
    pub include_subdomains: bool,
    pub max_depth: usize,
    pub max_pages: usize,
    /// Paths that must match, e.g. `/api/`. Empty means every path.
    pub path_prefixes: Vec<String>,
    /// Hosts explicitly out of scope. Checked after the include list, so it always wins.
    pub excluded_hosts: Vec<String>,
    /// Paths explicitly out of scope, e.g. `/logout`. Wins over `path_prefixes`.
    pub excluded_path_prefixes: Vec<String>,
}

impl Default for Scope {
    fn default() -> Self {
        Scope {
            hosts: Vec::new(),
            include_subdomains: true,
            max_depth: 3,
            max_pages: 200,
            path_prefixes: Vec::new(),
            excluded_hosts: Vec::new(),
            excluded_path_prefixes: Vec::new(),
        }
    }
}

impl Scope {
    pub fn for_host(host: &str) -> Self {
        Scope {
            hosts: vec![host.to_ascii_lowercase()],
            ..Default::default()
        }
    }

    /// True when the URL is inside the scope. `depth` is checked by the caller against `max_depth`.
    pub fn allows(&self, url: &str) -> bool {
        let Some((host, path)) = split(url) else {
            return false;
        };
        if !self.allows_host(&host) {
            return false;
        }
        // Exclusions are checked before the path includes, so an exclude always beats an include.
        if self.excluded_path_prefixes.iter().any(|prefix| path.starts_with(prefix)) {
            return false;
        }
        if self.path_prefixes.is_empty() {
            return true;
        }
        self.path_prefixes.iter().any(|prefix| path.starts_with(prefix))
    }

    /// True when the host is inside the scope, whatever the path: the check for something that
    /// names only a host, such as a proxy `CONNECT`.
    pub fn allows_host(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        let host_ok = if self.hosts.is_empty() {
            true
        } else if self.include_subdomains {
            self.hosts
                .iter()
                .any(|allowed| host == *allowed || host.ends_with(&format!(".{allowed}")))
        } else {
            self.hosts.iter().any(|allowed| host == *allowed)
        };
        // An excluded host always wins over an included one.
        host_ok && !self.excluded_hosts.iter().any(|denied| host_matches(&host, denied))
    }

    /// Builds a scope from the Target panel's two free-text fields.
    ///
    /// Entries are separated by commas, whitespace, or newlines. A leading `-.` in the include
    /// list turns off subdomain matching, and a `*` host means "anything not excluded".
    pub fn from_spec(include: &str, exclude: &str, max_depth: usize, max_pages: usize) -> Self {
        let mut scope = Scope { max_depth, max_pages, ..Default::default() };
        for entry in split_entries(include) {
            match entry.strip_prefix("-.host:") {
                Some(rest) => {
                    scope.include_subdomains = false;
                    scope.hosts.push(rest.to_ascii_lowercase());
                }
                None => match entry.strip_prefix("/path:") {
                    Some(rest) => scope.path_prefixes.push(rest.to_ascii_lowercase()),
                    None => scope.hosts.push(entry.to_ascii_lowercase()),
                },
            }
        }
        for entry in split_entries(exclude) {
            match entry.strip_prefix("/path:") {
                Some(rest) => scope.excluded_path_prefixes.push(rest.to_ascii_lowercase()),
                None => scope.excluded_hosts.push(entry.to_ascii_lowercase()),
            }
        }
        if scope.hosts.iter().any(|h| h == "*") {
            scope.hosts.clear();
        }
        scope
    }
}

/// Splits an absolute URL into host and path, ignoring anything malformed.
pub fn split(url: &str) -> Option<(String, String)> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if authority.is_empty() {
        return None;
    }
    let path = rest[authority.len()..].split(['?', '#']).next().unwrap_or("/");
    let host = authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(authority);
    Some((host.to_string(), if path.is_empty() { "/".into() } else { path.to_string() }))
}

/// The host and port a request should be dialled on.
pub fn endpoint(url: &str) -> Option<(String, u16, bool)> {
    let tls = url.starts_with("https://");
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if authority.is_empty() {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.to_string(), port),
            Err(_) => (authority.to_string(), if tls { 443 } else { 80 }),
        },
        None => (authority.to_string(), if tls { 443 } else { 80 }),
    };
    Some((host, port, tls))
}

/// What auditing one address cost and found, for the caller to merge into the run totals.
pub struct AddressAudit {
    pub findings: Vec<Finding>,
    pub requests: u64,
    pub network_errors: u64,
    pub issues: usize,
    pub rule_results: Vec<crate::ui::panels::scanner::RuleResult>,
}

/// What one probe task concluded.
struct ProbeOut {
    network_error: bool,
    finding: Option<Finding>,
}

/// The shared I/O context an audit needs: where to send probes, the pause gate to honour, how much
/// concurrency and delay to apply, and the channel to report progress on.
pub struct AuditCtx<'a> {
    pub proxy: &'a crate::proxy::Proxy,
    /// Every audit request goes through the scan session (its cookie jar and session check). An
    /// `Arc` because probes run on spawned tasks.
    pub session: &'a std::sync::Arc<crate::scanner::session::ScanSession>,
    pub pause_gate: &'a crate::scanner::pause::PauseGate,
    pub concurrency: usize,
    pub delay_ms: u64,
    pub tx: &'a std::sync::mpsc::Sender<crate::ui::panels::scanner::ScanUpdate>,
    /// Shared log the persistent-XSS rule writes its injected markers into, hunted for later by
    /// [`refetch_for_stored_markers`]. `None` disables marker collection (so the persistent pass
    /// does nothing), which is how callers that never re-fetch opt out.
    pub markers: Option<&'a crate::scanner::active::MarkerLog>,
}

/// Build an [`AuditItemUpdate`](crate::ui::panels::scanner::AuditItemUpdate), splitting host/path
/// from `url`. The one place the struct is constructed, shared by the seam and the real scan loop.
#[allow(clippy::too_many_arguments)]
pub fn audit_item_update(
    url: &str,
    insertion_points: usize,
    rules_run: usize,
    rules_total: usize,
    requests: u64,
    network_errors: u64,
    issues: usize,
    status: crate::ui::panels::scanner::AuditStatus,
    rule_results: Vec<crate::ui::panels::scanner::RuleResult>,
) -> crate::ui::panels::scanner::AuditItemUpdate {
    let (host, path) = split(url).unwrap_or_else(|| (String::new(), "/".to_string()));
    crate::ui::panels::scanner::AuditItemUpdate {
        url: url.to_string(),
        host,
        path,
        insertion_points,
        rules_run,
        rules_total,
        requests,
        network_errors,
        issues,
        status,
        rule_results,
    }
}

/// How many of a time/boolean rule's ordered templates (or pairs) to send at a given strength, so
/// the `Payloads` strength grouping is honoured instead of always running every one: Low sends the
/// first (cheapest, most common) template, Medium two, High three, and Insane every template.
/// Capped at `total` so a rule with few templates is never over-indexed.
fn strength_template_count(strength: crate::scanner::profile::Strength, total: usize) -> usize {
    use crate::scanner::profile::Strength;
    let wanted = match strength {
        Strength::Low => 1,
        Strength::Medium => 2,
        Strength::High => 3,
        Strength::Insane => total,
    };
    wanted.min(total)
}

/// Audit the profile-gated insertion points of ONE address against `checks`, given its already
/// fetched `baseline`. This is the single aggregator both the testable seam and the real scan loop
/// run through, so the path that fills `rule_results` is the one the tests exercise.
///
/// Emits an [`AuditItemUpdate`](crate::ui::panels::scanner::AuditItemUpdate) as the address moves
/// `Auditing -> Done` (intermediate `Auditing` updates rate-limited to about one per 250 ms); the
/// `Done` item carries `rules_run == checks.len()` and one [`RuleResult`] per check. Probes within a
/// rule run concurrently up to `ctx.concurrency`, each waiting on `ctx.pause_gate` before it is sent.
/// `prior_requests`/`prior_errors` fold in the baseline the caller already spent. Returns the
/// findings and counters so the caller can merge them into the overall scan.
///
/// [`RuleResult`]: crate::ui::panels::scanner::RuleResult
pub async fn audit_address_insertion_points(
    ctx: &AuditCtx<'_>,
    url: &str,
    baseline: &crate::scanner::http::Response,
    profile: &crate::scanner::profile::ScanProfile,
    checks: &[crate::scanner::active::Check],
    prior_requests: u64,
    prior_errors: u64,
) -> AddressAudit {
    let points = page_points(ctx.session, url, &baseline.body, profile);
    audit_points(
        ctx,
        url,
        baseline,
        points,
        profile,
        checks,
        prior_requests,
        prior_errors,
    )
    .await
}

/// The insertion points a page offers (see [`crawler::injection_points`]), without the session's
/// own (its cookies, anti-forgery fields, the login form), capped at the profile's per-page limit.
pub fn page_points(
    session: &crate::scanner::session::ScanSession,
    url: &str,
    body: &str,
    profile: &crate::scanner::profile::ScanProfile,
) -> Vec<crate::scanner::active::InjectionPoint> {
    let points = crawler::injection_points(url, body, &profile.insertion_points);
    session_safe_points(session, points, profile)
}

/// `points` without the session's own (never fuzz its cookies, anti-forgery fields or the login
/// form), capped at the profile's per-page limit.
pub fn session_safe_points(
    session: &crate::scanner::session::ScanSession,
    points: Vec<crate::scanner::active::InjectionPoint>,
    profile: &crate::scanner::profile::ScanProfile,
) -> Vec<crate::scanner::active::InjectionPoint> {
    let mut points = crate::scanner::session::filter_session_points(
        points,
        &session.session_cookie_names(),
        &session.login_targets(),
        &session.login_fields(),
    );
    if let Some(cap) = profile.max_points_per_page {
        points.truncate(cap);
    }
    points
}

/// What makes two insertion points the same probe target: how the value travels, the verb, the
/// URL without its query, and the parameter name. Other parameters' values do not count.
pub fn point_key(point: &crate::scanner::active::InjectionPoint) -> String {
    use crate::scanner::active::InjectionMethod;
    let verb = point.http_method.as_deref().unwrap_or(match point.method {
        InjectionMethod::Form | InjectionMethod::JsonField => "POST",
        _ => "GET",
    });
    let url = point.url.split(['?', '#']).next().unwrap_or_default();
    format!(
        "{:?} {} {url} {}",
        point.method,
        verb.to_ascii_uppercase(),
        point.name
    )
}

/// As [`audit_address_insertion_points`], with the insertion points given: the scan uses it for
/// the requests the browser crawl recorded, whose points come from the request rather than from
/// a page.
#[allow(clippy::too_many_arguments)]
pub async fn audit_points(
    ctx: &AuditCtx<'_>,
    url: &str,
    baseline: &crate::scanner::http::Response,
    points: Vec<crate::scanner::active::InjectionPoint>,
    profile: &crate::scanner::profile::ScanProfile,
    checks: &[crate::scanner::active::Check],
    prior_requests: u64,
    prior_errors: u64,
) -> AddressAudit {
    use crate::ui::panels::scanner::{AuditStatus, RuleOutcome, RuleResult, ScanUpdate};

    let rules_total = checks.len();
    let insertion_points = points.len();

    let mut requests = prior_requests;
    let mut network_errors = prior_errors;

    let _ = ctx.tx.send(ScanUpdate::AuditItem(audit_item_update(
        url,
        insertion_points,
        0,
        rules_total,
        requests,
        network_errors,
        0,
        AuditStatus::Auditing,
        Vec::new(),
    )));

    let baseline = std::sync::Arc::new(baseline.clone());
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(ctx.concurrency.max(1)));
    let mut rule_results: Vec<RuleResult> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut rules_run = 0usize;
    let mut last_emit = std::time::Instant::now();
    // A timing baseline for this address (median of 3 unmodified requests), measured once the first
    // time a time-based rule needs it and reused across every time-based probe. `baseline_attempted`
    // distinguishes "not yet measured" from "measured but unavailable" so a failed baseline does not
    // silently fall back to 0 and mislead the delay thresholds.
    let mut baseline_ms: Option<u64> = None;
    let mut baseline_attempted = false;

    for check in checks {
        // A stopped scan runs no further rule.
        if ctx.pause_gate.is_stopped() {
            break;
        }
        let mut rule_requests: u64 = 0;
        let mut rule_errors: u64 = 0;
        let mut rule_findings = 0usize;
        let outcome: RuleOutcome;

        match check.detection {
            // Single-response signal rules: the existing concurrent probe-and-diff path.
            crate::scanner::active::Detection::Signal(_) => {
                let mut tasks = Vec::new();
                let tier_skipped = !profile.tier.includes(check.min_tier);
                let signal_payloads = signal_payloads_for(&check, profile);
                for point in &points {
                    for &payload in &signal_payloads {
                        if ctx.pause_gate.is_stopped() {
                            break;
                        }
                        let Some((h, p, tls, request)) = point.request(payload) else {
                            continue;
                        };
                        let Ok(permit) = sem.clone().acquire_owned().await else {
                            continue;
                        };
                        let session = ctx.session.clone();
                        let pause_gate = ctx.pause_gate.clone();
                        let delay_ms = ctx.delay_ms;
                        let check = check.clone();
                        let url = url.to_string();
                        let param = point.name.clone();
                        let baseline = baseline.clone();
                        tasks.push(tokio::spawn(async move {
                            let _permit = permit;
                            // Hold at the gate before every probe is sent; a paused scan sends nothing.
                            if !pause_gate.wait().await {
                                // Stopped: this probe is never sent.
                                return ProbeOut { network_error: false, finding: None };
                            }
                            if delay_ms > 0 {
                                tokio::time::sleep(std::time::Duration::from_millis(
                                    delay_ms.min(2_000),
                                ))
                                .await;
                            }
                            match session.send(&h, p, &request, tls, 8_000).await {
                                Ok((_, text)) => {
                                    let response = crate::scanner::http::parse_response(&text);
                                    let finding = crate::scanner::active::evaluate_against_baseline(
                                        &check, &url, &param, payload, &baseline, &response,
                                    );
                                    ProbeOut { network_error: false, finding }
                                }
                                Err(_) => ProbeOut { network_error: true, finding: None },
                            }
                        }));
                    }
                }

                for handle in tasks {
                    rule_requests += 1;
                    requests += 1;
                    match handle.await {
                        Ok(out) => {
                            if out.network_error {
                                rule_errors += 1;
                                network_errors += 1;
                            }
                            if let Some(finding) = out.finding {
                                let duplicate = findings.iter().any(|existing| {
                                    existing.name == finding.name
                                        && existing.url == finding.url
                                        && existing.parameter == finding.parameter
                                });
                                if !duplicate {
                                    rule_findings += 1;
                                    findings.push(finding);
                                }
                            }
                        }
                        Err(_) => {
                            rule_errors += 1;
                            network_errors += 1;
                        }
                    }
                }

                outcome = if tier_skipped {
                    RuleOutcome::SkippedByThreshold
                } else if rule_findings > 0 {
                    RuleOutcome::Issue
                } else if rule_requests > 0 && rule_requests == rule_errors {
                    RuleOutcome::Error
                } else {
                    RuleOutcome::NoIssue
                };
            }

            // Time-based rules: gated on the profile, each probe confirmed by the four-step
            // fast/slow/fast/slow pattern so a merely slow server is not reported.
            crate::scanner::active::Detection::TimeDelay { build } => {
                if !profile.time_based {
                    outcome = RuleOutcome::SkippedByThreshold;
                } else {
                    // Establish the timing baseline once for this address: the median of up to three
                    // unmodified requests, so a single slow sample does not inflate the threshold.
                    if !baseline_attempted {
                        baseline_attempted = true;
                        if let Some((bh, bp, btls, braw)) =
                            crate::scanner::active::InjectionPoint::baseline_request(url)
                        {
                            let mut samples: Vec<u64> = Vec::new();
                            for _ in 0..3 {
                                if !ctx.pause_gate.wait().await {
                                    break;
                                }
                                if ctx.delay_ms > 0 {
                                    tokio::time::sleep(std::time::Duration::from_millis(
                                        ctx.delay_ms.min(2_000),
                                    ))
                                    .await;
                                }
                                let start = std::time::Instant::now();
                                let r = ctx.session.send(&bh, bp, &braw, btls, 8_000).await;
                                rule_requests += 1;
                                requests += 1;
                                match r {
                                    Ok(_) => samples.push(start.elapsed().as_millis() as u64),
                                    Err(_) => {
                                        rule_errors += 1;
                                        network_errors += 1;
                                    }
                                }
                            }
                            if !samples.is_empty() {
                                samples.sort_unstable();
                                baseline_ms = Some(samples[samples.len() / 2]);
                            }
                        }
                    }

                    if let Some(base_ms) = baseline_ms {
                        let delay_ms = ctx.delay_ms;
                        let templates_total = (build)(5).len();
                        let limit = strength_template_count(profile.strength, templates_total);
                        let sent = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                        let failed = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                        for point in &points {
                            for i in 0..limit {
                                let session = ctx.session.clone();
                                let pause_gate = ctx.pause_gate.clone();
                                let point_c = point.clone();
                                let sent_c = sent.clone();
                                let failed_c = failed.clone();
                                let confirmed = crate::scanner::active::confirm_time_delay(
                                    base_ms,
                                    move |secs| {
                                        let session = session.clone();
                                        let pause_gate = pause_gate.clone();
                                        let point = point_c.clone();
                                        let sent_c = sent_c.clone();
                                        let failed_c = failed_c.clone();
                                        async move {
                                            let payloads = (build)(secs);
                                            let payload = payloads.get(i)?.clone();
                                            let (h, p, tls, request) = point.request(&payload)?;
                                            if !pause_gate.wait().await {
                                                return None;
                                            }
                                            if delay_ms > 0 {
                                                tokio::time::sleep(
                                                    std::time::Duration::from_millis(
                                                        delay_ms.min(2_000),
                                                    ),
                                                )
                                                .await;
                                            }
                                            sent_c
                                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                            let timeout = (secs as u64 + 8) * 1_000;
                                            let start = std::time::Instant::now();
                                            match session.send(&h, p, &request, tls, timeout).await
                                            {
                                                Ok(_) => Some(start.elapsed().as_millis() as u64),
                                                Err(_) => {
                                                    failed_c.fetch_add(
                                                        1,
                                                        std::sync::atomic::Ordering::SeqCst,
                                                    );
                                                    None
                                                }
                                            }
                                        }
                                    },
                                )
                                .await;
                                if confirmed {
                                    let evidence =
                                        (build)(5).get(i).cloned().unwrap_or_default();
                                    let finding = Finding::new(
                                        check.name,
                                        check.severity,
                                        url,
                                        Some(point.name.clone()),
                                        &evidence,
                                        check.explain,
                                    );
                                    let duplicate = findings.iter().any(|existing| {
                                        existing.name == finding.name
                                            && existing.url == finding.url
                                            && existing.parameter == finding.parameter
                                    });
                                    if !duplicate {
                                        rule_findings += 1;
                                        findings.push(finding);
                                    }
                                    // Stop templates for THIS point only; keep checking the others
                                    // so every vulnerable parameter is reported.
                                    break;
                                }
                            }
                        }
                        let s = sent.load(std::sync::atomic::Ordering::SeqCst);
                        let f = failed.load(std::sync::atomic::Ordering::SeqCst);
                        rule_requests += s;
                        requests += s;
                        rule_errors += f;
                        network_errors += f;
                        outcome = if rule_findings > 0 {
                            RuleOutcome::Issue
                        } else if rule_requests > 0 && rule_requests == rule_errors {
                            RuleOutcome::Error
                        } else {
                            RuleOutcome::NoIssue
                        };
                    } else {
                        // No usable timing baseline: do not scan with a bogus zero baseline, which
                        // would mislead the delay thresholds. Report the rule as Error.
                        outcome = RuleOutcome::Error;
                    }
                }
            }

            // Boolean rules: gated on the profile, confirmed by a true/false/true comparison that
            // rejects pages whose body changes on every request.
            crate::scanner::active::Detection::BooleanPair { pairs } => {
                if !profile.boolean_pairs {
                    outcome = RuleOutcome::SkippedByThreshold;
                } else {
                    let delay_ms = ctx.delay_ms;
                    let pair_limit = strength_template_count(profile.strength, pairs.len());
                    let sent = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                    let failed = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                    for point in &points {
                        for &(true_cond, false_cond) in pairs.iter().take(pair_limit) {
                            let make_send = |cond: &'static str| {
                                let session = ctx.session.clone();
                                let pause_gate = ctx.pause_gate.clone();
                                let point = point.clone();
                                let sent_c = sent.clone();
                                let failed_c = failed.clone();
                                move || {
                                    let session = session.clone();
                                    let pause_gate = pause_gate.clone();
                                    let point = point.clone();
                                    let sent_c = sent_c.clone();
                                    let failed_c = failed_c.clone();
                                    async move {
                                        let (h, p, tls, request) = point.request(cond)?;
                                        if !pause_gate.wait().await {
                                            return None;
                                        }
                                        if delay_ms > 0 {
                                            tokio::time::sleep(std::time::Duration::from_millis(
                                                delay_ms.min(2_000),
                                            ))
                                            .await;
                                        }
                                        sent_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                        match session.send(&h, p, &request, tls, 8_000).await {
                                            Ok((_, text)) => Some(
                                                crate::scanner::http::parse_response(&text).body,
                                            ),
                                            Err(_) => {
                                                failed_c.fetch_add(
                                                    1,
                                                    std::sync::atomic::Ordering::SeqCst,
                                                );
                                                None
                                            }
                                        }
                                    }
                                }
                            };
                            let confirmed = crate::scanner::active::confirm_boolean(
                                &baseline.body,
                                true_cond,
                                make_send(true_cond),
                                make_send(false_cond),
                            )
                            .await;
                            if confirmed {
                                let evidence = format!("{true_cond} / {false_cond}");
                                let finding = Finding::new(
                                    check.name,
                                    check.severity,
                                    url,
                                    Some(point.name.clone()),
                                    &evidence,
                                    check.explain,
                                );
                                let duplicate = findings.iter().any(|existing| {
                                    existing.name == finding.name
                                        && existing.url == finding.url
                                        && existing.parameter == finding.parameter
                                });
                                if !duplicate {
                                    rule_findings += 1;
                                    findings.push(finding);
                                }
                                // Stop pairs for THIS point only; keep checking other parameters.
                                break;
                            }
                        }
                    }
                    let s = sent.load(std::sync::atomic::Ordering::SeqCst);
                    let f = failed.load(std::sync::atomic::Ordering::SeqCst);
                    rule_requests += s;
                    requests += s;
                    rule_errors += f;
                    network_errors += f;
                    outcome = if rule_findings > 0 {
                        RuleOutcome::Issue
                    } else if rule_requests > 0 && rule_requests == rule_errors {
                        RuleOutcome::Error
                    } else {
                        RuleOutcome::NoIssue
                    };
                }
            }

            // Persistent (stored) XSS: inject a unique marker at every insertion point and record
            // it in the shared marker log. The finding itself is raised later, by the re-fetch pass
            // in `refetch_for_stored_markers`, when a marker surfaces on a re-fetched page. Gated on
            // the rule's minimum tier (Deep) and on a marker log being present.
            crate::scanner::active::Detection::Marker { build } => {
                if !profile.tier.includes(check.min_tier) || ctx.markers.is_none() {
                    outcome = RuleOutcome::SkippedByThreshold;
                } else {
                    let collector = ctx.markers.unwrap();
                    for point in &points {
                        let token = crate::scanner::active::new_marker_token();
                        let payload = (build)(&token);
                        let Some((h, p, tls, request)) = point.request(&payload) else {
                            continue;
                        };
                        if !ctx.pause_gate.wait().await {
                            break;
                        }
                        if ctx.delay_ms > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(
                                ctx.delay_ms.min(2_000),
                            ))
                            .await;
                        }
                        rule_requests += 1;
                        requests += 1;
                        match ctx.session.send(&h, p, &request, tls, 8_000).await {
                            Ok(_) => {
                                if let Ok(mut log) = collector.lock() {
                                    let active = crate::scanner::active::active_marker_form(&payload)
                                        .to_string();
                                    log.push(crate::scanner::active::StoredMarker {
                                        token,
                                        url: url.to_string(),
                                        parameter: point.name.clone(),
                                        payload,
                                        active,
                                    });
                                }
                            }
                            Err(_) => {
                                rule_errors += 1;
                                network_errors += 1;
                            }
                        }
                    }
                    // Whether a marker surfaces is decided in the re-fetch pass, so submitting the
                    // markers is recorded as NoIssue here (Error only if every submit failed).
                    outcome = if rule_requests > 0 && rule_requests == rule_errors {
                        RuleOutcome::Error
                    } else {
                        RuleOutcome::NoIssue
                    };
                }
            }
        }

        rule_results.push(RuleResult {
            id: check.id,
            name: check.name.to_string(),
            requests: rule_requests,
            outcome,
        });
        rules_run += 1;

        // Rate-limit the intermediate progress to about one update per 250 ms per address.
        if last_emit.elapsed() >= std::time::Duration::from_millis(250) {
            let _ = ctx.tx.send(ScanUpdate::AuditItem(audit_item_update(
                url,
                insertion_points,
                rules_run,
                rules_total,
                requests,
                network_errors,
                findings.len(),
                AuditStatus::Auditing,
                rule_results.clone(),
            )));
            last_emit = std::time::Instant::now();
        }
    }

    let issues = findings.len();
    let _ = ctx.tx.send(ScanUpdate::AuditItem(audit_item_update(
        url,
        insertion_points,
        rules_run,
        rules_total,
        requests,
        network_errors,
        issues,
        AuditStatus::Done,
        rule_results.clone(),
    )));

    AddressAudit { findings, requests, network_errors, issues, rule_results }
}

/// Audit one address end to end: fetch its baseline, then run [`audit_address_insertion_points`].
/// Emits the leading `Queued` item itself; the aggregator emits `Auditing -> Done`.
pub async fn audit_one_address(
    ctx: &AuditCtx<'_>,
    url: &str,
    profile: &crate::scanner::profile::ScanProfile,
    checks: &[crate::scanner::active::Check],
) -> AddressAudit {
    use crate::ui::panels::scanner::{AuditStatus, ScanUpdate};

    let rules_total = checks.len();
    let _ = ctx.tx.send(ScanUpdate::AuditItem(audit_item_update(
        url, 0, 0, rules_total, 0, 0, 0, AuditStatus::Queued, Vec::new(),
    )));

    // A baseline we can diff every probe against. Without it there is nothing to audit. The login
    // page is never audited; the login fields sent to its form's action are filtered instead.
    let baseline_request = crate::scanner::active::InjectionPoint::baseline_request(url)
        .filter(|_| !ctx.session.is_login_page(url));
    let Some((b_host, b_port, b_tls, b_raw)) = baseline_request else {
        let _ = ctx.tx.send(ScanUpdate::AuditItem(audit_item_update(
            url, 0, 0, rules_total, 0, 0, 0, AuditStatus::Skipped, Vec::new(),
        )));
        return AddressAudit {
            findings: Vec::new(),
            requests: 0,
            network_errors: 0,
            issues: 0,
            rule_results: Vec::new(),
        };
    };
    // The baseline is a probe too: a paused scan sends nothing, not even this, and a stopped
    // one sends nothing more.
    if !ctx.pause_gate.wait().await {
        return AddressAudit {
            findings: Vec::new(),
            requests: 0,
            network_errors: 0,
            issues: 0,
            rule_results: Vec::new(),
        };
    }
    let baseline = match ctx
        .session
        .send(&b_host, b_port, &b_raw, b_tls, 8_000)
        .await
    {
        Ok((_, text)) => crate::scanner::http::parse_response(&text),
        Err(_) => {
            // No baseline means no probes, but the address is still accounted for.
            let _ = ctx.tx.send(ScanUpdate::AuditItem(audit_item_update(
                url, 0, rules_total, rules_total, 1, 1, 0, AuditStatus::Done, Vec::new(),
            )));
            return AddressAudit {
                findings: Vec::new(),
                requests: 1,
                network_errors: 1,
                issues: 0,
                rule_results: Vec::new(),
            };
        }
    };

    audit_address_insertion_points(ctx, url, &baseline, profile, checks, 1, 0).await
}

/// The persistent (stored) XSS re-fetch pass: after the audit has injected markers (via the
/// [`Marker`](crate::scanner::active::Detection::Marker) rule, which filled `markers`), fetch every
/// crawled page once more and search its body for any recorded marker. A marker that surfaces means
/// its payload was stored and is now served on this page, so a persistent-XSS finding is raised on
/// the page where it surfaced, noting the insertion point it was submitted through.
///
/// Each re-fetch waits on the pause gate and honours `ctx.delay_ms`, so a paused scan sends nothing.
/// At most one finding per (surfaced page, submitting address, parameter) is returned.
pub async fn refetch_for_stored_markers(
    ctx: &AuditCtx<'_>,
    pages: &[(String, u16)],
    markers: &crate::scanner::active::MarkerLog,
) -> Vec<Finding> {
    let recorded = match markers.lock() {
        Ok(log) => log.clone(),
        Err(_) => return Vec::new(),
    };
    if recorded.is_empty() {
        return Vec::new();
    }

    let mut findings: Vec<Finding> = Vec::new();
    let mut seen: std::collections::HashSet<(String, String, String)> =
        std::collections::HashSet::new();
    for (page_url, status) in pages {
        // Skip pages that never loaded or returned a client/server error: re-fetching an
        // unreachable or not-found page wastes a request and cannot surface a stored marker.
        if *status == 0 || *status >= 400 {
            continue;
        }
        // A page that reads as a logout or a destructive action is never requested again.
        if crate::scanner::js_crawl::page::never_follow(page_url) {
            continue;
        }
        let Some((h, p, tls, raw)) =
            crate::scanner::active::InjectionPoint::baseline_request(page_url)
        else {
            continue;
        };
        if !ctx.pause_gate.wait().await {
            break;
        }
        if ctx.delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(ctx.delay_ms.min(2_000))).await;
        }
        let Ok((_, text)) = ctx.session.send(&h, p, &raw, tls, 8_000).await else {
            continue;
        };
        let body = crate::scanner::http::parse_response(&text).body;
        for marker in crate::scanner::active::markers_found_in(&body, &recorded) {
            let key = (
                page_url.clone(),
                marker.url.clone(),
                marker.parameter.clone(),
            );
            if !seen.insert(key) {
                continue;
            }
            findings.push(Finding::new(
                "Cross-site scripting (persistent)",
                Severity::High,
                page_url,
                Some(marker.parameter.clone()),
                &marker.payload,
                &format!(
                    "A marker submitted through `{}` at {} surfaced unescaped on this page, so the payload is stored and served to visitors.",
                    marker.parameter, marker.url
                ),
            ));
        }
    }
    findings
}

/// Audit a list of addresses with the profile and stream [`ScanUpdate`] events on `tx`.
///
/// The testable seam: the UI scan loop and the end-to-end tests share the same aggregator
/// ([`audit_address_insertion_points`]), so the engine can be exercised without the UI. Runs every
/// [`active::all_checks`](crate::scanner::active::all_checks) rule. Emits per-address
/// [`AuditItem`](crate::ui::panels::scanner::ScanUpdate::AuditItem) progress plus running
/// [`Counters`](crate::ui::panels::scanner::ScanUpdate::Counters) as the totals change.
pub async fn run_audit_for_test(
    proxy: &crate::proxy::Proxy,
    urls: &[String],
    profile: &crate::scanner::profile::ScanProfile,
    tx: std::sync::mpsc::Sender<crate::ui::panels::scanner::ScanUpdate>,
) {
    run_audit_with_pause_for_test(
        proxy,
        urls,
        profile,
        crate::scanner::pause::PauseGate::new(),
        tx,
    )
    .await;
}

/// Like [`run_audit_for_test`], but every probe first awaits the supplied [`PauseGate`], so a
/// paused gate sends nothing until it is resumed. The seam the pause e2e drives.
pub async fn run_audit_with_pause_for_test(
    proxy: &crate::proxy::Proxy,
    urls: &[String],
    profile: &crate::scanner::profile::ScanProfile,
    gate: crate::scanner::pause::PauseGate,
    tx: std::sync::mpsc::Sender<crate::ui::panels::scanner::ScanUpdate>,
) {
    let checks = crate::scanner::active::all_checks();
    let markers: crate::scanner::active::MarkerLog =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let session = std::sync::Arc::new(crate::scanner::session::ScanSession::new(
        proxy.clone(),
        crate::scanner::session::LoginMethod::None,
        gate.clone(),
    ));
    let ctx = AuditCtx {
        proxy,
        session: &session,
        pause_gate: &gate,
        concurrency: 8,
        delay_ms: 0,
        tx: &tx,
        markers: Some(&markers),
    };
    let mut total_requests: u64 = 0;
    let mut total_errors: u64 = 0;
    let mut total_findings: usize = 0;
    for url in urls {
        let audit = audit_one_address(&ctx, url, profile, &checks).await;
        total_requests += audit.requests;
        total_errors += audit.network_errors;
        total_findings += audit.findings.len();
        let _ = tx.send(crate::ui::panels::scanner::ScanUpdate::Counters {
            requests: total_requests,
            network_errors: total_errors,
            findings: total_findings,
        });
    }

    // Persistent (stored) XSS re-fetch pass, Deep only: re-fetch every audited address and report a
    // finding wherever an injected marker now surfaces. Streamed on `ScanUpdate::Live` so callers
    // and the e2e test can observe the stored-XSS findings.
    if profile.tier.includes(crate::scanner::profile::Tier::Deep) {
        let pages: Vec<(String, u16)> = urls.iter().map(|u| (u.clone(), 200)).collect();
        let persistent = refetch_for_stored_markers(&ctx, &pages, &markers).await;
        if !persistent.is_empty() {
            total_findings += persistent.len();
            let _ = tx.send(crate::ui::panels::scanner::ScanUpdate::Live {
                status: format!("Stored XSS re-fetch: {} finding(s)", persistent.len()),
                completed: pages.len(),
                total: pages.len().max(1),
                page: None,
                findings: persistent,
            });
            let _ = tx.send(crate::ui::panels::scanner::ScanUpdate::Counters {
                requests: total_requests,
                network_errors: total_errors,
                findings: total_findings,
            });
        }
    }
}

/// A named custom scan configuration saved to the per-user data dir (`scan-configs.json`).
/// `tier` is the launcher preset index, `strength` 0..=3 (Low..Insane), `threshold` 0..=2 (Low..High).
#[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug, Clone)]
pub struct SavedProfile {
    pub name: String,
    pub tier: usize,
    pub strength: usize,
    pub threshold: usize,
}

const SCAN_CONFIGS_FILE: &str = "scan-configs.json";

pub fn save_scan_configs(dir: &std::path::Path, cfgs: &[SavedProfile]) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(cfgs)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(dir.join(SCAN_CONFIGS_FILE), json)
}

/// Missing or malformed file yields an empty list.
pub fn load_scan_configs(dir: &std::path::Path) -> Vec<SavedProfile> {
    std::fs::read_to_string(dir.join(SCAN_CONFIGS_FILE))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod scope_tests {
    use super::Scope;

    #[test]
    fn an_include_field_limits_hosts() {
        let scope = Scope::from_spec("example.test", "", 2, 20);
        assert!(scope.allows("http://example.test/a"));
        assert!(scope.allows("http://sub.example.test/a"), "subdomains are included by default");
        assert!(!scope.allows("http://other.test/a"));
    }

    #[test]
    fn a_leading_dash_dot_host_turns_off_subdomains() {
        let scope = Scope::from_spec("-.host:example.test", "", 2, 20);
        assert!(scope.allows("http://example.test/a"));
        assert!(!scope.allows("http://sub.example.test/a"));
    }

    #[test]
    fn an_exclude_field_beats_an_include() {
        let scope = Scope::from_spec("example.test", "admin.example.test", 2, 20);
        assert!(scope.allows("http://example.test/a"));
        assert!(!scope.allows("http://admin.example.test/a"));
    }

    #[test]
    fn path_prefixes_narrow_the_scope() {
        let scope = Scope::from_spec("example.test /path:/api/", "", 2, 20);
        assert!(scope.allows("http://example.test/api/v1"));
        assert!(!scope.allows("http://example.test/secret"));
    }

    #[test]
    fn a_path_exclusion_beats_a_path_include() {
        let scope = Scope::from_spec("example.test /path:/api/", "/path:/api/logout", 2, 20);
        assert!(scope.allows("http://example.test/api/v1"));
        assert!(!scope.allows("http://example.test/api/logout"));
    }

    #[test]
    fn a_star_means_anything_not_excluded() {
        let scope = Scope::from_spec("*", "blocked.test", 2, 20);
        assert!(scope.allows("http://anything.test/a"));
        assert!(!scope.allows("http://blocked.test/a"));
    }

    #[test]
    fn separators_of_any_kind_are_accepted() {
        let scope = Scope::from_spec("a.test, b.test\nc.test\td.test", "", 2, 20);
        for host in ["a.test", "b.test", "c.test", "d.test"] {
            assert!(scope.allows(&format!("http://{host}/x")), "{host} should be in scope");
        }
        assert_eq!(scope.hosts.len(), 4);
    }

    #[test]
    fn an_empty_include_keeps_the_default_behaviour() {
        let scope = Scope::from_spec("", "", 2, 20);
        assert!(scope.hosts.is_empty());
        assert!(scope.allows("http://anything.test/a"));
    }
}

/// The payloads a Signal rule sends under `profile`: none when the scan tier is below the rule's
/// `min_tier`, otherwise the cumulative payloads up to the profile's strength.
fn signal_payloads_for(
    check: &crate::scanner::active::Check,
    profile: &crate::scanner::profile::ScanProfile,
) -> Vec<&'static str> {
    if profile.tier.includes(check.min_tier) {
        check.payloads.up_to(profile.strength)
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_is_in_scope_whatever_the_path_scope() {
        let mut scope = Scope::from_spec("app.test, /path:/api/", "admin.app.test", 3, 10);
        assert!(scope.allows_host("app.test"));
        assert!(scope.allows_host("API.app.test"));
        assert!(!scope.allows_host("admin.app.test"), "an excluded host stays out");
        assert!(!scope.allows_host("other.test"));
        assert!(!scope.allows("http://app.test/"), "the path still counts for a URL");
        scope.include_subdomains = false;
        assert!(!scope.allows_host("api.app.test"));
        assert!(Scope::default().allows_host("anything.test"));
    }

    #[test]
    fn point_keys_ignore_other_values_but_not_how_a_value_travels() {
        use crate::scanner::active::{InjectionMethod, InjectionPoint};
        let a = InjectionPoint::query("http://a.test/s?q=1&page=2", "q");
        let b = InjectionPoint::query("http://a.test/s?page=9&q=x", "q");
        assert_eq!(point_key(&a), point_key(&b));
        let mut form = InjectionPoint::query("http://a.test/s", "q");
        form.method = InjectionMethod::Form;
        assert_ne!(point_key(&a), point_key(&form));
        let mut put = InjectionPoint::json_field("http://a.test/s", "q");
        let post = put.clone();
        put.http_method = Some("PUT".into());
        assert_ne!(point_key(&put), point_key(&post));
        assert_ne!(point_key(&a), point_key(&InjectionPoint::query("http://a.test/t", "q")));
    }

    #[test]
    fn signal_rules_respect_min_tier_and_strength() {
        use crate::scanner::profile::{ScanProfile, Tier};
        let mut check = crate::scanner::active::all_checks()
            .into_iter()
            .find(|c| matches!(c.detection, crate::scanner::active::Detection::Signal(_)))
            .expect("a signal rule");
        let light = ScanProfile::for_tier(Tier::Lightweight);
        assert!(!signal_payloads_for(&check, &light).is_empty());
        check.min_tier = Tier::Deep;
        assert!(signal_payloads_for(&check, &light).is_empty());
        let deep = ScanProfile::for_tier(Tier::Deep);
        assert_eq!(signal_payloads_for(&check, &deep), check.payloads.up_to(deep.strength));
    }

    #[test]
    fn saved_scan_configs_round_trip_on_disk() {
        let dir = std::env::temp_dir().join(format!("gulp-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfgs = vec![SavedProfile { name: "My deep".into(), tier: 3, strength: 3, threshold: 0 }];
        save_scan_configs(&dir, &cfgs).unwrap();
        let back = load_scan_configs(&dir);
        assert_eq!(back, cfgs);
        std::fs::write(dir.join("scan-configs.json"), "not json").unwrap();
        assert!(load_scan_configs(&dir).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scope_defaults_to_everything_up_to_the_page_cap() {
        let scope = Scope::default();
        assert!(scope.allows("http://anything.test/x"));
        assert!(scope.allows("https://other.test/"));
    }

    #[test]
    fn scope_respects_host_list() {
        let scope = Scope::for_host("example.com");
        assert!(scope.allows("http://example.com/a"));
        assert!(scope.allows("http://api.example.com/a"), "subdomains included by default");
        assert!(!scope.allows("http://evil.test/a"));
        assert!(!scope.allows("http://notexample.com/a"), "suffix must be a real subdomain");
    }

    #[test]
    fn scope_can_exclude_subdomains() {
        let scope = Scope {
            hosts: vec!["example.com".into()],
            include_subdomains: false,
            ..Default::default()
        };
        assert!(scope.allows("http://example.com/"));
        assert!(!scope.allows("http://api.example.com/"));
    }

    #[test]
    fn scope_can_restrict_paths() {
        let scope = Scope {
            hosts: vec!["example.com".into()],
            path_prefixes: vec!["/api/".into()],
            ..Default::default()
        };
        assert!(scope.allows("http://example.com/api/v1/users"));
        assert!(!scope.allows("http://example.com/admin"));
    }

    #[test]
    fn malformed_urls_are_out_of_scope() {
        let scope = Scope::default();
        assert!(!scope.allows("not-a-url"));
        assert!(!scope.allows("ftp://example.com/x"));
        assert!(!scope.allows("http:///path"));
    }

    #[test]
    fn endpoint_infers_scheme_default_ports() {
        assert_eq!(endpoint("http://a.test/x"), Some(("a.test".into(), 80, false)));
        assert_eq!(endpoint("https://a.test/x"), Some(("a.test".into(), 443, true)));
        assert_eq!(endpoint("http://a.test:8080/x"), Some(("a.test".into(), 8080, false)));
        assert_eq!(endpoint("garbage"), None);
    }

    #[test]
    fn split_returns_host_and_path() {
        let (host, path) = split("https://a.test:8443/x/y?z=1").unwrap();
        assert_eq!(host, "a.test");
        assert_eq!(path, "/x/y");
        assert_eq!(split("https://a.test").unwrap().1, "/");
    }

    #[test]
    fn severity_orders_from_info_to_high() {
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);
    }

    #[test]
    fn coverage_groups_by_host_and_severity() {
        let mut coverage = Coverage::default();
        coverage.pages.push(("http://a.test/1".into(), 200));
        coverage.pages.push(("http://a.test/2".into(), 404));
        coverage.pages.push(("http://b.test/".into(), 200));
        coverage.findings.push(Finding::new(
            "x",
            Severity::High,
            "http://a.test/1",
            None,
            "",
            "",
        ));
        assert_eq!(coverage.hosts().len(), 2);
        assert_eq!(coverage.hosts()["a.test"], 2);
        assert_eq!(coverage.by_severity()[0], (Severity::High, 1));
    }
}