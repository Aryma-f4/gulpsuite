# Deep scan, stage 1: real scan tiers and live audit view

Date: 2026-12-01
Status: approved design, awaiting spec review

## Background

Open Suite (formerly OpenTRAP, https://github.com/scottsturrock/open-suite) offers Lightweight, Fast, Balanced and Deep scan configurations, a live audit view, logged-in scans with a session guard, and a JavaScript crawl. Its detection comes from the embedded OWASP ZAP engine.

Open Suite is AGPL-3.0 Java; Gulpsuite is MIT Rust. No Open Suite code is copied or translated. Gulpsuite reimplements the behaviour natively in Rust on its own scanner, using Open Suite's public documentation and screenshots only as a description of the desired behaviour.

The work is split into three stages, each with its own spec, plan and release:

1. **Real scan tiers and live audit view** (this spec).
2. Logged-in scans with a session guard: recorded login or credentials at a chosen URL, a user-chosen "logged-in" proof text, pause, log in again and resume.
3. JavaScript crawl with the bundled headless Chromium and a live crawl view.

Out-of-band detection through Collaborator (blind SSRF, Log4Shell) is not part of any of these stages; it needs an internet-reachable Collaborator server.

## Current state (v0.2.7)

- Presets are already named Lightweight, Fast, Balanced and Deep (`engine/src/ui/panels/scanner.rs`, `preset_name`, `apply_preset`), but they only change crawl depth and page count. Payloads, insertion points and detection are identical across tiers.
- Fixed caps ignore the tier: at most 40 audited pages (`take(40)`) and 6 insertion points per page (`take(6)`).
- The scan injects into query, form and top-level JSON fields only. `Cookie`, `Header` and `Path` insertion points exist in `engine/src/scanner/active.rs` but are never built by the scan loop.
- Detection covers reflection, error text, evaluated output and baseline body difference. `Signal::Delayed` exists but is never produced. There is no true/false comparison.
- `ScanUpdate` has three variants (`Progress`, `Live`, `Done`). The Dashboard Audit items row fills its phase columns with constants and has no per-rule count.
- The configuration library's save is in memory only.

## Goals

- Each tier changes what the scan does, as defined in the tier table below.
- New detection kinds: database-specific errors, confirmed time delays, and true/false comparisons.
- The Dashboard shows, per audited address, how many rules have run, requests, errors, findings and status, updated live.
- A paused task sends no requests.

## Non-goals

- Logged-in scanning, JavaScript crawl, Collaborator-based detection (later stages).
- Replacing the Nuclei template engine or the passive checks.
- Changing global concurrency per tier.

## Design

### 1. Scan profile

New module `engine/src/scanner/profile.rs`:

```rust
pub enum Tier { Lightweight, Fast, Balanced, Deep, Custom }
pub enum Strength { Low, Medium, High, Insane }
pub enum Threshold { Low, Medium, High }

pub struct ScanProfile {
    pub tier: Tier,
    pub strength: Strength,
    pub threshold: Threshold,
    pub insertion_points: BTreeSet<InsertionKind>, // Query, Form, Json, Cookie, Path, Header
    pub max_points_per_page: Option<usize>,       // None = unlimited
    pub max_audit_pages: usize,
    pub crawl_depth: usize,
    pub crawl_pages: usize,
    pub time_based: bool,
    pub boolean_pairs: bool,
    pub rules: BTreeMap<&'static str, RuleSetting>, // rule id -> enabled + threshold override
}

impl ScanProfile { pub fn for_tier(tier: Tier) -> Self }
```

`for_tier` produces:

| | Lightweight | Fast | Balanced | Deep |
|---|---|---|---|---|
| Strength | Low | Medium | High | Insane |
| Threshold | High | Medium | Medium | Low |
| Insertion points | query, form | + JSON | + cookie, path | + headers (`User-Agent`, `Referer`, `X-Forwarded-For`) |
| Insertion points per page | 6 | 10 | 20 | unlimited |
| Audited pages | 25 | 60 | 150 | 500 |
| Crawl depth / pages | 1 / 25 | 2 / 60 | 3 / 150 | 5 / 500 |
| Time-based detection | no | no | yes | yes |
| True/false comparison | no | yes | yes | yes |

- **Strength** selects how many payloads each rule sends. Payload sets are cumulative: Insane sends every payload.
- **Threshold** selects the evidence needed to report:
  - High: database error, server-evaluated expression, or confirmed delay.
  - Medium: High, plus a confirmed true/false difference.
  - Low: Medium, plus reflection and other weak signals, reported one severity step lower (existing rule: reflection caps at Medium).
- Concurrency stays a separate setting (default 10).
- **Custom** exposes every field. Custom profiles are saved to the configuration library on disk as JSON in the application's data directory, replacing the in-memory list.
- The `take(40)` and `take(6)` caps in `scanner.rs` are replaced by `max_audit_pages` and `max_points_per_page`.
- The scan loop builds cookie, path and header insertion points when the profile includes them.

### 2. Rules and detection

`Check` in `engine/src/scanner/active.rs` gains:

```rust
pub struct Check {
    pub id: &'static str,          // stable, e.g. "sqli.time"
    pub name: &'static str,
    pub severity: Severity,
    pub min_tier: Tier,
    pub payloads: Payloads,        // per strength, cumulative
    pub detection: Detection,
    pub explain: &'static str,
}

pub struct Payloads {
    pub low: &'static [&'static str],
    pub medium: &'static [&'static str], // added on top of low
    pub high: &'static [&'static str],   // added on top of medium
    pub insane: &'static [&'static str], // added on top of high
}

pub enum Detection {
    Signal(fn(&Response, &str) -> Signal),              // existing behaviour
    TimeDelay { payload: fn(seconds: u32) -> Vec<String> },
    BooleanPair { pairs: &'static [(&'static str, &'static str)] },
}
```

New and extended rules:

| Rule id | Name | Detection | Minimum tier |
|---|---|---|---|
| `sqli.error` | SQL injection, named "SQL injection – MySQL / PostgreSQL / MSSQL / Oracle / SQLite" by the error fingerprint | Signal | Lightweight |
| `sqli.boolean` | SQL injection (boolean) | BooleanPair: `' AND '1'='1` / `' AND '1'='2` and numeric equivalents | Fast |
| `sqli.time` | SQL injection (time-based), named per database | TimeDelay: `SLEEP(n)`, `pg_sleep(n)`, `WAITFOR DELAY`, heavy SQLite query | Balanced |
| `cmdi.time` | OS command injection (time-based) | TimeDelay: `; sleep n`, Windows `ping -n` | Balanced |
| `nosqli.mongodb` | NoSQL injection – MongoDB | Signal (error), BooleanPair (`$ne` / `$eq`), TimeDelay (`$where` sleep) | Fast; time part Balanced |
| `xss.reflected` | Cross-site scripting (reflected) | Signal, context-aware payloads (attribute, `<script>`, URL) | Fast |
| `xss.persistent` | Cross-site scripting (persistent) | Unique markers injected during audit; every crawled page is fetched again after the audit and searched for them | Deep |
| remaining 9 existing checks (path traversal, LFI, SSTI, OS command injection, CRLF, log injection, open redirect, SSRF, XXE) | unchanged names | Signal, with payloads grouped by strength | Lightweight |

Destructive payloads (`DROP`, `DELETE`, `rm`, `shutdown`) are not used at any strength.

**Time-delay confirmation.** A finding is reported only if all four steps hold:

1. Baseline: median response time of 3 unmodified requests.
2. Delay payload with n = 5: elapsed ≥ baseline + 4.5 s.
3. Delay payload with n = 0: elapsed < baseline + 2 s.
4. Delay payload with n = 5 again: elapsed ≥ baseline + 4.5 s.

Each time-based probe has a timeout of n + 8 seconds.

**True/false confirmation.** A new function `body_similarity(a, b) -> f64` in `active.rs` removes every occurrence of the injected payload (raw and URL-encoded) from both bodies, splits them into lines, and returns the Jaccard similarity of the two line multisets (1.0 = identical). A finding is reported only if the true response is ≥ 0.95 similar to the baseline, the false response is < 0.90 similar, and a repeated true request is again ≥ 0.95 similar. Otherwise the page is treated as dynamic and nothing is reported.

**Compatibility.** The v0.2.7 vulnerability class selection is stored by display name. On load, names are mapped to the new rule ids; unknown names are dropped.

### 3. Progress events and live audit view

`ScanUpdate` gains:

```rust
AuditItem(AuditItemUpdate {
    url: String,
    host: String,
    path: String,
    insertion_points: usize,
    rules_run: usize,
    rules_total: usize,
    requests: u64,
    network_errors: u64,
    issues: usize,
    status: AuditStatus, // Queued, Auditing, Done, Skipped
    rule_results: Vec<RuleResult>, // id, name, requests, outcome
}),
Counters { requests: u64, network_errors: u64, findings: usize },
```

- An `AuditItem` update is sent when a rule finishes on an address, at most once every 250 ms per address, plus a final update when the address is done.
- `Progress(String)` continues to feed the Task log.

**Dashboard → Audit items:**

- Columns: Host, Path, Insertion points, Rules (progress bar, "34/52"), Issues, Requests, Errors, Status.
- Rows update live; ↑/↓ navigation and selection are kept across updates.
- The constant phase columns are replaced by real data.
- Selecting a row shows its rules: name, requests sent, outcome (`No issue`, `Issue`, `Skipped by threshold`, `Error`).

**Dashboard → Summary:** total audit items, in progress, completed, requests and network errors come from these events. "Most serious vulnerabilities" grows as findings arrive, including database-specific names.

**Task log** lines:

- `Auditing with active rules (Deep: strength INSANE, threshold LOW)…`
- `Auditing <host>: <n> request(s), <m> finding(s) so far`, about every 10 seconds
- `Audit finished: <m> finding(s)`

**Pause.** Every probe waits on the task's pause gate before it is sent, so a paused task sends no requests. Resuming releases the gate.

**Launcher:**

- Tier cards show the values from the tier table.
- Selecting Deep shows a warning that a single site can take tens of thousands of requests.
- The vulnerability class picker becomes a rules table: enabled, threshold, minimum tier.

## Testing

- Unit tests per rule using constructed responses, including each database error fingerprint.
- `ScanProfile::for_tier` matches the tier table.
- End-to-end tests against a local test server that can:
  - delay responses when a payload contains a sleep for the expected duration;
  - return database error text for chosen inputs;
  - return different bodies for true and false conditions.
- Negative end-to-end tests:
  - a server that is randomly slow produces no time-based finding;
  - a page whose body changes on every request produces no true/false finding;
  - a paused task sends no requests while paused.
- `egui_kittest` tests for the Audit items columns, row updates with selection kept, the per-rule detail list, and the Summary counters.
- The existing test suite and UI snapshots must pass; snapshots that change because of the new columns are reviewed and updated.

## Risks

- **False positives from timing.** Mitigated by the four-step confirmation and the negative test.
- **Scan duration.** Deep scans send many requests; the launcher warns, and pause stops sending immediately.
- **UI load.** Audit item updates are rate-limited per address.

## Authorization

Active rules send attack payloads and can change data on the target. Gulpsuite is for systems the operator is authorized to test; the launcher's existing scope and warning text remain.
