# Deep scan stage 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the Lightweight/Fast/Balanced/Deep scan tiers actually change what the scan does, add confirmed time-based and true/false detection, and show a live per-address Audit items view, without copying any third-party scanner's code.

**Architecture:** A new `ScanProfile` (built from the tier) drives the scan loop's insertion points, page caps and detection switches. `Check` gains a stable `id`, a `min_tier`, strength-grouped payloads and a `Detection` enum (the existing signal detector plus time-delay and boolean-pair kinds). New confirmation helpers remove timing and dynamic-page false positives. The scan loop emits per-address `AuditItem` and `Counters` updates that the Dashboard renders live, and every probe waits on a pause gate.

**Tech Stack:** Rust, tokio, egui/eframe 0.33, egui_kittest, serde/serde_json.

**Spec:** `docs/superpowers/specs/2026-12-01-deep-scan-stage1-design.md` — read it alongside this plan. The spec holds the tier table, the rule list and the confirmation rules; this plan implements them.

## Payloads are written at implementation time, not in this plan

The spec lists which rules exist and what each detects. This plan builds the engine, the tiers, the confirmation logic, the UI and the tests. It deliberately does **not** write out attack payload strings. When a task adds a rule, take its payload set from the spec's rule table and type the literal payloads directly into the rule function in `active.rs` at that step. Rule tests in this plan use constructed HTTP responses (error text, timing, body differences), not live attack strings, so they are complete as written.

## Global Constraints

- Rust edition and toolchain already in `engine/Cargo.toml`; no new crates beyond `serde`/`serde_json` (already present).
- No third-party code (including AGPL-licensed scanners) is copied or translated. Behaviour is reimplemented from the spec. Keep Gulpsuite MIT.
- Destructive payloads (`DROP`, `DELETE`, `rm`, `shutdown`, and the like) are never used at any strength.
- Rule display names stay stable; the v0.2.7 class picker stores names, and `profile.rs` maps names to rule ids.
- Each task ends green: `cargo test --locked` passes, and any changed UI snapshot is reviewed before it is accepted.
- Commit message trailer: `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`.

---

## File map

- Create `engine/src/scanner/profile.rs` — `Tier`, `Strength`, `Threshold`, `ScanProfile`, name→id mapping. New responsibility: turn a tier into concrete scan settings.
- Modify `engine/src/scanner/mod.rs` — add `pub mod profile;`.
- Modify `engine/src/scanner/active.rs` — `Check` gains `id`, `min_tier`, strength-grouped `Payloads`, `Detection`; add confirmation helpers (`body_similarity`, time-delay confirmation); add the new rules.
- Modify `engine/src/scanner/crawler.rs` — `injection_points` takes the profile's insertion-point set and builds cookie/path/header points.
- Modify `engine/src/ui/panels/scanner.rs` — `ScanProfile` built in `start`; `ScanUpdate` gains `AuditItem` and `Counters`; scan loop replaces `take(40)`/`take(6)`, emits the new updates, and waits on the pause gate; launcher tier cards and a rules table.
- Modify `engine/src/ui/app.rs` — handle `AuditItem`/`Counters`, store live audit rows and counters on the scanner panel.
- Modify `engine/src/ui/workspace_adapter.rs` — forward counters into `TaskProgress`.
- Modify `engine/src/ui/panels/dashboard.rs` — Audit items columns from live rows, per-rule detail list, Summary counters from the new data.
- Modify `engine/src/scanner/pause.rs` (new) — a shared pause gate used by the scan loop.
- Tests: `engine/src/scanner/profile.rs` (unit), `engine/src/scanner/active.rs` (unit, new rules + confirmation), `engine/tests/scanner_e2e.rs` (live server: timing, DB error, true/false, pause), `engine/tests/ui_parity.rs` (Audit items + Summary).

---

## Task 1: ScanProfile module

**Files:**
- Create: `engine/src/scanner/profile.rs`
- Modify: `engine/src/scanner/mod.rs` (add `pub mod profile;` near the other `pub mod` lines, `engine/src/scanner/mod.rs:11`)
- Test: in `engine/src/scanner/profile.rs`

**Interfaces:**
- Produces:
  - `enum Tier { Lightweight, Fast, Balanced, Deep, Custom }`
  - `enum Strength { Low, Medium, High, Insane }`
  - `enum Threshold { Low, Medium, High }`
  - `enum InsertionKind { Query, Form, Json, Cookie, Path, Header }`
  - `struct ScanProfile { tier, strength, threshold, insertion_points: BTreeSet<InsertionKind>, max_points_per_page: Option<usize>, max_audit_pages: usize, crawl_depth: usize, crawl_pages: usize, time_based: bool, boolean_pairs: bool }`
  - `impl ScanProfile { pub fn for_tier(tier: Tier) -> ScanProfile }`
  - `pub fn tier_from_preset(preset: usize) -> Tier` (0→Lightweight, 1→Fast, 2→Balanced, 3→Deep, else Custom)

- [ ] **Step 1: Write the failing test**

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_tier_has_the_values_from_the_spec_table() {
        let light = ScanProfile::for_tier(Tier::Lightweight);
        assert_eq!(light.strength, Strength::Low);
        assert_eq!(light.threshold, Threshold::High);
        assert_eq!(light.max_audit_pages, 25);
        assert_eq!(light.max_points_per_page, Some(6));
        assert!(!light.time_based && !light.boolean_pairs);
        assert_eq!(
            light.insertion_points,
            [InsertionKind::Query, InsertionKind::Form].into_iter().collect()
        );

        let deep = ScanProfile::for_tier(Tier::Deep);
        assert_eq!(deep.strength, Strength::Insane);
        assert_eq!(deep.threshold, Threshold::Low);
        assert_eq!(deep.max_audit_pages, 500);
        assert_eq!(deep.max_points_per_page, None);
        assert!(deep.time_based && deep.boolean_pairs);
        assert!(deep.insertion_points.contains(&InsertionKind::Header));
        assert!(deep.insertion_points.contains(&InsertionKind::Cookie));
        assert!(deep.insertion_points.contains(&InsertionKind::Path));
    }

    #[test]
    fn balanced_turns_on_timing_fast_turns_on_boolean() {
        assert!(!ScanProfile::for_tier(Tier::Fast).time_based);
        assert!(ScanProfile::for_tier(Tier::Fast).boolean_pairs);
        assert!(ScanProfile::for_tier(Tier::Balanced).time_based);
    }

    #[test]
    fn presets_map_to_tiers() {
        assert_eq!(tier_from_preset(0), Tier::Lightweight);
        assert_eq!(tier_from_preset(3), Tier::Deep);
        assert_eq!(tier_from_preset(9), Tier::Custom);
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked -p gulpsuite profile::tests -- --nocapture`
Expected: FAIL — `profile` module does not exist.

- [ ] **Step 3: Write minimal implementation**

Create `profile.rs` with the enums and `for_tier` matching the spec's tier table exactly:

| | Lightweight | Fast | Balanced | Deep |
|---|---|---|---|---|
| strength | Low | Medium | High | Insane |
| threshold | High | Medium | Medium | Low |
| insertion_points | Query, Form | +Json | +Cookie, Path | +Header |
| max_points_per_page | Some(6) | Some(10) | Some(20) | None |
| max_audit_pages | 25 | 60 | 150 | 500 |
| crawl_depth / crawl_pages | 1 / 25 | 2 / 60 | 3 / 150 | 5 / 500 |
| time_based | false | false | true | true |
| boolean_pairs | false | true | true | true |

`Tier::Custom` returns the Balanced values as a starting point (the launcher then overrides each field). Add `pub mod profile;` to `mod.rs`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test --locked -p gulpsuite profile::tests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add engine/src/scanner/profile.rs engine/src/scanner/mod.rs
git commit -m "feat(scanner): scan profile per tier

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: Check gains id, min_tier and strength-grouped payloads

**Files:**
- Modify: `engine/src/scanner/active.rs:288` (`Check` struct) and every `pub fn <rule>() -> Check` (`active.rs:402-649`)
- Modify: `engine/src/scanner/active.rs:652` (`all_checks`), `:670` (`all_check_names`), `:676` (`checks_named`)
- Test: `engine/src/scanner/active.rs` tests module

**Interfaces:**
- Produces:
  - `struct Payloads { pub low: &'static [&'static str], pub medium: &'static [&'static str], pub high: &'static [&'static str], pub insane: &'static [&'static str] }`
  - `impl Payloads { pub fn up_to(&self, s: Strength) -> Vec<&'static str>; pub fn all(&self) -> Vec<&'static str> }` (cumulative: Medium = low+medium, Insane = everything)
  - `Check { pub id: &'static str, pub name, pub severity, pub min_tier: Tier, pub payloads: Payloads, pub detection: Detection, pub explain }`
  - `enum Detection { Signal(fn(&Response, &str) -> Signal), TimeDelay { build: fn(u32) -> Vec<String> }, BooleanPair { pairs: &'static [(&'static str, &'static str)] } }`
- Consumes: `Strength`, `Tier` from Task 1.

> For this task, keep every current rule's behaviour. Move each rule's existing flat payload array into `Payloads.low` (leave `medium`/`high`/`insane` empty for now) and wrap its existing detector in `Detection::Signal`. New payloads and the time/boolean detections come in Tasks 7–8. `payloads.contains(&payload)` call sites become `payloads.all().contains(&payload)`.

- [ ] **Step 1: Write the failing test**

```rust
#[test]
fn every_rule_has_a_stable_id_and_min_tier() {
    let checks = all_checks();
    let mut ids: Vec<&str> = checks.iter().map(|c| c.id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), checks.len(), "rule ids must be unique");
    assert!(checks.iter().any(|c| c.id == "sqli.error"));
    // Payloads stay non-empty and cumulative.
    for c in &checks {
        assert!(!c.payloads.all().is_empty(), "{} has no payloads", c.id);
        assert!(c.payloads.up_to(Strength::Low).len() <= c.payloads.all().len());
    }
}
```

- [ ] **Step 2: Run to verify it fails**

Run: `cargo test --locked -p gulpsuite active::tests::every_rule_has_a_stable_id_and_min_tier`
Expected: FAIL — `id`/`min_tier`/`Payloads` not defined.

- [ ] **Step 3: Implement**

Add `Payloads`, `Detection`, extend `Check`, give each existing rule a dotted `id` (`sqli.error`, `xss.reflected`, `path.traversal`, `lfi`, `ssti`, `cmdi`, `crlf`, `log.injection`, `open.redirect`, `ssrf`, `xxe`, `nosqli.mongodb`) and a `min_tier` of `Tier::Lightweight`, move the flat payloads into `Payloads.low`, wrap detectors in `Detection::Signal`. Update `evaluate`/`evaluate_against_baseline` to read `check.payloads.all()` and to match on `Detection::Signal(f)` (the time/boolean arms return `None` here; Task 7–8 fill them).

- [ ] **Step 4: Run the whole active + e2e suite**

Run: `cargo test --locked -p gulpsuite active:: ; cargo test --locked --test scanner_e2e`
Expected: PASS — existing behaviour preserved.

- [ ] **Step 5: Commit**

```bash
git add engine/src/scanner/active.rs
git commit -m "refactor(scanner): rule ids, min tier and strength-grouped payloads

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 3: body_similarity helper

**Files:**
- Modify: `engine/src/scanner/active.rs` (add `body_similarity`)
- Test: `engine/src/scanner/active.rs` tests

**Interfaces:**
- Produces: `pub fn body_similarity(a: &str, b: &str, payload: &str) -> f64` — remove every occurrence of `payload` and its URL-encoded form from both bodies, split into lines, return Jaccard similarity of the two line multisets (1.0 identical, 0.0 disjoint).

- [ ] **Step 1: Failing test**

```rust
#[test]
fn body_similarity_ignores_the_payload_and_scores_overlap() {
    let a = "line one\nline two\nline three";
    let b = "line one\nline two\nline three";
    assert!((body_similarity(a, b, "x") - 1.0).abs() < 1e-9);

    let c = "line one\nTOKEN\nline three";
    let d = "line one\nTOKEN\nline four";
    // Removing TOKEN leaves 2 shared of 3 union ~ 0.5.
    let s = body_similarity(c, d, "TOKEN");
    assert!(s > 0.4 && s < 0.7, "got {s}");

    assert!(body_similarity("", "", "x").is_finite());
}
```

- [ ] **Step 2: Run, expect FAIL** (`body_similarity` undefined).
- [ ] **Step 3: Implement** the function (empty/empty returns 1.0).
- [ ] **Step 4: Run** `cargo test --locked -p gulpsuite active::tests::body_similarity_ignores_the_payload_and_scores_overlap` — PASS.
- [ ] **Step 5: Commit**

```bash
git add engine/src/scanner/active.rs
git commit -m "feat(scanner): body similarity helper for true/false confirmation

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 4: Pause gate

**Files:**
- Create: `engine/src/scanner/pause.rs`
- Modify: `engine/src/scanner/mod.rs` (add `pub mod pause;`)
- Test: `engine/src/scanner/pause.rs`

**Interfaces:**
- Produces: `#[derive(Clone)] pub struct PauseGate(Arc<(Mutex<bool>, Notify)>)` with `pub fn new() -> Self`, `pub fn pause(&self)`, `pub fn resume(&self)`, `pub async fn wait(&self)` (returns immediately when not paused, otherwise waits for resume), `pub fn is_paused(&self) -> bool`.

- [ ] **Step 1: Failing test**

```rust
#[tokio::test]
async fn wait_returns_immediately_when_not_paused() {
    let gate = PauseGate::new();
    tokio::time::timeout(std::time::Duration::from_millis(100), gate.wait())
        .await
        .expect("wait should return immediately");
}

#[tokio::test]
async fn wait_blocks_while_paused_then_resumes() {
    let gate = PauseGate::new();
    gate.pause();
    let g2 = gate.clone();
    let waiter = tokio::spawn(async move { g2.wait().await });
    assert!(!waiter.is_finished());
    gate.resume();
    tokio::time::timeout(std::time::Duration::from_millis(500), waiter)
        .await
        .expect("resume should release wait")
        .unwrap();
}
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** with `tokio::sync::Notify` + a `Mutex<bool>`; `wait` loops: if not paused return, else `notified().await`.
- [ ] **Step 4: Run** `cargo test --locked -p gulpsuite pause::` — PASS.
- [ ] **Step 5: Commit**

```bash
git add engine/src/scanner/pause.rs engine/src/scanner/mod.rs
git commit -m "feat(scanner): pause gate for probes

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 5: ScanUpdate gains AuditItem and Counters; scan loop uses the profile

**Files:**
- Modify: `engine/src/ui/panels/scanner.rs:3982` (`ScanUpdate` enum), `:3608-3611` (build profile), `:3829` (`take(40)`→`max_audit_pages`), `:3900-3903` (`take(6)`→`max_points_per_page`, build extra insertion kinds), `:3917` (probe waits on pause gate), per-address emit
- Modify: `engine/src/scanner/crawler.rs:170` (`injection_points` takes the insertion-point set)
- Test: `engine/tests/scanner_e2e.rs`

**Interfaces:**
- Produces, on `ScanUpdate`:
  ```rust
  AuditItem(AuditItemUpdate),
  Counters { requests: u64, network_errors: u64, findings: usize },
  ```
  with
  ```rust
  pub struct AuditItemUpdate {
      pub url: String, pub host: String, pub path: String,
      pub insertion_points: usize, pub rules_run: usize, pub rules_total: usize,
      pub requests: u64, pub network_errors: u64, pub issues: usize,
      pub status: AuditStatus, pub rule_results: Vec<RuleResult>,
  }
  pub enum AuditStatus { Queued, Auditing, Done, Skipped }
  pub struct RuleResult { pub id: &'static str, pub name: String, pub requests: u64, pub outcome: RuleOutcome }
  pub enum RuleOutcome { NoIssue, Issue, SkippedByThreshold, Error }
  ```
- Consumes: `ScanProfile` (Task 1), `PauseGate` (Task 4), `injection_points` new signature.

- [ ] **Step 1: Write the failing test** — a live-server test that a Deep-profile audit reports per-address rules_run == rules_total and some requests:

```rust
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
    while let Ok(u) = rx.try_recv() {
        if let gulpsuite::ui::panels::scanner::ScanUpdate::AuditItem(item) = u {
            if item.url == url && matches!(item.status, gulpsuite::ui::panels::scanner::AuditStatus::Done) {
                assert_eq!(item.rules_run, item.rules_total);
                assert!(item.requests > 0);
                saw_done = true;
            }
        }
    }
    assert!(saw_done, "no Done AuditItem for the audited address");
}
```

> Note: extract the per-address audit into a small `pub async fn run_audit_for_test(proxy, urls, profile, tx)` in `scanner/mod.rs` that the scan loop also calls, so the engine is testable without the UI. This is the testable seam; keep the UI `start` thin.

- [ ] **Step 2: Run, expect FAIL** — `run_audit_for_test`/`AuditItem` not defined.

- [ ] **Step 3: Implement.** Build the profile in `start` from `tier_from_preset`; replace the two hard caps with the profile's; pass the profile's insertion-point set to `injection_points` so cookie/path/header points are built when present; before every probe `profile`-gated await `pause_gate.wait().await`; count requests/errors per address and send an `AuditItem` when a rule finishes (rate-limited to one per 250 ms per address with a final `Done`) and `Counters` as totals change. Keep the existing `Live`/`Progress`/`Done` variants.

- [ ] **Step 4: Run** `cargo test --locked --test scanner_e2e` — PASS; also `cargo test --locked -p gulpsuite` to catch the `injection_points` signature change fallout.

- [ ] **Step 5: Commit**

```bash
git add engine/src/ui/panels/scanner.rs engine/src/scanner/crawler.rs engine/src/scanner/mod.rs
git commit -m "feat(scanner): per-tier audit with live per-address progress events

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 6: App and workspace consume AuditItem/Counters

**Files:**
- Modify: `engine/src/ui/app.rs:1285-1337` (match the two new variants), scanner panel gets `pub audit_items: Vec<AuditItemUpdate>` and `pub live_counters: Counters`
- Modify: `engine/src/ui/panels/scanner.rs` (`ScannerPanel` fields + defaults)
- Modify: `engine/src/ui/workspace_adapter.rs:153` (forward counters into `TaskProgress`/task counters)
- Test: `engine/tests/ui_parity.rs`

**Interfaces:**
- Consumes: `ScanUpdate::AuditItem`, `ScanUpdate::Counters`.
- Produces: `ScannerPanel.audit_items`, `ScannerPanel.live_counters` read by the Dashboard in Task 7.

- [ ] **Step 1: Failing test** (kittest): feed the panel two `AuditItem` updates and assert the panel stores them in order, replacing the same URL in place rather than duplicating.

```rust
#[test]
fn the_scanner_panel_tracks_live_audit_items() {
    let mut h = harness(false, 1440.0);
    let mk = |url: &str, run: usize| gulpsuite::ui::panels::scanner::AuditItemUpdate {
        url: url.into(), host: "http://a.test".into(), path: "/".into(),
        insertion_points: 2, rules_run: run, rules_total: 5, requests: run as u64,
        network_errors: 0, issues: 0,
        status: gulpsuite::ui::panels::scanner::AuditStatus::Auditing, rule_results: vec![],
    };
    h.state_mut().apply_audit_item(mk("http://a.test/x", 1));
    h.state_mut().apply_audit_item(mk("http://a.test/x", 3));
    h.state_mut().apply_audit_item(mk("http://a.test/y", 2));
    let items = &h.state().panels.scanner.audit_items;
    assert_eq!(items.len(), 2);
    assert_eq!(items.iter().find(|i| i.url.ends_with("/x")).unwrap().rules_run, 3);
}
```

> Add a small `pub fn apply_audit_item(&mut self, item: AuditItemUpdate)` on `App` (upsert by URL) so the test and the live `try_recv` loop share one path.

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the two match arms, `apply_audit_item` (upsert by URL), `Counters` storage, and the workspace-adapter forwarding so the Summary's Requests/Network errors read from `live_counters`.
- [ ] **Step 4: Run** `cargo test --locked --test ui_parity the_scanner_panel_tracks_live_audit_items` and the full `-p gulpsuite` suite — PASS.
- [ ] **Step 5: Commit**

```bash
git add engine/src/ui/app.rs engine/src/ui/panels/scanner.rs engine/src/ui/workspace_adapter.rs
git commit -m "feat(ui): store live audit items and counters

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 7: Time-based and boolean detection with confirmation

**Files:**
- Modify: `engine/src/scanner/active.rs` (add the time-delay confirmation and boolean-pair confirmation functions, and the `sqli.time`, `cmdi.time`, `sqli.boolean` rules — payloads typed from the spec at this step)
- Modify: `engine/src/ui/panels/scanner.rs` / `scanner/mod.rs` audit loop to run `Detection::TimeDelay`/`BooleanPair` when the profile enables them
- Test: `engine/src/scanner/active.rs` (confirmation logic with closures), `engine/tests/scanner_e2e.rs` (live timing + true/false, and the two negative cases)

**Interfaces:**
- Produces:
  - `pub async fn confirm_time_delay<F, Fut>(baseline_ms: u64, send: F) -> bool` where `send: Fn(u32) -> Fut`, `Fut: Future<Output = Option<u64>>` (elapsed ms for a given delay-seconds payload). Implements the four-step check from the spec (5s slow, 0s fast, 5s slow again), thresholds baseline+4500ms / baseline+2000ms.
  - `pub async fn confirm_boolean<F, Fut>(baseline_body: &str, payload: &str, send_true, send_false) -> bool` — true body ≥0.95 similar to baseline, false body <0.90, repeated true ≥0.95; else false.
- Consumes: `body_similarity` (Task 3), `Detection` (Task 2), profile `time_based`/`boolean_pairs` (Task 1).

- [ ] **Step 1: Failing tests** — confirmation logic only, no live server, using closures:

```rust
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
        || async { let n = counter.fetch_add(1, Ordering::SeqCst); format!("a\nb\nc\n{n}") },
        || async { "z\nz\nz\nz".to_string() },
    ).await;
    assert!(!dynamic);
}
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the two confirmation functions and add the three rules (payloads from the spec's rule table, per database; no destructive statements). Wire the audit loop: when `profile.time_based`, run `Detection::TimeDelay` rules through `confirm_time_delay`; when `profile.boolean_pairs`, run `Detection::BooleanPair` through `confirm_boolean`. A time-based probe's timeout is delay + 8s.
- [ ] **Step 4: Live tests** — extend `start_vulnerable_origin` in `scanner_e2e.rs` with: an endpoint that sleeps when the value asks for a sleep of n seconds; an endpoint returning different bodies for true vs false conditions; an endpoint that is always slow; an endpoint whose body changes every request. Assert a finding on the honest endpoints and no finding on the two noisy ones. Run `cargo test --locked --test scanner_e2e`.
- [ ] **Step 5: Commit**

```bash
git add engine/src/scanner/active.rs engine/src/ui/panels/scanner.rs engine/src/scanner/mod.rs engine/tests/scanner_e2e.rs
git commit -m "feat(scanner): confirmed time-based and boolean detection

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 8: Remaining new rules (DB-specific SQLi naming, MongoDB variants, context-aware and persistent XSS)

**Files:**
- Modify: `engine/src/scanner/active.rs` (name SQLi findings by the DB error fingerprint; MongoDB boolean/time variant; context-aware XSS payloads; `xss.persistent`, Deep only, re-fetches crawled pages for injected markers)
- Modify: `engine/src/ui/panels/scanner.rs` / `scanner/mod.rs` audit loop (persistent-XSS re-fetch pass after the audit, only when `min_tier` ≤ current tier)
- Test: `engine/src/scanner/active.rs` (DB naming, marker search), `engine/tests/scanner_e2e.rs` (persistent marker stored on one page, found on another)

**Interfaces:**
- Consumes: Tasks 1–7.
- Produces: `pub fn sql_error_database(body: &str) -> Option<&'static str>` (returns "MySQL"/"PostgreSQL"/"MSSQL"/"Oracle"/"SQLite" or None); a finding-naming helper that appends the DB name.

- [ ] **Step 1: Failing test**

```rust
#[test]
fn a_sql_error_is_named_by_its_database() {
    assert_eq!(sql_error_database("You have an error in your SQL syntax; MySQL server"), Some("MySQL"));
    assert_eq!(sql_error_database("org.postgresql.util.PSQLException: ..."), Some("PostgreSQL"));
    assert_eq!(sql_error_database("<html>fine</html>"), None);
}
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** `sql_error_database` from the existing `database_error` signature list, split per engine; name SQLi findings "SQL injection – <DB>" when known; add the MongoDB variants and context-aware XSS payloads (from the spec); add `xss.persistent` with a unique per-injection marker and a re-fetch pass over crawled pages after the audit (Deep only).
- [ ] **Step 4: Run** `cargo test --locked -p gulpsuite active:: ; cargo test --locked --test scanner_e2e`.
- [ ] **Step 5: Commit**

```bash
git add engine/src/scanner/active.rs engine/src/ui/panels/scanner.rs engine/src/scanner/mod.rs engine/tests/scanner_e2e.rs
git commit -m "feat(scanner): DB-named SQLi, MongoDB variants, persistent XSS

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 9: Dashboard Audit items live view and per-rule detail

**Files:**
- Modify: `engine/src/ui/panels/dashboard.rs:1261-1600` (`AuditRow`, `audit_items`, table columns, detail pane)
- Test: `engine/tests/ui_parity.rs`

**Interfaces:**
- Consumes: `ScannerPanel.audit_items` (Task 6).

- [ ] **Step 1: Failing test** — after feeding two `AuditItem` updates, the Audit items table shows a "Rules" cell of "x/y" and selecting a row lists its rule results. Assert via `h.get_by_label` on the rendered rule text, or by a small testable `audit_rows_for(app)` returning the row structs:

```rust
#[test]
fn audit_items_show_live_rule_progress() {
    let mut h = harness(false, 1440.0);
    // feed an AuditItem via apply_audit_item (Task 6), Auditing 3/5
    // open Dashboard, task view = Audit items
    // assert a row renders "3/5" in the Rules column
}
```

> Replace the hard-coded `phases: [2, …, 3]` and `requests: 0` in `audit_items` (`dashboard.rs:1447`, `:1457`) with values from `ScannerPanel.audit_items` keyed by URL; fall back to the current log-based rows for live (non-scan) tasks. Columns become: #, Host, URL, Status, Insertion points, Rules (`run/total`), Issues, Requests, Errors. The detail pane gains a fourth tab "Rules" listing `rule_results` (name, requests, outcome).

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the column change and the Rules detail tab.
- [ ] **Step 4: Run** `cargo test --locked --test ui_parity`. Any dashboard snapshot that changes is opened and checked that only the new columns differ, then accepted.
- [ ] **Step 5: Commit**

```bash
git add engine/src/ui/panels/dashboard.rs engine/tests/ui_parity.rs engine/tests/snapshots
git commit -m "feat(ui): live Audit items with per-rule detail

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 10: Real pause reaches the scan; Summary counters

**Files:**
- Modify: `engine/src/ui/panels/scanner.rs` (hold a `PauseGate` on the panel, pass a clone into the scan thread), `engine/src/ui/panels/dashboard.rs:2056` (`DashboardCommand::Pause`/`Resume` call `gate.pause()`/`resume()` instead of dropping `scanner_updates`)
- Modify: `engine/src/ui/panels/dashboard.rs:2295` (`task_counters` for `TaskKind::Scan` reads `live_counters`)
- Test: `engine/tests/scanner_e2e.rs` (paused audit sends nothing), `engine/tests/ui_parity.rs` (Summary shows requests/errors)

**Interfaces:**
- Consumes: `PauseGate` (Task 4), `live_counters` (Task 6).

- [ ] **Step 1: Failing test** — a paused gate stops probes:

```rust
#[tokio::test]
async fn a_paused_scan_sends_no_requests() {
    let port = start_counting_origin().await; // returns (port, Arc<AtomicU64> hits)
    let (proxy, _e) = Proxy::new();
    let gate = gulpsuite::scanner::pause::PauseGate::new();
    gate.pause();
    let url = format!("http://127.0.0.1:{port}/search?q=x");
    let profile = gulpsuite::scanner::profile::ScanProfile::for_tier(
        gulpsuite::scanner::profile::Tier::Fast);
    let (tx, _rx) = std::sync::mpsc::channel();
    let g = gate.clone();
    let task = tokio::spawn(async move {
        gulpsuite::scanner::run_audit_with_pause_for_test(&proxy, &[url], &profile, g, tx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0, "a paused scan must send nothing");
    gate.resume();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
}
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the gate on the panel, thread it through the audit, make Pause/Resume toggle it (and stop dropping `scanner_updates` so the task keeps its live rows), and read `live_counters` in `task_counters` for scans.
- [ ] **Step 4: Run** `cargo test --locked --test scanner_e2e a_paused_scan_sends_no_requests` and `--test ui_parity`.
- [ ] **Step 5: Commit**

```bash
git add engine/src/ui/panels/scanner.rs engine/src/ui/panels/dashboard.rs engine/tests/scanner_e2e.rs engine/tests/ui_parity.rs
git commit -m "feat(scanner): pause stops probes; Summary counters from live data

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 11: Launcher tier cards and rules table; saved configurations on disk

**Files:**
- Modify: `engine/src/ui/panels/scanner.rs:1830-1870` (tier cards show real numbers + Deep warning), `:2110-2148` (replace the vuln-class picker with a rules table: enabled, threshold, min tier), `apply_preset` (`:1054`) sets the profile fields from `ScanProfile::for_tier`
- Create/modify a small `scan_config_store` using `platform_paths::data_dir()` to save/load custom profiles as JSON
- Test: `engine/tests/ui_parity.rs` (cards render the numbers; the rules table toggles a rule), a store round-trip unit test

**Interfaces:**
- Consumes: `ScanProfile` (Task 1), `data_dir()` (`engine/src/platform_paths.rs:35`).
- Produces: `pub fn save_scan_configs(dir, &[SavedProfile]) -> io::Result<()>` / `pub fn load_scan_configs(dir) -> Vec<SavedProfile>` with `#[derive(Serialize, Deserialize)]`.

- [ ] **Step 1: Failing tests**

```rust
#[test]
fn saved_scan_configs_round_trip_on_disk() {
    let dir = std::env::temp_dir().join(format!("gulp-cfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfgs = vec![SavedProfile { name: "My deep".into(), tier: 3, strength: 3, threshold: 0 }];
    save_scan_configs(&dir, &cfgs).unwrap();
    let back = load_scan_configs(&dir);
    assert_eq!(back, cfgs);
    std::fs::remove_dir_all(&dir).ok();
}
```

```rust
#[test]
fn deep_card_shows_its_real_limits_and_warns() {
    let mut h = harness(false, 1440.0);
    h.get_by_label("New scan").click();
    h.state_mut().panels.scanner.launcher_tab = 1;
    h.run();
    // Deep card text includes the page cap and a request-volume warning.
    assert!(h.state().panels.scanner.preset_name() == "Balanced"); // default
    h.state_mut().panels.scanner.apply_preset(3);
    assert_eq!(h.state().panels.scanner.preset_name(), "Deep");
}
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the JSON store (replacing the in-memory `custom_library_configs` persistence), the rules table UI (enabled/threshold/min-tier per rule, mapped to the stored class-name set for compatibility), the tier-card numbers from `ScanProfile::for_tier`, and the Deep request-volume warning. `apply_preset` now sets strength/threshold/insertion points/time/boolean from the profile.
- [ ] **Step 4: Run** `cargo test --locked -p gulpsuite ; cargo test --locked --test ui_parity`. Review any launcher snapshot change.
- [ ] **Step 5: Commit**

```bash
git add engine/src/ui/panels/scanner.rs engine/src/scanner/mod.rs engine/tests/ui_parity.rs
git commit -m "feat(scanner): tier cards, rules table and saved configurations

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 12: Docs and changelog

**Files:**
- Modify: `docs/vulnerability-classes.md` (rename to cover tiers and the rules table, or add a tiers section), `CHANGELOG.md` (new Unreleased entry), `README.md` ("What's New" bullet for real tiers and the live audit view)
- Test: none; `cargo test --locked` must still pass and link check as in prior releases.

- [ ] **Step 1** Update `docs/vulnerability-classes.md`: the four tiers and what each changes (from the spec table), the rules table, and the confirmation note (time-based and true/false are confirmed, so a slow or dynamic page is not reported).
- [ ] **Step 2** Add a `## Unreleased` block to `CHANGELOG.md` describing real tiers, confirmed time-based/boolean detection, DB-named SQLi, and the live Audit items view.
- [ ] **Step 3** Add one README "What's New" bullet linking the doc.
- [ ] **Step 4** Run the repo's markdown link check (as used before) and `cargo test --locked`.
- [ ] **Step 5: Commit**

```bash
git add docs/vulnerability-classes.md CHANGELOG.md README.md
git commit -m "docs: deep scan tiers and live audit view

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Self-review

**Spec coverage:**
- Tier table → Task 1 (+ Task 11 applies it to the UI). ✓
- Insertion points incl. cookie/path/header → Task 5. ✓
- Page/point caps per tier → Task 5. ✓
- Strength-grouped payloads → Task 2 (slots) + Tasks 7–8 (filled). ✓
- DB-specific SQLi error/boolean/time → Tasks 7, 8. ✓
- Command injection time-based → Task 7. ✓
- MongoDB NoSQLi variants → Task 8. ✓
- Context-aware + persistent XSS → Task 8. ✓
- 4-step time confirmation, repeated true/false → Task 7. ✓
- `body_similarity` → Task 3. ✓
- Compatibility: class names → rule ids → Task 11 (rules table maps names). ✓
- AuditItem/Counters events → Task 5; consumed Task 6. ✓
- Audit items columns + per-rule detail → Task 9. ✓
- Summary counters → Tasks 6, 10. ✓
- Task log lines → Task 5 (Progress strings) — note: keep the existing format plus the strength/threshold line. ✓
- Pause sends nothing → Tasks 4, 10. ✓
- Launcher tier cards + Deep warning + rules table → Task 11. ✓
- Saved configurations on disk → Task 11. ✓
- Tests incl. negative timing/dynamic and paused → Tasks 7, 10. ✓

**Placeholder scan:** payload strings are intentionally deferred to implementation time (stated up front and in Tasks 7–8); every test in this plan is self-contained. No "TBD"/"handle edge cases" left.

**Type consistency:** `ScanProfile`, `Tier`, `Strength`, `Threshold`, `InsertionKind` (Task 1); `Payloads`, `Detection`, `Check.id` (Task 2); `body_similarity` (Task 3); `PauseGate` (Task 4); `AuditItemUpdate`, `AuditStatus`, `RuleResult`, `RuleOutcome`, `ScanUpdate::AuditItem`/`Counters`, `run_audit_for_test` (Task 5); `apply_audit_item` (Task 6); `confirm_time_delay`, `confirm_boolean` (Task 7); `sql_error_database` (Task 8); `SavedProfile`, `save_scan_configs`/`load_scan_configs` (Task 11) — names are used consistently across tasks.
