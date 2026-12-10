use eframe::egui::Vec2;
use egui_kittest::{kittest::Queryable, Harness, OsThreshold, SnapshotOptions};
use gulpsuite::ui::app::App;
use gulpsuite::workspace::{EventLevel, IssueRecord, IssueSeverity, TaskId, TaskKind, TaskState};

fn harness(dark: bool, width: f32) -> Harness<'static, App> {
    let mut harness = Harness::builder()
        .with_size(Vec2::new(width, 790.0))
        .build_eframe(|cc| {
            let mut app = App::with_context(&cc.egui_ctx);
            app.set_dark(dark);
            let scan = app.workspace.tasks.create(
                TaskKind::Scan,
                "3. Scan of example.test",
                "example.test",
                1,
            );
            app.workspace.tasks.start(scan).unwrap();
            app.workspace.tasks.complete(scan).unwrap();
            for (severity, name) in [
                (IssueSeverity::High, "SQL injection"),
                (IssueSeverity::Medium, "Cross-site scripting"),
                (IssueSeverity::Low, "Missing security header"),
                (IssueSeverity::Info, "Technology disclosure"),
            ] {
                app.workspace.issues.upsert(IssueRecord::new(
                    TaskId(2),
                    name,
                    severity,
                    "Certain",
                    "https://example.test/",
                    None,
                    "Deterministic parity fixture",
                    1,
                ));
            }
            for level in [EventLevel::Info, EventLevel::Warning, EventLevel::Error] {
                app.workspace.events.push(
                    1,
                    level,
                    "Parity fixture",
                    "Task event",
                    Some(TaskId(2)),
                );
            }
            app.memory_text = "Memory: 64MB of 8.00GB".into();
            app.memory_checked = std::time::Instant::now();
            app
        });
    harness.run();
    harness
}

#[test]
fn dashboard_actions_change_task_state() {
    let mut harness = harness(true, 1440.0);
    assert_eq!(harness.state().workspace.tasks.len(), 3);
    harness.get_by_label("New live task").click();
    harness.run();
    assert_eq!(harness.state().workspace.tasks.len(), 4);
    assert!(harness
        .state()
        .workspace
        .tasks
        .iter()
        .any(|task| task.state == TaskState::Running));

    // Clicking "New scan" opens the Gulpsuite Professional Scan Launcher modal window
    harness.get_by_label("New scan").click();
    harness.run();
    assert!(harness.state().panels.scanner.show_launcher);
    assert!(harness.query_by_label("Scan details").is_some());
    assert!(harness.query_by_label("Scan configuration").is_some());
    assert!(harness.query_by_label("Application login").is_some());
    assert!(harness.query_by_label("Resource pool").is_some());
    assert!(harness.query_by_label("Crawl and audit").is_some());
    assert!(harness.query_by_label("Audit selected items").is_some());
    assert!(harness.query_by_label("API-only scan").is_some());
    assert!(harness.query_by_label("URLs to scan").is_some());
    assert!(harness.query_by_label("Protocol settings").is_some());

    harness.get_by_label("Scan configuration").click();
    harness.run();
    assert!(harness.query_by_label("Use a preset scan mode").is_some());
    assert!(harness.query_by_label("Use a custom configuration").is_some());
    assert!(harness.query_by_label("Lightweight").is_some());
    assert!(harness.query_by_label("Fast").is_some());
    assert!(harness.query_by_label("Balanced").is_some());
    assert!(harness.query_by_label("Deep").is_some());
    harness.get_by_label("Lightweight").click();
    harness.run();
    assert_eq!(harness.state().panels.scanner.config_preset, 0);
    harness.get_by_label("Deep").click();
    harness.run();
    assert_eq!(harness.state().panels.scanner.config_preset, 3);
    assert!(harness
        .query_by_label("Remember my choice for future scans")
        .is_some());

    harness.get_by_label("Application login").click();
    harness.run();
    assert!(harness.query_by_label("Use the browser's current session").is_some());

    harness.get_by_label("Resource pool").click();
    harness.run();
    assert!(harness
        .query_by_label("Maximum concurrent requests:")
        .is_some());

    harness.get_by_label("Cancel").click();
    harness.run();
    assert!(!harness.state().panels.scanner.show_launcher);

    // Gulp Scanner reporting wizard (HTML & XML) + Create manual issue + BChecks & Nuclei templates
    assert_eq!(harness.state().panels.scanner.bchecks.len(), 6);
    let html_rep = gulpsuite::ui::panels::scanner::generate_scan_report(harness.state());
    assert!(html_rep.contains("Gulp Scanner Report"));
    assert!(html_rep.contains("SQL injection"));
    harness.state_mut().panels.scanner.report_format = 1;
    let xml_rep = gulpsuite::ui::panels::scanner::generate_scan_report(harness.state());
    assert!(xml_rep.contains("<issues gulpVersion=\"0.1.0\">"));
    assert!(xml_rep.contains("<serialNumber>1000</serialNumber>"));
    harness.state_mut().panels.scanner.report_format = 0;

    harness.state_mut().panels.scanner.show_report_wizard = true;
    harness.run();
    assert!(harness.query_by_label("Report title").is_some());
    assert!(harness.query_by_label("Issue organization").is_some());
    assert!(harness
        .query_by_label("Table of contents levels")
        .is_some());
    assert!(harness.query_by_label("Summary table").is_some());
    assert!(harness.query_by_label("Summary bar chart").is_some());
    harness.state_mut().panels.scanner.show_report_wizard = false;

    harness.state_mut().panels.scanner.show_manual_issue_modal = true;
    harness.run();
    assert!(harness.query_by_label("Create issue").is_some());
    harness.get_by_label("Create issue").click();
    harness.run();
    assert!(!harness.state().panels.scanner.show_manual_issue_modal);
    assert!(harness
        .state()
        .workspace
        .issues
        .iter()
        .any(|i| i.name == "Broken access control"));
}

#[test]
fn proxy_browser_action_reports_missing_bundle_without_starting_listener() {
    let mut harness = harness(true, 1440.0);
    harness.get_by_label("Proxy").click();
    harness.run();
    harness.get_by_label("Open browser").click();
    harness.run();
    assert!(harness.state().status.contains("Bundled Chromium is missing"));
    assert!(harness.state().listening.is_none());
}

#[test]
fn tool_tabs_are_accessible_and_switch_panels() {
    let mut harness = harness(true, 1440.0);
    harness.get_by_label("Target").click();
    harness.run();
    assert_eq!(harness.state().tool, gulpsuite::ui::app::TARGET);
    harness.get_by_label("Dashboard").click();
    harness.run();
    assert_eq!(harness.state().tool, gulpsuite::ui::app::SUITE);
}

#[test]
fn status_drawers_open_and_close_without_losing_selection() {
    let mut harness = harness(true, 1440.0);
    let selected = harness.state().workspace.tasks.selected();
    harness.get_by_label("Event log (3)").click();
    harness.run();
    assert!(harness.state().shell.event_log.open);
    harness.get_by_label("All issues (4)").click();
    harness.run();
    assert!(harness.state().shell.all_issues.open);
    harness.get_by_label("Event log (3)").click();
    harness.run();
    assert!(!harness.state().shell.event_log.open);
    assert_eq!(harness.state().workspace.tasks.selected(), selected);
}

#[test]
fn search_filters_tasks_and_clear_restores_them() {
    let mut harness = harness(true, 1440.0);
    let search = harness
        .query_by_label("Search tasks")
        .expect("task search has a label");
    search.click();
    search.type_text("unmatched phrase");
    harness.run();
    assert_eq!(harness.state().dashboard.search, "unmatched phrase");
    assert!(harness.query_by_label("No matching tasks").is_some());
    harness.state_mut().dashboard.search.clear();
    harness.run();
    assert!(harness.query_by_label("No matching tasks").is_none());
}

#[test]
fn state_filter_can_be_cleared() {
    let mut harness = harness(true, 1440.0);
    harness.get_by_label("Filter").click();
    harness.run();
    harness
        .get_by_role_and_label(eframe::egui::accesskit::Role::CheckBox, "Completed")
        .click();
    harness.run();
    assert!(harness
        .state()
        .dashboard
        .states
        .contains(&TaskState::Completed));
    harness.get_by_label("Filter").click();
    harness.run();
    harness.get_by_label("Clear filters").click();
    harness.run();
    assert!(harness.state().dashboard.states.is_empty());
}

#[test]
fn task_selection_and_pause_resume_work() {
    let mut harness = harness(true, 1440.0);
    harness.get_by_label("3. Scan of example.test").click();
    harness.run();
    assert_eq!(
        harness.state().workspace.tasks.selected(),
        Some(gulpsuite::workspace::TaskId(3))
    );

    let actions = "Task actions: 2. Live audit from Proxy (all traffic)";
    harness.get_by_label(actions).click();
    harness.run();
    harness.get_by_label("Pause").click();
    harness.run();
    assert_eq!(
        harness
            .state()
            .workspace
            .tasks
            .get(gulpsuite::workspace::TaskId(2))
            .unwrap()
            .state,
        TaskState::Paused
    );
    harness.get_by_label(actions).click();
    harness.run();
    harness.get_by_label("Resume").click();
    harness.run();
    assert_eq!(
        harness
            .state()
            .workspace
            .tasks
            .get(gulpsuite::workspace::TaskId(2))
            .unwrap()
            .state,
        TaskState::Running
    );
}

#[test]
fn detach_opens_detail_without_losing_task_identity() {
    let mut harness = harness(true, 1440.0);
    let selected = harness.state().workspace.tasks.selected();
    harness.get_by_label("Detach").click();
    harness.run();
    assert_eq!(
        harness.state().shell.detail_location,
        gulpsuite::ui::shell::DetailLocation::Detached
    );
    assert_eq!(harness.state().shell.detached_task(), selected);
    assert_eq!(harness.state().workspace.tasks.selected(), selected);
    if let Some(close) = harness.query_by_label("Close window") {
        close.click();
        harness.run();
        assert_eq!(
            harness.state().shell.detail_location,
            gulpsuite::ui::shell::DetailLocation::Attached
        );
    }
}

#[test]
fn shell_dashboard_snapshot_light() {
    snapshot(false, "shell-dashboard-light");
}

#[test]
fn shell_dashboard_snapshot_dark() {
    snapshot(true, "shell-dashboard-dark");
}

#[test]
fn gulpsuite_dashboard_empty_snapshot_light() {
    let mut harness = Harness::builder()
        .with_size(Vec2::new(1440.0, 790.0))
        .build_eframe(|cc| {
            let mut app = App::with_context(&cc.egui_ctx);
            app.set_dark(false);
            app.memory_text = "Memory: 215.6MB of 2.00GB".into();
            app.memory_checked = std::time::Instant::now();
            app
        });
    harness.run();
    harness.snapshot_options(
        "gulpsuite-dashboard-empty-light",
        &SnapshotOptions::new()
            .threshold(0.6)
            .failed_pixel_count_threshold(OsThreshold::new(10)),
    );
}

#[test]
fn dashboard_reference_controls_remain_connected_to_real_task_data() {
    let mut harness = harness(false, 1440.0);
    for label in [
        "Rate this at GitHub",
        "View all",
        "View configuration",
        "Total audit items:",
        "Audit items completed:",
    ] {
        assert!(harness.query_by_label(label).is_some(), "missing {label}");
    }
    harness.get_by_label("View all").click();
    harness.run();
    assert_eq!(harness.state().view, 3);
}

#[test]
fn ai_wip_is_available_from_gulp_style_status_control() {
    let mut harness = harness(false, 1440.0);
    harness.get_by_label("Check for updates").click();
    harness.run();
    assert!(harness.state().show_update_modal);
    harness.state_mut().show_update_modal = false;
    harness.run();
    harness.get_by_label("AI assistant (WIP)").click();
    harness.run();
    assert_eq!(
        harness.state().wip.active(),
        Some(gulpsuite::ui::wip::WipFeature::Ai)
    );
}

#[test]
fn view_configuration_opens_the_selected_task_not_global_settings() {
    let mut harness = harness(false, 1440.0);
    harness.get_by_label("View configuration").click();
    harness.run();
    assert!(harness.state().dashboard.show_configuration);
    assert!(!harness.state().show_settings);
}

#[test]
fn intercept_toolbar_controls_the_proxy_even_when_the_queue_is_empty() {
    let mut harness = harness(false, 1440.0);
    harness.get_by_label("Proxy").click();
    harness.run();
    harness.get_by_label("Intercept is on").click();
    harness.run();
    assert!(!harness.state().proxy.intercepting());
    harness.get_by_label("Intercept is off").click();
    harness.run();
    assert!(harness.state().proxy.intercepting());
}

#[test]
fn send_to_intruder_preserves_target_and_request_without_starting_an_attack() {
    let mut harness = harness(false, 1440.0);
    harness.state_mut().tool = gulpsuite::ui::app::REPEATER;
    harness.state_mut().panels.repeater.active_mut().host = "https://example.test:8443".into();
    harness.state_mut().panels.repeater.active_mut().raw =
        "POST /x HTTP/1.1\r\nHost: example.test\r\n\r\nbody".into();
    harness.run();
    harness.get_by_label("Send to Intruder").click();
    harness.run();
    assert_eq!(harness.state().tool, gulpsuite::ui::app::INTRUDER);
    assert_eq!(
        harness.state().panels.intruder.host,
        "https://example.test:8443"
    );
    assert!(harness.state().panels.intruder.template.ends_with("body"));
    assert!(!harness.state().panels.intruder.running);
}

#[test]
fn held_https_send_to_intruder_keeps_tls_and_the_edited_service() {
    let mut harness = harness(false, 1440.0);
    harness.state_mut().tool = gulpsuite::ui::app::PROXY;
    let raw = "GET /edited?q=value HTTP/1.1\r\nHost: edited.test:9443\r\n\r\n";
    harness.state_mut().held.push(gulpsuite::proxy::HeldInfo {
        id: 42,
        kind: gulpsuite::proxy::HeldKind::Request,
        method: "GET".into(),
        target: "https://original.test:8443/original".into(),
        raw: raw.into(),
    });
    harness.run();
    harness.get_by_label("To Intruder").click();
    harness.run();
    assert_eq!(
        harness.state().panels.intruder.host,
        "https://edited.test:9443/edited?q=value"
    );
    assert!(harness.state().panels.intruder.template.contains("§value§"));
}

fn snapshot(dark: bool, name: &str) {
    let mut harness = harness(dark, 1440.0);
    harness.snapshot_options(
        name,
        &SnapshotOptions::new()
            .threshold(0.6)
            .failed_pixel_count_threshold(OsThreshold::new(10)),
    );
}

#[test]
fn narrow_shell_keeps_selected_tool_accessible() {
    let mut harness = harness(true, 640.0);
    harness.state_mut().tool = gulpsuite::ui::app::EXTENSIONS;
    harness.run();
    assert_eq!(
        harness.state().shell.active_tool,
        gulpsuite::ui::app::EXTENSIONS
    );
    assert!(harness.query_by_label("Extensions").is_some());
}

#[test]
fn target_proxy_organizer_logger_empty_states_and_intruder_subtabs_work() {
    let mut harness = harness(false, 1440.0);

    // Target: Site map URL/Crawl view toggle + empty state + live Issues tab
    harness.get_by_label("Target").click();
    harness.run();
    assert!(harness.query_by_label("Site map URL view is empty").is_some());
    assert!(harness.query_by_label("Learn more").is_some());
    assert!(harness.query_by_label("Open browser").is_some());
    harness.get_by_label("Crawl paths view").click();
    harness.run();
    assert!(harness
        .query_by_label("Site map crawl paths view is empty")
        .is_some());
    harness.get_by_label("Issues").click();
    harness.run();
    harness.get_by_label("Project findings").click();
    harness.run();
    assert!(harness.query_by_label("SQL injection").is_some());

    // Proxy: Intercept, HTTP history, WebSockets history empty states
    harness.get_by_label("Proxy").click();
    harness.run();
    assert!(harness
        .query_by_label("Waiting for traffic to intercept")
        .is_some());
    harness.get_by_label("HTTP history").click();
    harness.run();
    assert!(harness.query_by_label("HTTP history is empty").is_some());
    harness.get_by_label("WebSockets history").click();
    harness.run();
    assert!(harness
        .query_by_label("WebSockets history is empty")
        .is_some());

    // Intruder: side-by-side Positions + Payloads / Resource pool / Settings side panel + Getting started
    harness.get_by_label("Intruder").click();
    harness.run();
    assert!(harness.query_by_label("Add §").is_some());
    assert!(harness.query_by_label("Clear §").is_some());
    assert!(harness.query_by_label("Auto §").is_some());
    assert!(harness.query_by_label("Start attack").is_some());
    harness.get_by_label("Payloads").click();
    harness.run();
    assert!(harness.query_by_label("Payload set 1").is_some());
    assert!(harness.query_by_label("Payload count:").is_some());
    assert!(harness.query_by_label("Request count:").is_some());
    assert!(harness.query_by_label("Add payload set").is_some());
    assert!(harness.query_by_label("Deduplicate").is_some());
    harness.get_by_label("Resource pool").click();
    harness.run();
    assert!(harness
        .query_by_label("Maximum concurrent requests")
        .is_some());
    harness.get_by_label("Attack settings").click();
    harness.run();
    assert!(harness.query_by_label("Grep - match").is_some());
    assert!(harness.query_by_label("Grep - extract").is_some());
    assert!(harness.query_by_label("Redirections").is_some());
    harness.state_mut().panels.intruder.show_getting_started = true;
    harness.run();
    assert!(harness.query_by_label("Don't show this again").is_some());
    harness.get_by_label("Don't show this again").click();
    harness.run();

    // Logger: Capture filter bar + empty state
    harness.get_by_label("Logger").click();
    harness.run();
    assert!(harness.query_by_label("Logger is empty").is_some());
    assert!(harness.query_by_label("Logging on").is_some());

    // Organizer: persistent Collections sidebar + empty inbox + "+ New" saves Repeater request
    harness.get_by_label("Organizer").click();
    harness.run();
    assert!(harness.query_by_label("Collections").is_some());
    assert!(harness.query_by_label("Organizer inbox is empty").is_some());
    harness.get_by_label("+ New").click();
    harness.run();
    assert_eq!(harness.state().organizer.len(), 1);
    assert!(harness.query_by_label("Organizer inbox is empty").is_none());

    // Proxy settings: listener controls + CA export + portal URL
    harness.get_by_label("Proxy").click();
    harness.run();
    harness.get_by_label("Proxy settings").click();
    harness.run();
    assert!(harness.query_by_label("Proxy listeners").is_some());
    assert!(harness.query_by_label("CA certificate").is_some());
    assert!(harness.query_by_label("Copy CA PEM").is_some());
    assert!(harness.query_by_label("Copy SPKI pin").is_some());

    // Proxy HTTP history: in-scope and 4xx/5xx filtering
    harness.state_mut().panels.target_panel.scope = "allowed.test".into();
    for (target, status, host) in [
        ("https://allowed.test/ok", 200, "allowed.test"),
        ("https://allowed.test/fail", 500, "allowed.test"),
        ("https://outofscope.test/fail", 500, "outofscope.test"),
    ] {
        let state = harness.state_mut();
        gulpsuite::ui::app::retain(
            &mut state.log,
            gulpsuite::ui::app::Transaction {
                method: "GET".into(),
                target: target.into(),
                status,
                bytes: 42,
                host: host.into(),
                secure: true,
                request: format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"),
                response: format!("HTTP/1.1 {status} TEST\r\n\r\n"),
                truncated: false,
                tool: false,
            },
            42,
            &mut state.log_version,
        );
    }
    harness.get_by_label("HTTP history").click();
    harness.run();
    assert!(harness.query_by_label("/ok").is_some());
    assert!(harness.query_by_label("https://outofscope.test").is_some());
    harness
        .get_by_role_and_label(eframe::egui::accesskit::Role::CheckBox, "In-scope only")
        .click();
    harness.run();
    assert!(harness.query_by_label("/ok").is_some());
    assert!(harness.query_by_label("https://outofscope.test").is_none());
    harness
        .get_by_role_and_label(eframe::egui::accesskit::Role::CheckBox, "4xx/5xx only")
        .click();
    harness.run();
    assert!(harness.query_by_label("/ok").is_none());
    assert!(harness.query_by_label("/fail").is_some());

    // Toggle Filter on -> Filter off restores unfiltered rows without clearing settings
    harness.get_by_label("Filter on").click();
    harness.run();
    assert!(harness.query_by_label("/ok").is_some());
    assert!(harness.query_by_label("https://outofscope.test").is_some());

    // Column sorting in HTTP history: Status -> Status ▲ -> Status ▼ -> Status
    harness.get_by_label("Status code").click();
    harness.run();
    assert_eq!(harness.state().panels.proxy_panel.sort_column, Some(6));
    assert!(harness.state().panels.proxy_panel.sort_ascending);
    assert!(harness.query_by_label("Status code ▲").is_some());
    harness.get_by_label("Status code ▲").click();
    harness.run();
    assert!(!harness.state().panels.proxy_panel.sort_ascending);
    assert!(harness.query_by_label("Status code ▼").is_some());

    // Filter settings modal window opens with Gulp Configure filter controls
    harness.get_by_label("Filter settings").click();
    harness.run();
    assert!(harness.query_by_label("Settings mode").is_some());
    assert!(harness.query_by_label("Bambda mode").is_some());
    assert!(harness.query_by_label("Filter by MIME type").is_some());
    assert!(harness.query_by_label("Filter by status code").is_some());
    assert!(harness
        .query_by_label("Filter by file extension")
        .is_some());
    assert!(harness.query_by_label("Show all").is_some());
    harness.get_by_label("Filter settings").click();
    harness.run();

    // Decoder: multi-layer Smart decode (URL-encoded Base64 -> "hello") + Text/Hex view
    harness.get_by_label("Decoder").click();
    harness.run();
    harness.state_mut().panels.decoder.input = "aGVsbG8%3D".into();
    harness.get_by_label("Smart decode").click();
    harness.run();
    assert_eq!(harness.state().panels.decoder.output, "hello");
    harness.get_by_label("Hex").click();
    harness.run();
    assert!(harness.state().panels.decoder.hex_view);

    // Comparer: Words and Bytes diff modes
    harness.get_by_label("Comparer").click();
    harness.run();
    harness.state_mut().panels.comparer.left = "one\ntwo".into();
    harness.state_mut().panels.comparer.right = "one\nthree".into();
    harness.get_by_label("Words").click();
    harness.run();
    assert!(!harness.state().panels.comparer.rows.is_empty());
    harness.get_by_label("Bytes").click();
    harness.run();
    assert!(harness.state().panels.comparer.byte_mode);

    // Sequencer: Live capture / Manual load / Sequencer settings sub-tabs
    harness.get_by_label("Sequencer").click();
    harness.run();
    assert!(harness
        .query_by_label("Select live capture request")
        .is_some());
    harness.get_by_label("Sequencer settings").click();
    harness.run();
    assert!(harness.query_by_label("Token handling").is_some());

    // Repeater: 50/50 Getting started screen when untouched, then active tab workspace
    harness.get_by_label("Repeater").click();
    harness.run();
    assert!(harness
        .query_by_label_contains("To get started, send a request to Repeater")
        .is_some());
    assert!(harness.query_by_label("Don't show this again").is_some());
    harness.get_by_label("Don't show this again").click();
    harness.state_mut().panels.repeater.active_mut().host = "http://origin.test".into();
    harness.state_mut().panels.repeater.active_mut().raw =
        "GET /login?user=alice&role=admin HTTP/1.1\r\nHost: origin.test\r\n\r\n".into();
    harness.state_mut().panels.repeater.active_mut().status = Some(302);
    harness.state_mut().panels.repeater.active_mut().elapsed_ms = 14;
    harness.state_mut().panels.repeater.active_mut().response =
        "HTTP/1.1 302 Found\r\nLocation: https://redirected.test:8443/login?step=2\r\n\r\n".into();
    harness.run();
    assert!(harness.query_by_label("Follow redirection").is_some());
    assert!(harness.query_by_label("History").is_some());
    assert!(harness.query_by_label("...").is_some());
    let api_eps = gulpsuite::ui::panels::scanner::parse_api_definition(
        r#"{"openapi":"3.0.0","paths":{"/api/items":{"get":{},"post":{}}}}"#,
        "https://api.example.test",
    );
    assert_eq!(api_eps.len(), 2);
    harness.get_by_label("Change method").click();
    harness.run();
    assert!(harness
        .state()
        .panels
        .repeater
        .active()
        .raw
        .starts_with("POST /login HTTP/1.1"));
    assert!(harness
        .state()
        .panels
        .repeater
        .active()
        .raw
        .ends_with("user=alice&role=admin"));
    let curl = gulpsuite::ui::app::Transaction::to_curl_command(
        "https://origin.test/login",
        &harness.state().panels.repeater.active().raw,
    );
    assert!(curl.contains("curl -i -s -k -X POST"));
    assert!(curl.contains("--data-raw 'user=alice&role=admin'"));

    // Engagement tools: Generate CSRF PoC
    let poc = gulpsuite::ui::app::Transaction::generate_csrf_poc(
        "https://origin.test/login",
        &harness.state().panels.repeater.active().raw,
        true,
    );
    assert!(poc.contains("<form action=\"https://origin.test/login\" method=\"POST\">"));
    assert!(poc.contains("<input type=\"hidden\" name=\"user\" value=\"alice\" />"));
    assert!(poc.contains("document.forms[0].submit();"));

    // Discover -> Try it out jumps to Extensions Bambda editor
    harness.get_by_label("Discover").click();
    harness.run();
    harness.get_by_label("Try it out").click();
    harness.run();
    assert_eq!(harness.state().tool, gulpsuite::ui::app::EXTENSIONS);

    // Collaborator: Payload generator + Copy to clipboard + Poll now
    harness.get_by_label("Collaborator").click();
    harness.run();
    assert!(harness.query_by_label("Payload generator").is_some());
    assert!(harness.query_by_label("Copy to clipboard").is_some());
    harness.get_by_label("Poll now").click();
    harness.run();

    // Multi-category Settings window + Top menu bar + Proxy settings 9 sections
    harness.state_mut().show_settings = true;
    harness.state_mut().show_menu_bar = true;
    harness.run();
    assert!(harness.query_by_label("Suite › Project files").is_some());
    assert!(harness.query_by_label("Tools › Intruder").is_some());
    assert!(harness.query_by_label("Project › Scope, Tasks & Logging").is_some());
    assert!(harness.query_by_label("Sessions › Cookie jar & Handling").is_some());
    assert!(harness.query_by_label("Network › Connections, HTTP & TLS").is_some());
    harness.get_by_label("Tools › Intruder").click();
    harness.run();
    assert!(harness.query_by_label("Intruder configuration").is_some());
    harness.get_by_label("Tools › Proxy").click();
    harness.run();
    assert!(harness.query_by_label("Proxy listeners").is_some());
    assert!(harness
        .query_by_label("Request and response interception rules")
        .is_some());
    assert!(harness
        .query_by_label("WebSocket interception rules")
        .is_some());
    assert!(harness.query_by_label("Response modification rules").is_some());
    assert!(harness
        .query_by_label("HTTP and WebSocket match and replace rules")
        .is_some());
    assert!(harness.query_by_label("TLS pass through").is_some());
    assert!(harness.query_by_label("Miscellaneous").is_some());
}

#[test]
fn native_setup_wizard_steps_through_welcome_and_directory_screens() {
    use gulpsuite::installer::{SetupStep, SetupWizard};
    let mut harness = Harness::builder()
        .with_size(Vec2::new(680.0, 440.0))
        .build_eframe(|_cc| SetupWizard::default());
    harness.run();
    assert_eq!(harness.state().step, SetupStep::Welcome);
    assert!(harness
        .query_by_label(concat!("Welcome to the Gulpsuite ", env!("CARGO_PKG_VERSION"), " Setup Wizard"))
        .is_some());
    harness.get_by_label("Next >").click();
    harness.run();
    assert_eq!(harness.state().step, SetupStep::Directory);
    assert!(harness
        .query_by_label("Select Destination Directory")
        .is_some());
    assert!(harness.query_by_label("Install").is_some());

    // Verify compact responsive mode at narrow window dimensions (480x340)
    let mut compact_harness = Harness::builder()
        .with_size(Vec2::new(480.0, 340.0))
        .build_eframe(|_cc| SetupWizard::default());
    compact_harness.run();
    assert!(compact_harness.query_by_label("Next >").is_some());
    compact_harness.get_by_label("Next >").click();
    compact_harness.run();
    assert!(compact_harness.query_by_label("Install").is_some());
    assert!(compact_harness.query_by_label("< Back").is_some());
}

fn right_click(harness: &mut Harness<'_, App>, pos: eframe::egui::Pos2) {
    harness
        .input_mut()
        .events
        .push(eframe::egui::Event::PointerMoved(pos));
    harness
        .input_mut()
        .events
        .push(eframe::egui::Event::PointerButton {
            pos,
            button: eframe::egui::PointerButton::Secondary,
            pressed: true,
            modifiers: eframe::egui::Modifiers::NONE,
        });
    harness.step();
    harness
        .input_mut()
        .events
        .push(eframe::egui::Event::PointerButton {
            pos,
            button: eframe::egui::PointerButton::Secondary,
            pressed: false,
            modifiers: eframe::egui::Modifiers::NONE,
        });
    harness.step();
}

#[test]
fn context_menu_persists_across_frames_on_tables_and_message_panes() {
    let mut harness = harness(false, 1440.0);
    harness
        .state_mut()
        .log
        .push_back(gulpsuite::ui::app::Transaction {
            method: "GET".into(),
            target: "https://example.com/api/items?id=1".into(),
            status: 200,
            bytes: 42,
            host: "example.com".into(),
            secure: true,
            request: "GET /api/items?id=1 HTTP/1.1\r\nHost: example.com\r\n\r\n".into(),
            response: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"
                .into(),
            truncated: false,
            tool: false,
        });
    harness.state_mut().log_version += 1;
    harness.get_by_label("Proxy").click();
    harness.run();
    harness.get_by_label("HTTP history").click();
    harness.run();

    // Right-click a row in Proxy -> HTTP history and step multiple subsequent frames;
    // the context menu must remain open after the initial secondary_clicked() frame.
    let row_pos = harness.get_by_label("https://example.com").rect().center();
    right_click(&mut harness, row_pos);
    harness.step();
    harness.step();
    harness.step();
    assert!(
        harness.query_by_label("Send to Repeater").is_some(),
        "Context menu must stay open across subsequent frames"
    );
    assert!(harness.query_by_label("Send to Intruder").is_some());
    assert!(harness.query_by_label("Send to Organizer").is_some());
    assert!(harness.query_by_label("Add to scope").is_some());
    assert!(harness.query_by_label("Exclude from scope").is_some());
    assert!(harness.query_by_label("Copy as curl command").is_some());
    assert!(harness
        .query_by_label("Record an issue › Create an issue")
        .is_some());
    assert!(harness.query_by_label("Report issues…").is_some());

    // Clicking "Send to Repeater" on a later frame must execute the action and switch tools.
    harness.get_by_label("Send to Repeater").click();
    harness.run();
    assert_eq!(harness.state().tool, gulpsuite::ui::app::REPEATER);

    // Switch back to Proxy -> HTTP history, and right-click inside the Request message viewer
    // (including in the blank space below the HTTP headers); verify its context menu opens
    // and persists across multiple subsequent frames.
    harness.get_by_label("Proxy").click();
    harness.run();
    harness.get_by_label("HTTP history").click();
    harness.run();
    let msg_rect = harness
        .get_by_label_contains("GET /api/items?id=1 HTTP/1.1")
        .rect();
    let blank_space_pos = eframe::egui::pos2(msg_rect.min.x + 120.0, msg_rect.max.y + 40.0);
    right_click(&mut harness, blank_space_pos);
    harness.step();
    harness.step();
    harness.step();
    assert!(
        harness.query_by_label("Send to Repeater").is_some(),
        "Message pane right-click context menu must open on blank space and stay open across frames"
    );
    assert!(harness.query_by_label("Request in browser").is_some());

    // Verify block-selection ("block") + Add § / Clear § in Intruder AND right-click on blocked selection
    harness.get_by_label("Intruder").click();
    harness.state_mut().panels.intruder.template =
        "POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nuser=carlos&pass=secret".into();
    harness.run();
    // Simulate blocking "carlos" (char range 48..54) in the Intruder Positions editor
    let tmpl = harness.state().panels.intruder.template.clone();
    let start_idx = tmpl.find("carlos").unwrap();
    let end_idx = start_idx + "carlos".len();
    gulpsuite::ui::panels::record_message_selection(
        "intruder-positions-edit",
        start_idx..end_idx,
        &tmpl,
    );
    harness.run();
    harness.get_by_label("Add §").click();
    harness.run();
    assert!(
        harness.state().panels.intruder.template.contains("user=§carlos§&pass=secret"),
        "Add § must wrap the blocked selection in §...§: {}",
        harness.state().panels.intruder.template
    );

    // Right-click in the Intruder request editor while a selection is active;
    // verify "Copy selection" and "Send selection to Decoder" appear and persist across frames.
    let tmpl2 = harness.state().panels.intruder.template.clone();
    let sec_byte_start = tmpl2.find("secret").unwrap();
    let sec_char_start = tmpl2[..sec_byte_start].chars().count();
    let sec_char_end = sec_char_start + "secret".chars().count();
    gulpsuite::ui::panels::record_message_selection(
        "intruder-positions-edit",
        sec_char_start..sec_char_end,
        &tmpl2,
    );
    let add_btn_rect = harness.get_by_label("Add §").rect();
    right_click(
        &mut harness,
        eframe::egui::pos2(add_btn_rect.min.x + 60.0, add_btn_rect.max.y + 40.0),
    );
    harness.step();
    harness.step();
    assert!(
        harness.query_by_label("Copy selection").is_some(),
        "Right-clicking with blocked text must offer Copy selection"
    );
    assert!(
        harness.query_by_label("Send selection to Decoder").is_some(),
        "Right-clicking with blocked text must offer Send selection to Decoder"
    );
    harness.get_by_label("Send selection to Decoder").click();
    harness.run();
    assert_eq!(harness.state().tool, gulpsuite::ui::app::DECODER);
    assert_eq!(harness.state().panels.decoder.input, "secret");
}

#[test]
fn generate_documentation_screenshots() {
    let out_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/screenshots");
    std::fs::create_dir_all(&out_dir).expect("create docs/screenshots");

    // 1. Dashboard (Light) — with platform fonts (SF Pro + Menlo) installed
    let mut h_light = harness(false, 1440.0);
    gulpsuite::ui::app::install_fonts(&h_light.ctx);
    h_light.run();
    h_light
        .render()
        .expect("render dashboard light")
        .save(out_dir.join("01-dashboard-light.png"))
        .expect("save 01-dashboard-light.png");

    // 2. Dashboard (Dark)
    let mut h_dark = harness(true, 1440.0);
    gulpsuite::ui::app::install_fonts(&h_dark.ctx);
    h_dark.run();
    h_dark
        .render()
        .expect("render dashboard dark")
        .save(out_dir.join("02-dashboard-dark.png"))
        .expect("save 02-dashboard-dark.png");

    // Seed sample HTTP traffic for Target, Proxy, Intruder, Repeater, Decoder
    for (method, target, status, req, resp) in [
        (
            "GET",
            "https://ginandjuice.shop/catalog/product?productId=3",
            200u16,
            "GET /catalog/product?productId=3 HTTP/1.1\r\nHost: ginandjuice.shop\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36\r\nAccept: text/html,application/xhtml+xml\r\nCookie: session=eyJhbGciOiJIUzI1NiJ9\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\nContent-Length: 248\r\n\r\n<!DOCTYPE html>\n<html>\n  <head>\n    <link href='/resources/css/labsEcommerce.css' rel='stylesheet'>\n    <title>Pineapple Edition Cocktail</title>\n  </head>\n  <body>\n    <h1>Pineapple Edition</h1>\n  </body>\n</html>",
        ),
        (
            "POST",
            "https://ginandjuice.shop/api/v1/login",
            302u16,
            "POST /api/v1/login HTTP/1.1\r\nHost: ginandjuice.shop\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 29\r\n\r\nusername=carlos&password=test",
            "HTTP/1.1 302 Found\r\nLocation: /my-account?id=carlos\r\nSet-Cookie: session=s3cr3t_t0k3n; HttpOnly; Secure\r\nContent-Length: 0\r\n\r\n",
        ),
        (
            "GET",
            "https://ginandjuice.shop/my-account?id=carlos",
            200u16,
            "GET /my-account?id=carlos HTTP/1.1\r\nHost: ginandjuice.shop\r\nCookie: session=s3cr3t_t0k3n\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"username\":\"carlos\",\"role\":\"user\",\"apiKey\":\"ak_live_98f12b4c\"}",
        ),
    ] {
        h_light
            .state_mut()
            .log
            .push_back(gulpsuite::ui::app::Transaction {
                method: method.into(),
                target: target.into(),
                status,
                bytes: resp.len() as u64,
                host: "ginandjuice.shop".into(),
                secure: true,
                request: req.into(),
                response: resp.into(),
                truncated: false,
                tool: false,
            });
    }
    h_light.state_mut().log_version += 1;

    // 3. New Scan Launcher window
    h_light.get_by_label("New scan").click();
    h_light.state_mut().panels.scanner.urls_to_scan =
        "https://ginandjuice.shop/\nhttps://ginandjuice.shop/catalog".into();
    h_light.run();
    h_light
        .render()
        .expect("render new scan launcher")
        .save(out_dir.join("03-new-scan-launcher.png"))
        .expect("save 03-new-scan-launcher.png");
    h_light.state_mut().panels.scanner.show_launcher = false;

    // 4. Target -> Site map & Target -> Issues
    h_light.get_by_label("Target").click();
    h_light.state_mut().panels.target_panel.host = Some("https://ginandjuice.shop".into());
    h_light.state_mut().panels.target_panel.path =
        Some("/catalog/product?productId=3".into());
    h_light.run();
    h_light
        .render()
        .expect("render target sitemap")
        .save(out_dir.join("04-target-sitemap.png"))
        .expect("save 04-target-sitemap.png");

    h_light.state_mut().view = 2;
    h_light.state_mut().panels.target_panel.selected_issue = Some(0);
    h_light.run();
    h_light
        .render()
        .expect("render target issues")
        .save(out_dir.join("04b-target-issues.png"))
        .expect("save 04b-target-issues.png");
    h_light.state_mut().view = 0;

    // 5. Proxy -> HTTP history
    h_light.get_by_label("Proxy").click();
    h_light.run();
    h_light.get_by_label("HTTP history").click();
    h_light.state_mut().panels.proxy_panel.selected = Some(0);
    h_light.run();
    h_light
        .render()
        .expect("render proxy history")
        .save(out_dir.join("05-proxy-history.png"))
        .expect("save 05-proxy-history.png");

    // 6. Intruder Getting Started & Attack workspace
    h_light.get_by_label("Intruder").click();
    h_light.state_mut().panels.intruder.show_getting_started = true;
    h_light.run();
    h_light
        .render()
        .expect("render intruder getting started")
        .save(out_dir.join("06a-intruder-getting-started.png"))
        .expect("save 06a-intruder-getting-started.png");

    h_light.state_mut().panels.intruder.show_getting_started = false;
    h_light.state_mut().panels.intruder.host = "https://ginandjuice.shop".into();
    h_light.state_mut().panels.intruder.template =
        "POST /api/v1/login HTTP/1.1\r\nHost: ginandjuice.shop\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nusername=§carlos§&password=§test§".into();
    h_light.state_mut().panels.intruder.payload_sets[0].values =
        "admin\ncarlos\nwiener\nadministrator\nroot".into();
    h_light.run();
    h_light
        .render()
        .expect("render intruder")
        .save(out_dir.join("06-intruder-attack.png"))
        .expect("save 06-intruder-attack.png");

    // 7. Repeater Getting Started screen
    h_light.get_by_label("Repeater").click();
    h_light.run();
    h_light
        .render()
        .expect("render repeater getting started")
        .save(out_dir.join("07-repeater-getting-started.png"))
        .expect("save 07-repeater-getting-started.png");

    // 8. Repeater active tab workspace
    h_light.state_mut().panels.repeater.show_getting_started = false;
    h_light.state_mut().panels.repeater.active_mut().name = "1".into();
    h_light.state_mut().panels.repeater.active_mut().host =
        "https://ginandjuice.shop".into();
    h_light.state_mut().panels.repeater.active_mut().raw =
        "GET /product?productId=3 HTTP/1.1\r\nHost: ginandjuice.shop\r\nSec-Ch-Ua: \"Not A;Brand\";v=\"99\", \"Chromium\";v=\"124\"\r\nSec-Ch-Ua-Mobile: ?0\r\nUpgrade-Insecure-Requests: 1\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\r\n".into();
    h_light.state_mut().panels.repeater.active_mut().status = Some(200);
    h_light.state_mut().panels.repeater.active_mut().elapsed_ms = 18;
    h_light.state_mut().panels.repeater.active_mut().response =
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\nContent-Length: 4142\r\n\r\n<!DOCTYPE html>\n<html>\n  <head>\n    <link href=/resources/labheader/css/academyLabHeader.css rel=stylesheet>\n    <link href=/resources/css/labsEcommerce.css rel=stylesheet>\n    <title>\n      Information disclosure in error messages\n    </title>\n  </head>\n  <body>\n    <section class=\"product-detail\">\n      <h2>Pineapple Edition Cocktail</h2>\n    </section>\n  </body>\n</html>".into();
    h_light.run();
    h_light
        .render()
        .expect("render repeater workspace")
        .save(out_dir.join("08-repeater-workspace.png"))
        .expect("save 08-repeater-workspace.png");

    // 9. Decoder
    h_light.get_by_label("Decoder").click();
    h_light.state_mut().panels.decoder.input =
        "eyJ1c2VybmFtZSI6ImNhcmxvcyIsInJvbGUiOiJhZG1pbiJ9".into();
    h_light.run();
    h_light.get_by_label("Smart decode").click();
    h_light.run();
    h_light
        .render()
        .expect("render decoder")
        .save(out_dir.join("09-decoder-smart-decode.png"))
        .expect("save 09-decoder-smart-decode.png");

    // 10. Collaborator (matching `gulp-collaborator-tut-4-polling-for-interactions.png`)
    h_light.get_by_label("Collaborator").click();
    h_light.state_mut().panels.collaborator_hits = vec![
        gulpsuite::collaborator::Hit {
            kind: "DNS".into(),
            method: "A".into(),
            path: "xlmmyqvknz5x645l19w1cxs4xv3srif7.oastify.com".into(),
            peer: "3.251.105.10".into(),
            host: "xlmmyqvknz5x645l19w1cxs4xv3srif7.oastify.com".into(),
            resolved: Some("127.0.0.1".into()),
            timestamp_utc: "2026-Oct-21 12:41:30.756 UTC".into(),
            payload_id: "xlmmyqvknz5x645l19w1cxs4xv3srif7".into(),
            raw_request: ";; QUESTION SECTION:\r\n;xlmmyqvknz5x645l19w1cxs4xv3srif7.oastify.com.\tIN\tA".into(),
            raw_response: ";; ANSWER SECTION:\r\nxlmmyqvknz5x645l19w1cxs4xv3srif7.oastify.com.\t60\tIN\tA\t127.0.0.1".into(),
            read: false,
            comment: String::new(),
            highlight: None,
        },
        gulpsuite::collaborator::Hit {
            kind: "DNS".into(),
            method: "A".into(),
            path: "xlmmyqvknz5x645l19w1cxs4xv3srif7.oastify.com".into(),
            peer: "3.251.128.115".into(),
            host: "xlmmyqvknz5x645l19w1cxs4xv3srif7.oastify.com".into(),
            resolved: Some("127.0.0.1".into()),
            timestamp_utc: "2026-Oct-21 12:41:30.755 UTC".into(),
            payload_id: "xlmmyqvknz5x645l19w1cxs4xv3srif7".into(),
            raw_request: ";; QUESTION SECTION:\r\n;xlmmyqvknz5x645l19w1cxs4xv3srif7.oastify.com.\tIN\tA".into(),
            raw_response: ";; ANSWER SECTION:\r\nxlmmyqvknz5x645l19w1cxs4xv3srif7.oastify.com.\t60\tIN\tA\t127.0.0.1".into(),
            read: true,
            comment: String::new(),
            highlight: None,
        },
        gulpsuite::collaborator::Hit {
            kind: "HTTP".into(),
            method: "GET".into(),
            path: "/".into(),
            peer: "34.253.173.2".into(),
            host: "xlmmyqvknz5x645l19w1cxs4xv3srif7.oastify.com".into(),
            resolved: None,
            timestamp_utc: "2026-Oct-21 12:41:31.124 UTC".into(),
            payload_id: "xlmmyqvknz5x645l19w1cxs4xv3srif7".into(),
            raw_request: "GET / HTTP/1.1\r\nHost: xlmmyqvknz5x645l19w1cxs4xv3srif7.oastify.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n".into(),
            raw_response: "HTTP/1.1 200 OK\r\nServer: Collaborator\r\n\r\n<html><body>collaborator cr4393h3ipr3hi30f3jif3op</body></html>".into(),
            read: false,
            comment: String::new(),
            highlight: None,
        },
    ];
    h_light.state_mut().panels.collaborator_panel.selected_hit = Some(1);
    h_light.run();
    h_light
        .render()
        .expect("render collaborator")
        .save(out_dir.join("10-collaborator-interactions.png"))
        .expect("save 10-collaborator-interactions.png");
}

#[test]
fn http_history_uses_bounded_columns_and_whole_row_selection() {
    let mut h = harness(false, 1440.0);
    for (path, bytes) in [
        ("/short".to_string(), 12345),
        (format!("/{}", "long-path".repeat(80)), 67890),
    ] {
        h.state_mut()
            .log
            .push_back(gulpsuite::ui::app::Transaction {
                method: "GET".into(),
                target: format!("https://history.test{path}"),
                status: 200,
                bytes,
                host: "history.test".into(),
                secure: true,
                request: format!("GET {path} HTTP/1.1\r\nHost: history.test\r\n\r\n"),
                response:
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>History</title>"
                        .into(),
                truncated: false,
                tool: false,
            });
    }
    h.state_mut().log_version += 1;
    h.get_by_label("Proxy").click();
    h.run();
    h.get_by_label("HTTP history").click();
    h.run();
    assert!(
        h.query_by_label("/short").is_some(),
        "URL column must show the path and query"
    );
    let url = h.get_by_label("/short").rect();
    let length = h.get_by_label("12345").rect();
    assert!(url.width() <= 400.0, "Long URLs must not expand columns");
    assert!(
        length.right() < 1440.0,
        "Length must remain in the viewport"
    );
    assert!(
        h.query_by_label("To Repeater").is_none(),
        "Actions belong in the row context menu"
    );
    let edge = h.get_by_label("URL").rect().right_center();
    h.input_mut().events.extend([
        eframe::egui::Event::PointerMoved(edge),
        eframe::egui::Event::PointerButton {
            pos: edge,
            button: eframe::egui::PointerButton::Primary,
            pressed: true,
            modifiers: Default::default(),
        },
    ]);
    h.step();
    let moved = edge + eframe::egui::vec2(50.0, 0.0);
    h.input_mut()
        .events
        .push(eframe::egui::Event::PointerMoved(moved));
    h.step();
    h.input_mut()
        .events
        .push(eframe::egui::Event::PointerButton {
            pos: moved,
            button: eframe::egui::PointerButton::Primary,
            pressed: false,
            modifiers: Default::default(),
        });
    h.run();
    assert!(
        (h.get_by_label("/short").rect().width() - url.width() - 50.0).abs() < 2.0,
        "Dragging a header divider must resize its column by the drag distance"
    );

    h.get_by_label("12345").click();
    h.run();
    assert_eq!(
        h.state().panels.proxy_panel.selected,
        Some(0),
        "Every column must select its row"
    );
    assert!(h.query_by_label("Request").is_some());
    if std::env::var_os("GULPSUITE_HISTORY_SCREENSHOTS").is_some() {
        let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/screenshots");
        h.render()
            .unwrap()
            .save(out.join("http-history-light.png"))
            .unwrap();
        h.state_mut().set_dark(true);
        h.run();
        h.render()
            .unwrap()
            .save(out.join("http-history-dark.png"))
            .unwrap();
    }
}

#[test]
fn http_history_search_includes_entries_older_than_300_rows() {
    let mut h = harness(true, 1000.0);
    for index in 0..305 {
        h.state_mut()
            .log
            .push_back(gulpsuite::ui::app::Transaction {
                method: "GET".into(),
                target: format!("https://history.test/entry-{index}"),
                status: 200,
                bytes: 42,
                host: "history.test".into(),
                secure: true,
                request: "GET / HTTP/1.1\r\nHost: history.test\r\n\r\n".into(),
                response: "HTTP/1.1 200 OK\r\n\r\n".into(),
                truncated: false,
                tool: false,
            });
    }
    h.state_mut().log_version += 1;
    h.state_mut().panels.proxy_panel.filter = "/entry-0".into();
    h.get_by_label("Proxy").click();
    h.run();
    h.get_by_label("HTTP history").click();
    h.run();
    h.get_by_label("/entry-0").click();
    h.run();
    assert_eq!(h.state().panels.proxy_panel.selected, Some(0));
    assert!(h.query_by_label("/entry-304").is_none());
    h.state_mut().panels.proxy_panel.selected = None;
    h.state_mut().panels.proxy_panel.filter.clear();
    h.run();
    let header = h.get_by_label("URL").rect();
    let row = h.get_by_label("/entry-0").rect();
    h.input_mut().events.extend([
        eframe::egui::Event::PointerMoved(row.center()),
        eframe::egui::Event::MouseWheel {
            unit: eframe::egui::MouseWheelUnit::Point,
            delta: eframe::egui::vec2(0.0, -400.0),
            modifiers: Default::default(),
        },
    ]);
    h.run_steps(12);
    h.input_mut()
        .events
        .push(eframe::egui::Event::PointerMoved(eframe::egui::pos2(
            5.0, 5.0,
        )));
    h.run_steps(12);
    assert_eq!(
        h.get_by_label("URL").rect(),
        header,
        "The header must remain fixed during vertical scrolling"
    );
    assert!(
        h.query_by_label("/entry-0").is_none(),
        "The body must scroll independently of the header"
    );
}

#[test]
fn right_click_convert_selection_encodes_and_decodes_base64_in_place() {
    let mut h = harness(false, 1280.0);
    let req = "GET /login HTTP/1.1\r\nHost: example.test\r\nAuthorization: Basic admin:secret123\r\n\r\n";
    h.state_mut().tool = gulpsuite::ui::app::REPEATER;
    h.state_mut()
        .panels
        .repeater
        .open("https://example.test/login", req);
    h.run();

    // Select ("block") `admin:secret123` inside the Repeater request editor (in default Pretty mode)
    let start = req.find("admin:secret123").unwrap();
    let end = start + "admin:secret123".len();
    gulpsuite::ui::panels::record_message_selection("repeater-req-edit", start..end, req);

    let ctx = h.ctx.clone();
    let raw_clone = h.state().panels.repeater.active().raw.clone();
    gulpsuite::ui::panels::apply_convert_selection(
        h.state_mut(),
        &ctx,
        "Base64 encode",
        &raw_clone,
        "",
    );
    let encoded_req = h.state().panels.repeater.active().raw.clone();
    assert!(
        encoded_req.contains("Authorization: Basic YWRtaW46c2VjcmV0MTIz"),
        "Expected in-place Base64 encoding in Repeater request, got: {encoded_req}"
    );

    // Chained decode back in-place without re-selecting
    gulpsuite::ui::panels::apply_convert_selection(
        h.state_mut(),
        &ctx,
        "Base64 decode",
        &encoded_req,
        "",
    );
    let decoded_req = h.state().panels.repeater.active().raw.clone();
    assert_eq!(decoded_req, req);
}

#[test]
fn target_issue_definitions_reference_catalog_and_local_navigation() {
    for dark in [false, true] {
        for width in [1437.0, 860.0] {
            let mut h = harness(dark, width);
            h.get_by_label("Target").click();
            h.run();
            h.get_by_label("Issues").click();
            h.run();
            assert!(h.query_by_label("Issue definitions").is_some(), "Target Issues should open the definition catalog");
            let name = h.get_by_label("Name").rect();
            let severity = h.get_by_label("Typical severity").rect();
            let index = h.get_by_label("Type index").rect();
            assert!(name.left() < severity.left() && severity.left() < index.left());
            let detail = h.get_by_label("Description").rect();
            assert!(detail.left() > index.right());
            assert!(h.query_by_label("Remediation").is_some());
            assert!(h.query_by_label("Vulnerability classifications").is_some());
            assert!(h.query_by_label("0x00100100").is_some());
            if width > 1000.0 {
                h.get_by_label("Open in browser").click();
                h.step();
                assert!(h.output().platform_output.commands.iter().any(|command| matches!(
                    command,
                    eframe::egui::OutputCommand::OpenUrl(url)
                        if url.url == "https://portswigger.net/burp/documentation/scanner/vulnerabilities-list"
                )));
                h.run();
            }
            h.get_by_label("SQL injection").click();
            h.run();
            assert!(h.get_all_by_label("SQL injection").count() >= 2);
            h.get_by_label("Type index").click();
            h.run();
            assert!(h.query_by_label("0x00100100").is_none(), "descending type index should move low indexes offscreen");
            h.get_by_label("Project findings").click();
            h.run();
            assert!(h.query_by_label("Create manual issue…").is_some());
            h.get_by_label("Issue definitions").click();
            h.run();
            assert!(h.query_by_label("Description").is_some());
        }
    }
}

#[test]
fn target_issue_definitions_arrow_keys_follow_sort_and_scroll() {
    use eframe::egui::{Key, Modifiers};
    use gulpsuite::issue_definitions::all;

    for dark in [false, true] {
        let mut h = harness(dark, 1150.0);
        h.get_by_label("Target").click();
        h.run();
        h.get_by_label("Issues").click();
        h.run();
        h.get_all_by_label("OS command injection").next().unwrap().click();
        h.run();
        h.key_press(Key::ArrowUp);
        h.run();
        assert_eq!(h.state().panels.target_panel.selected_kb_def, 0);
        h.key_press(Key::ArrowDown);
        h.run();
        assert_eq!(h.state().panels.target_panel.selected_kb_def, 1, "Down selects the next issue definition");
        assert!(h.get_all_by_label("SQL injection").count() >= 2, "detail heading follows selection");

        h.get_by_label("Type index").click();
        h.run();
        let mut expected: Vec<_> = (0..all().len()).collect();
        expected.sort_unstable_by_key(|&i| (std::cmp::Reverse(all()[i].type_index), i));
        h.get_all_by_label(&all()[expected[0]].name).next().unwrap().click();
        h.run();

        for &index in expected.iter().skip(1).take(48) {
            h.key_press(Key::ArrowDown);
            h.run();
            assert_eq!(h.state().panels.target_panel.selected_kb_def, index);
        }
        assert!(h.query_by_label(&all()[expected[48]].type_hex).is_some(), "selected row was scrolled into view");
        h.key_press_modifiers(Modifiers::SHIFT, Key::ArrowUp);
        h.run();
        assert_eq!(h.state().panels.target_panel.selected_kb_def, expected[48]);
        h.key_press(Key::ArrowUp);
        h.run();
        assert_eq!(h.state().panels.target_panel.selected_kb_def, expected[47]);
        h.get_by_label("Open in browser").focus();
        h.run();
        h.key_press(Key::ArrowDown);
        h.run();
        assert_eq!(h.state().panels.target_panel.selected_kb_def, expected[47], "other focused controls keep their arrows");
    }
}

#[test]
fn dashboard_reference_tabs_keep_task_scope_and_empty_layouts() {

    for dark in [false, true] {
        let mut h = harness(dark, 1440.0);
        let task = h.state_mut().workspace.tasks.create(TaskKind::Other, "Dashboard fixture", "", 10);
        h.state_mut().workspace.tasks.select(task).unwrap();
        for (view, label, image) in [
            (3, "No issues to show", "dashboard-task-issues"),
            (4, "No event log items to show", "dashboard-task-events"),
        ] {
            h.state_mut().view = view;
            h.run();
            assert!(h.query_by_label(label).is_some(), "missing task tab widget: {label}");
            assert!(h.query_by_label("Task event").is_none(), "other task event leaked");
            let _ = image;
        }
        for (level, label) in [(EventLevel::Info, "Own event"), (EventLevel::Debug, "Hidden debug")] {
            h.state_mut().workspace.events.push(11, level, "Fixture", label, Some(task));
        }
        h.state_mut().view = 4;
        h.run();
        assert!(h.query_by_label("Own event").is_some());
        assert!(h.query_by_label("Hidden debug").is_none());
        h.get_by_label("Debug").click();
        h.run();
        assert!(h.query_by_label("Hidden debug").is_some());

        let url = "https://example.invalid/logged?q=1";
        h.state_mut().workspace.issues.upsert(IssueRecord::new(task, "Own finding", IssueSeverity::Low,
            "Certain", url, None, "Own evidence", 12));
        h.state_mut().view = 3;
        h.run();
        h.get_by_label("Own finding").click();
        h.run();
        assert!(h.query_by_label("Own evidence").is_some());
        assert!(h.query_by_label("SQL injection").is_none());
    }
}

#[test]
fn match_and_replace_view_has_burp_style_rule_sections() {
    let mut harness = harness(false, 1440.0);
    harness.get_by_label("Proxy").click();
    harness.run();
    harness.get_by_label("Match and replace").click();
    harness.run();
    assert!(harness.query_by_label("HTTP match and replace rules").is_some());
    assert!(harness.query_by_label("WebSocket match and replace rules").is_some());
    assert!(harness.get_all_by_label("Request header").count() >= 7);
    assert!(harness.query_by_label("Emulate IE").is_some());
    if let Ok(dir) = std::env::var("GULP_PROXY_UI_SHOTS") {
        harness.render().expect("render match and replace")
            .save(std::path::Path::new(&dir).join("match-replace.png"))
            .expect("save match and replace");
    }
}

#[test]
fn match_and_replace_add_opens_an_editable_rule_dialog() {
    let mut harness = harness(false, 1440.0);
    harness.get_by_label("Proxy").click();
    harness.run();
    harness.get_by_label("Match and replace").click();
    harness.run();
    harness.get_all_by_label("Add").next().expect("HTTP Add").click();
    harness.run();
    assert!(harness.query_by_label("HTTP match and replace rule").is_some());
    assert!(harness.query_by_label("Save").is_some());
    harness.get_by_label("Cancel").click();
    harness.run();
    assert!(harness.query_by_label("HTTP match and replace rule").is_none());
}

#[test]
fn proxy_empty_views_render_the_new_illustrations() {
    let mut harness = harness(false, 1440.0);
    harness.get_by_label("Proxy").click();
    harness.run();
    harness.get_by_label("Intercept is on").click();
    harness.run();
    let mut missing = Vec::new();
    for (tab, title) in [
        ("Intercept", "Intercept is off — traffic passes through"),
        ("HTTP history", "HTTP history is empty"),
        ("WebSockets history", "WebSockets history is empty"),
    ] {
        harness.get_by_label(tab).click();
        harness.run();
        assert!(harness.query_by_label(title).is_some());
        let frame = harness.render().expect("render proxy empty view");
        let (width, height) = (frame.width(), frame.height());
        let blue = frame.enumerate_pixels().filter(|(x, y, p)| {
            *x > width / 3 && *x < width * 2 / 3 && *y > 100 && *y < height * 2 / 3
                && p.0 == [39, 105, 162, 255]
        }).count();
        if blue < 100 { missing.push((tab, blue)); }
        if let Ok(dir) = std::env::var("GULP_PROXY_UI_SHOTS") {
            let name = format!("{}.png", tab.to_ascii_lowercase().replace(' ', "-"));
            frame.save(std::path::Path::new(&dir).join(name)).unwrap();
        }
    }
    assert!(missing.is_empty(), "missing proxy illustration pixels: {missing:?}");
}

#[test]
fn collaborator_radar_uses_themed_signal() {
    for dark in [false, true] {
        let mut h = harness(dark, 1440.0);
        h.get_by_label("Collaborator").click();
        h.run();
        let frame = h.render().expect("render Collaborator");
        let signal = if dark { [111, 219, 200, 255] } else { [19, 122, 111, 255] };
        if let Ok(dir) = std::env::var("GULP_PROXY_UI_SHOTS") {
            frame.save(std::path::Path::new(&dir).join(format!("radar-{dark}.png"))).unwrap();
        }
        assert!(frame.pixels().filter(|p| p.0 == signal).count() >= 12, "missing radar signal (dark={dark})");
    }
}

#[test]
fn sitemap_illustrations_follow_the_tree_palette() {
    for dark in [false, true] {
        let mut h = harness(dark, 1440.0);
        h.get_by_label("Target").click();
        h.run();
        for populated in [false, true] {
            if populated {
                h.state_mut().log.push_back(gulpsuite::ui::app::Transaction {
                    method: "GET".into(), target: "https://example.test/docs/page?q=1".into(),
                    host: "example.test".into(), status: 200, secure: true, bytes: 0,
                    request: String::new(), response: String::new(), truncated: false, tool: false,
                });
                h.state_mut().log_version += 1;
                h.run();
            }
            let image = h.render().unwrap();
            if let Ok(dir) = std::env::var("GULP_PROXY_UI_SHOTS") {
                image.save(std::path::Path::new(&dir).join(format!("sitemap-{dark}-{populated}.png"))).unwrap();
            }
            let face = if dark { [65, 89, 105, 255] } else { [210, 226, 233, 255] };
            assert!(image.pixels().filter(|p| p.0 == face).count() >= 8, "missing tree node fill: dark={dark}, populated={populated}");
        }
    }
}

#[test]
fn primary_actions_use_reference_orange() {
    for dark in [false, true] {
        let mut h = harness(dark, 1440.0);
        for name in ["Target", "Proxy", "Collaborator"] {
            h.get_by_label(name).click();
            h.run();
            let frame = h.render().unwrap();
            if let Ok(dir) = std::env::var("GULP_PROXY_UI_SHOTS") {
                frame.save(std::path::Path::new(&dir).join(format!("buttons-{name}-{dark}.png"))).unwrap();
            }
            assert!(frame.pixels().filter(|p| p.0 == [224,83,32,255]).count() > 1000,
                "reference orange missing on {name}, dark={dark}");
        }
    }
}

#[test]
fn site_map_tree_follows_arrow_keys_after_a_click() {
    use eframe::egui::Key;
    let mut harness = harness(false, 1440.0);
    for target in [
        "https://nav.test/api/v1/login",
        "https://nav.test/catalog/item",
        "https://nav.test/about",
    ] {
        harness
            .state_mut()
            .log
            .push_back(gulpsuite::ui::app::Transaction {
                method: "GET".into(),
                target: target.into(),
                status: 200,
                bytes: 0,
                host: "nav.test".into(),
                secure: true,
                request: String::new().into(),
                response: String::new().into(),
                truncated: false,
                tool: false,
            });
    }
    harness.state_mut().log_version += 1;
    harness.get_by_label("Target").click();
    harness.run();

    // Arrow keys do nothing until the tree has been clicked.
    harness.key_press(Key::ArrowDown);
    harness.run();
    assert_eq!(harness.state().panels.target_panel.path, None);

    harness.get_by_label("about").click();
    harness.run();
    let path = |h: &Harness<'static, App>| h.state().panels.target_panel.path.clone();
    assert_eq!(path(&harness).as_deref(), Some("/about"));

    harness.key_press(Key::ArrowDown);
    harness.run();
    assert_eq!(path(&harness).as_deref(), Some("/api"));
    harness.key_press(Key::ArrowDown);
    harness.run();
    assert_eq!(path(&harness).as_deref(), Some("/api/v1/login"));

    // Left climbs to the folder, then collapses it; Down then skips its hidden child.
    harness.key_press(Key::ArrowLeft);
    harness.run();
    assert_eq!(path(&harness).as_deref(), Some("/api"));
    harness.key_press(Key::ArrowLeft);
    harness.run();
    assert!(harness
        .state()
        .panels
        .target_panel
        .collapsed_nodes
        .contains("folder:https://nav.test/api"));
    harness.key_press(Key::ArrowDown);
    harness.run();
    assert_eq!(path(&harness).as_deref(), Some("/catalog"));

    harness.key_press(Key::Home);
    harness.run();
    assert_eq!(path(&harness), None);
    assert_eq!(
        harness.state().panels.target_panel.host.as_deref(),
        Some("https://nav.test")
    );
}

#[test]
fn pause_buttons_pause_every_running_task_or_just_their_own() {
    let mut harness = harness(false, 1440.0);
    let state = |h: &Harness<'static, App>, id: u64| {
        h.state().workspace.tasks.get(TaskId(id)).unwrap().state
    };
    harness
        .get_by_label("Pause task: 1. Live passive crawl from Proxy (all traffic)")
        .click();
    harness.run();
    assert_eq!(state(&harness, 1), TaskState::Paused);
    assert_eq!(state(&harness, 2), TaskState::Running);
    // The card's button turns into Resume once the task is paused.
    harness
        .get_by_label("Resume task: 1. Live passive crawl from Proxy (all traffic)")
        .click();
    harness.run();
    assert_eq!(state(&harness, 1), TaskState::Running);

    harness.get_by_label("Pause all tasks").click();
    harness.run();
    assert_eq!(state(&harness, 1), TaskState::Paused);
    assert_eq!(state(&harness, 2), TaskState::Paused);
    assert_eq!(state(&harness, 3), TaskState::Completed);
}

#[test]
fn task_issue_and_audit_item_panes_show_the_captured_messages() {
    let mut h = harness(false, 1440.0);
    let url = "https://audit.test/shop/item.php?id=7";
    h.state_mut().log.push_back(gulpsuite::ui::app::Transaction {
        method: "GET".into(),
        target: url.into(),
        status: 200,
        bytes: 0,
        host: "audit.test".into(),
        secure: true,
        request: "GET /shop/item.php?id=7 HTTP/1.1\r\nHost: audit.test\r\nCookie: sid=abc\r\n\r\n".into(),
        response: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\npane-body-marker".into(),
        truncated: false,
        tool: false,
    });
    h.state_mut().log_version += 1;
    h.state_mut().workspace.issues.upsert(IssueRecord::new(
        TaskId(2), "Pane finding", IssueSeverity::Medium, "Firm", url, None, "Pane evidence", 1_796_034_084_000,
    ));

    // Issues: Burp's time and source columns, then the four detail tabs.
    h.state_mut().view = 3;
    h.run();
    assert!(h.query_by_label("10:21:24 30 Nov 2026").is_some());
    assert!(h.query_by_label("Advisory").is_none(), "no detail pane before a row is selected");
    h.get_by_label("Pane finding").click();
    h.run();
    for tab in ["Advisory", "Request", "Response", "Path to issue"] {
        assert!(h.query_by_label(tab).is_some(), "missing issue tab: {tab}");
    }
    assert!(h.query_by_label("Pane evidence").is_some());
    assert!(h.query_by_label("Firm").is_some());
    h.get_by_label("Path to issue").click();
    h.run();
    assert!(h.query_by_label("Pane evidence").is_none());
    assert!(h.query_by_label(&format!("1.  {url}")).is_some());

    // Audit items: selecting a row opens the base request / response / insertion points pane.
    h.state_mut().view = 2;
    h.run();
    assert!(h.query_by_label("Base request").is_none());
    h.get_by_label("/shop/item.php?id=7").click();
    h.run();
    for tab in ["Base request", "Base response", "Insertion points"] {
        // "Insertion points" is also a column header, so count rather than expect one match.
        assert!(h.get_all_by_label(tab).count() >= 1, "missing audit tab: {tab}");
    }
    // The Inspector is docked beside the base request and can be closed and reopened.
    assert!(h.get_all_by_label("Inspector").count() >= 1, "Inspector missing beside base request");
    // It is read-only there: the base request is a record, so nothing offers to add or delete.
    assert!(h.query_by_label("Request Query Parameters  (1)").is_some());
    assert_eq!(h.query_all_by_label("+ Add query parameter").count(), 0);
    assert_eq!(h.query_all_by_label("+ Add cookie").count(), 0);
    h.get_all_by_label("Insertion points").last().unwrap().click();
    h.run();
    assert_eq!(h.query_all_by_label("Inspector").count(), 0, "Inspector belongs to the message tabs only");
    for cell in ["URL path filename", "item.php", "URL parameter", "Cookie", "sid"] {
        assert!(h.query_by_label(cell).is_some(), "missing insertion point cell: {cell}");
    }
    if let Ok(dir) = std::env::var("GULP_TASK_PANE_SHOTS") {
        let dir = std::path::Path::new(&dir);
        h.render().unwrap().save(dir.join("audit-points.png")).unwrap();
        h.get_by_label("Base request").click();
        h.run();
        h.render().unwrap().save(dir.join("audit-request.png")).unwrap();
        h.state_mut().view = 3;
        h.run();
        h.get_by_label("Advisory").click();
        h.run();
        h.render().unwrap().save(dir.join("issues-advisory.png")).unwrap();
        h.get_by_label("Response").click();
        h.run();
        h.render().unwrap().save(dir.join("issues-response.png")).unwrap();
    }
}

#[test]
fn match_and_replace_table_rows_reach_the_proxy_when_enabled() {
    let mut h = harness(false, 1440.0);
    assert_eq!(h.state().proxy.traffic_rule_count(), 0, "sample rows ship disabled");
    h.state_mut().panels.proxy_panel.http_match_rules[0].enabled = true;
    h.run();
    assert_eq!(h.state().proxy.traffic_rule_count(), 1);

    // A row that cannot be compiled is reported and left out, not silently dropped.
    let rule = &mut h.state_mut().panels.proxy_panel.http_match_rules[1];
    rule.enabled = true;
    rule.match_text = "(".into();
    h.run();
    assert_eq!(h.state().proxy.traffic_rule_count(), 1);
    assert!(h.state().status.contains("not applied"), "{}", h.state().status);

    h.state_mut().panels.proxy_panel.http_match_rules[0].enabled = false;
    h.run();
    assert_eq!(h.state().proxy.traffic_rule_count(), 0);
}

#[test]
fn request_in_browser_starts_on_the_clicked_request() {
    let log = std::collections::VecDeque::from([gulpsuite::ui::app::Transaction {
        method: "GET".into(),
        target: "https://newest.test/page".into(),
        status: 200,
        bytes: 0,
        host: "newest.test".into(),
        secure: true,
        request: String::new().into(),
        response: String::new().into(),
        truncated: false,
        tool: false,
    }]);
    assert_eq!(App::browser_start_url(Some("https://clicked.test/item?id=7"), &log), "https://clicked.test/item?id=7");
    assert_eq!(App::browser_start_url(None, &log), "https://newest.test/page");
    assert_eq!(App::browser_start_url(Some("not a url"), &log), "https://newest.test/page");
    assert_eq!(App::browser_start_url(None, &Default::default()), "http://gulp/");
}

#[test]
fn proxy_history_filter_dialog_options_really_filter() {
    let mut h = harness(false, 1440.0);
    for (path, response) in [
        ("/page.html", "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>"),
        ("/logo.png", "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\nPNG"),
        ("/redirect", "HTTP/1.1 302 Found\r\nLocation: /page.html\r\n\r\n"),
        ("/pending", ""),
    ] {
        h.state_mut().log.push_back(gulpsuite::ui::app::Transaction {
            method: "GET".into(),
            target: format!("https://filter.test{path}"),
            status: if response.is_empty() { 0 } else { 200 },
            bytes: 0,
            host: "filter.test".into(),
            secure: true,
            request: format!("GET {path} HTTP/1.1\r\nHost: filter.test\r\n\r\n").into(),
            response: response.into(),
            truncated: false,
            tool: false,
        });
    }
    h.state_mut().log_version += 1;
    h.get_by_label("Proxy").click();
    h.run();
    h.state_mut().view = 1;
    h.run();
    let shown = |h: &Harness<'static, App>, path: &str| h.query_all_by_label(path).count() > 0;
    for path in ["/page.html", "/logo.png", "/redirect", "/pending"] {
        assert!(shown(&h, path), "everything is listed by default: {path}");
    }

    // Unticking a MIME class hides that class only; a response that names no type is never hidden by it.
    h.state_mut().panels.proxy_panel.mime_images = false;
    h.run();
    assert!(!shown(&h, "/logo.png"));
    assert!(shown(&h, "/page.html") && shown(&h, "/redirect") && shown(&h, "/pending"));
    h.state_mut().panels.proxy_panel.mime_images = true;

    h.state_mut().panels.proxy_panel.filter_hide_no_response = true;
    h.run();
    assert!(!shown(&h, "/pending"));
    assert!(shown(&h, "/logo.png") && shown(&h, "/redirect"));
    h.state_mut().panels.proxy_panel.filter_hide_no_response = false;

    // "Show only" needs its checkbox: the text alone filters nothing.
    h.state_mut().panels.proxy_panel.show_extensions = "png".into();
    h.run();
    assert!(shown(&h, "/page.html"));
    h.state_mut().panels.proxy_panel.filter_show_extensions_enabled = true;
    h.run();
    assert!(shown(&h, "/logo.png") && !shown(&h, "/page.html"));
}

#[test]
fn listener_settings_reach_the_proxy_and_a_bad_address_is_refused() {
    let mut h = harness(false, 1440.0);
    h.state_mut().panels.proxy_panel.redirect_host = "10.1.2.3".into();
    h.state_mut().panels.proxy_panel.misc_keep_alive = false;
    h.run();
    let options = h.state().proxy.options();
    assert_eq!(options.redirect_host.as_deref(), Some("10.1.2.3"));
    assert!(!options.keep_alive);

    h.state_mut().panels.proxy_panel.bind_address_mode = 2;
    h.state_mut().panels.proxy_panel.bind_specific_address = "not-an-ip".into();
    h.state_mut().start_proxy(0);
    assert!(h.state().status.contains("not started"), "{}", h.state().status);
    assert_eq!(h.state().proxy.bind_address().to_string(), "127.0.0.1", "the old address stays in force");

    if let Ok(dir) = std::env::var("GULP_PROXY_UI_SHOTS") {
        h.get_by_label("Proxy").click();
        h.run();
        h.state_mut().view = 4;
        h.run();
        h.render().expect("render proxy settings")
            .save(std::path::Path::new(&dir).join("proxy-settings.png"))
            .expect("save proxy settings");
    }
}

#[test]
fn scan_report_include_toggles_change_what_the_html_holds() {
    use gulpsuite::ui::panels::scanner::generate_scan_report;
    let mut h = harness(false, 1440.0);
    h.state_mut().workspace.issues.upsert(IssueRecord::new(
        TaskId(2), "SQL injection", IssueSeverity::High, "Firm",
        "https://shop.test/item?id=1", Some("id".into()), "payload ' broke the query", 1,
    ));
    // Everything on: the evidence column and the per-issue sections are present.
    {
        let p = &mut h.state_mut().panels.scanner;
        p.report_format = 0;
        p.report_inc_detail = true;
        p.report_inc_bg = true;
        p.report_inc_rem_bg = true;
        p.report_inc_cwe = true;
    }
    let full = generate_scan_report(h.state());
    assert!(full.contains("payload ' broke the query"), "issue detail column");
    assert!(full.contains("<h2>SQL injection</h2>"), "per-issue section");
    assert!(full.contains("Issue background") && full.contains("Remediation background"));
    assert!(full.contains("Vulnerability classifications") && full.contains("CWE-"));

    // Turning the toggles off removes exactly those parts, nothing else.
    {
        let p = &mut h.state_mut().panels.scanner;
        p.report_inc_detail = false;
        p.report_inc_bg = false;
        p.report_inc_rem_bg = false;
        p.report_inc_cwe = false;
    }
    let bare = generate_scan_report(h.state());
    assert!(!bare.contains("payload ' broke the query"), "detail omitted");
    assert!(!bare.contains("<h2>SQL injection</h2>"), "sections omitted");
    // The issue is still listed in the summary table either way.
    assert!(bare.contains("SQL injection") && bare.contains("https://shop.test/item?id=1"));
}

#[test]
fn the_operator_can_pick_which_vulnerability_classes_the_scan_runs() {
    // GitHub issue #3: scan for specific vulnerability classes, not always all of them.
    let mut h = harness(false, 1440.0);
    let all = gulpsuite::scanner::active::all_check_names();
    assert_eq!(h.state().panels.scanner.enabled_vuln_checks.len(), all.len());
    let run_all: Vec<_> = gulpsuite::scanner::active::checks_named(&h.state().panels.scanner.enabled_vuln_checks)
        .into_iter().map(|c| c.name).collect();
    assert_eq!(run_all.len(), all.len(), "a default scan still runs every class");

    {
        let set = &mut h.state_mut().panels.scanner.enabled_vuln_checks;
        set.clear();
        set.insert("SQL injection".into());
        set.insert("Cross-site scripting (reflected)".into());
    }
    let run_two: Vec<_> = gulpsuite::scanner::active::checks_named(&h.state().panels.scanner.enabled_vuln_checks)
        .into_iter().map(|c| c.name).collect();
    assert_eq!(run_two, vec!["SQL injection", "Cross-site scripting (reflected)"]);

    // Drawing the launcher's configuration step runs the picker UI without panicking.
    h.get_by_label("New scan").click();
    h.state_mut().panels.scanner.launcher_tab = 1;
    h.state_mut().panels.scanner.active_checks = true;
    h.run();
    if let Ok(dir) = std::env::var("GULP_SCAN_PICKER_SHOT") {
        h.render().unwrap().save(std::path::Path::new(&dir).join("vuln-picker.png")).unwrap();
    }
}

#[test]
fn the_scanner_panel_tracks_live_audit_items() {
    let mut h = harness(false, 1440.0);
    let mk = |url: &str, run: usize| gulpsuite::ui::panels::scanner::AuditItemUpdate {
        url: url.into(),
        host: "http://a.test".into(),
        path: "/".into(),
        insertion_points: 2,
        rules_run: run,
        rules_total: 5,
        requests: run as u64,
        network_errors: 0,
        issues: 0,
        status: gulpsuite::ui::panels::scanner::AuditStatus::Auditing,
        rule_results: vec![],
    };
    h.state_mut().apply_audit_item(mk("http://a.test/x", 1));
    h.state_mut().apply_audit_item(mk("http://a.test/y", 2));
    h.state_mut().apply_audit_item(mk("http://a.test/x", 3));
    let items = &h.state().panels.scanner.audit_items;
    assert_eq!(items.len(), 2);
    assert!(items[0].url.ends_with("/x"));
    assert_eq!(items[0].rules_run, 3);
    assert!(items[1].url.ends_with("/y"));
}

#[test]
fn audit_items_show_live_rule_progress() {
    use gulpsuite::ui::panels::scanner::{AuditItemUpdate, AuditStatus, RuleOutcome, RuleResult};
    let mut h = harness(false, 1440.0);
    let mk = |url: &str, path: &str, status, run, results| AuditItemUpdate {
        url: url.into(),
        host: "http://live.test".into(),
        path: path.into(),
        insertion_points: 4,
        rules_run: run,
        rules_total: 5,
        requests: 17,
        network_errors: 1,
        issues: 2,
        status,
        rule_results: results,
    };
    let rr = |name: &str, requests, outcome| RuleResult { id: "r", name: name.into(), requests, outcome };
    h.state_mut().apply_audit_item(mk(
        "http://live.test/a", "/a", AuditStatus::Auditing, 3,
        vec![
            rr("Reflected XSS probe", 6, RuleOutcome::Issue),
            rr("SQL injection probe", 8, RuleOutcome::NoIssue),
            rr("Open redirect probe", 3, RuleOutcome::SkippedByThreshold),
        ],
    ));
    h.state_mut().apply_audit_item(mk("http://live.test/b", "/b", AuditStatus::Skipped, 0, vec![]));
    let scan = h.state().workspace.tasks.iter().find(|t| t.kind == TaskKind::Scan).unwrap().id;
    h.state_mut().workspace.tasks.select(scan).unwrap();
    h.state_mut().view = 2;
    h.run();
    assert!(h.query_by_label("Rules").is_some(), "Rules column header");
    assert!(h.query_by_label("Passive phases").is_none(), "hard-coded phase columns are gone");
    assert!(h.query_by_label("3/5").is_some(), "live Rules cell");
    assert!(h.query_by_label("Auditing").is_some());
    assert!(h.query_by_label("Skipped").is_some(), "skipped rows read Skipped, not in progress");
    assert!(h.query_by_label("0/5").is_some());
    h.get_by_label("/a").click();
    h.run();
    h.get_all_by_label("Rules").last().unwrap().click();
    h.run();
    for cell in ["Reflected XSS probe", "SQL injection probe", "Issue", "No issue", "Skipped by threshold"] {
        assert!(h.query_by_label(cell).is_some(), "missing rule cell: {cell}");
    }
}

#[test]
fn a_scan_summary_shows_live_request_and_error_counts() {
    let mut h = harness(false, 1440.0);
    let scan = h.state().workspace.tasks.iter().find(|t| t.kind == TaskKind::Scan).unwrap().id;
    h.state_mut().workspace.tasks.select(scan).unwrap();
    h.state_mut().panels.scanner.live_counters = gulpsuite::ui::panels::scanner::Counters {
        requests: 4321,
        network_errors: 987,
        findings: 0,
    };
    h.run();
    assert!(h.query_by_label("4321").is_some(), "live request count in Summary");
    assert!(h.query_by_label("987").is_some(), "live network error count in Summary");
}

#[test]
fn the_browser_crawl_checkbox_is_on_both_configuration_tabs_and_takes_effect() {
    const LABEL: &str =
        "Use Gulpsuite's browser for crawl and audit (supports URL fragments # and SPAs)";
    let mut h = harness(false, 1440.0);
    h.get_by_label("New scan").click();
    h.run();
    h.state_mut().panels.scanner.launcher_tab = 1;
    assert!(
        h.state().panels.scanner.use_browser_for_crawl,
        "on by default"
    );
    for mode in [0, 1] {
        h.state_mut().panels.scanner.config_source_mode = mode;
        h.run();
        h.get_by_label(LABEL).click();
        h.run();
        assert!(
            !h.state().panels.scanner.use_browser_for_crawl,
            "mode {mode}: unticked"
        );
        h.get_by_label(LABEL).click();
        h.run();
        assert!(
            h.state().panels.scanner.use_browser_for_crawl,
            "mode {mode}: ticked"
        );
    }
}

#[test]
fn deep_card_shows_its_real_limits_and_warns() {
    let mut h = harness(false, 1440.0);
    h.get_by_label("New scan").click();
    h.state_mut().panels.scanner.launcher_tab = 1;
    h.run();
    assert_eq!(h.state().panels.scanner.preset_name(), "Balanced"); // default
    h.state_mut().panels.scanner.apply_preset(3);
    assert_eq!(h.state().panels.scanner.preset_name(), "Deep");
    let text = gulpsuite::ui::panels::scanner::tier_limits_text(3);
    assert!(text.contains("500"), "{text}");
    assert!(text.to_lowercase().contains("warning"), "{text}");
    assert!(text.contains("unlimited"), "{text}");
    assert!(!gulpsuite::ui::panels::scanner::tier_limits_text(2).to_lowercase().contains("warning"));
}

#[test]
fn loading_a_saved_config_with_edited_knobs_honours_them() {
    use gulpsuite::scanner::profile::Strength;
    use gulpsuite::scanner::SavedProfile;
    let mut h = harness(false, 1440.0);
    let p = &mut h.state_mut().panels.scanner;
    // Balanced default strength is High (2); saved Insane (3).
    p.apply_saved_profile(&SavedProfile { name: "x".into(), tier: 2, strength: 3, threshold: 1 });
    assert_eq!(p.preset_name(), "Custom");
    assert_eq!(p.effective_profile().strength, Strength::Insane);
    // Matching the tier default keeps the plain tier.
    p.apply_saved_profile(&SavedProfile { name: "y".into(), tier: 2, strength: 2, threshold: 1 });
    assert_eq!(p.preset_name(), "Balanced");
}

#[test]
fn login_step_offers_five_modes() {
    use gulpsuite::ui::panels::scanner::{draw_launcher_step_app_login, LoginMode};
    let ctx = eframe::egui::Context::default();
    let mut h = Harness::builder()
        .with_size(Vec2::new(900.0, 700.0))
        .build_ui_state(|ui, app: &mut App| draw_launcher_step_app_login(app, ui), App::with_context(&ctx));
    h.run();
    for label in [
        "No login",
        "Use the browser's current session",
        "Username and password",
        "Recorded login",
        "Headers or token",
    ] {
        assert!(h.query_by_label(label).is_some(), "launcher offers {label:?}");
    }
    // The session check only matters once there is a login to check.
    assert!(h.query_by_label("Session check").is_none());
    h.state_mut().panels.scanner.login_mode = LoginMode::CurrentSession;
    h.run();
    assert!(h.query_by_label("Session check").is_some());
    assert!(h.query_by_label("Automatic").is_some());
    assert!(h.query_by_label("Use this check").is_some());
    h.state_mut().panels.scanner.session_check_manual = true;
    h.run();
    assert!(h.query_by_label("Regex").is_some());
}

#[test]
fn static_headers_build_static_method() {
    use gulpsuite::scanner::session::LoginMethod;
    use gulpsuite::ui::panels::scanner::LoginMode;
    let mut h = harness(false, 1440.0);
    let panel = &mut h.state_mut().panels.scanner;
    panel.login_mode = LoginMode::StaticHeaders;
    panel.static_headers = "Authorization: Bearer abc:def\n\nX-Api-Key:  k1 \nnot a header".into();
    match panel.login_method(&[]) {
        LoginMethod::StaticHeaders(headers) => assert_eq!(
            headers,
            vec![
                ("Authorization".to_string(), "Bearer abc:def".to_string()),
                ("X-Api-Key".to_string(), "k1".to_string()),
            ]
        ),
        _ => panic!("static headers mode builds the static headers method"),
    }
}

#[test]
fn lost_session_shows_banner_and_resume() {
    use gulpsuite::scanner::session::SessionState;
    let mut h = harness(false, 1440.0);
    let scan = h.state().workspace.tasks.iter().find(|t| t.kind == TaskKind::Scan).unwrap().id;
    h.state_mut().workspace.tasks.select(scan).unwrap();
    h.state_mut().panels.scanner.session_task = Some(scan);
    h.run();
    assert!(
        h.query_by_label("Session lost. Log in again in the browser, then resume.").is_none(),
        "no banner while the session is fine"
    );
    assert!(h.query_by_label("Not used").is_some(), "the Summary says the session is not used");

    h.state_mut().panels.scanner.session_state = SessionState::Lost;
    h.state().panels.scanner.pause_gate.pause();
    h.run();
    assert!(h.query_by_label("Session lost. Log in again in the browser, then resume.").is_some());
    assert!(h.query_by_label("Lost (paused)").is_some());
    h.get_by_label("Resume").click();
    h.run();
    assert!(!h.state().panels.scanner.pause_gate.is_paused(), "Resume un-pauses the gate");

    h.state_mut().panels.scanner.session_state = SessionState::LoggedIn;
    h.run();
    assert!(h.query_by_label("Logged in").is_some());
    h.state_mut().panels.scanner.login_error = Some("no login form".into());
    h.run();
    assert!(h.query_by_label("Login failed: no login form").is_some(), "the login failure stays on the Summary");
}

/// A session whose last login stored a target, so `renew()` can succeed (static headers need no
/// network), or never logged in, so `renew()` fails.
fn lost_scan(h: &mut Harness<'_, App>, logged_in_once: bool) -> TaskId {
    use gulpsuite::scanner::session::{LoginMethod, ScanSession, SessionState};
    let scan = h.state_mut().workspace.tasks.create(TaskKind::Scan, "5. Scan of live.test", "live.test", 3);
    h.state_mut().workspace.tasks.start(scan).unwrap();
    h.state_mut().workspace.tasks.pause(scan).unwrap();
    let gate = h.state().panels.scanner.pause_gate.clone();
    let proxy = (*h.state().proxy).clone();
    let session = std::sync::Arc::new(ScanSession::new(
        proxy,
        LoginMethod::StaticHeaders(vec![("X-Token".into(), "t".into())]),
        gate.clone(),
    ));
    if logged_in_once {
        let scope = gulpsuite::scanner::Scope::for_host("a.test");
        h.state().runtime_handle().block_on(session.login(&scope, &[])).unwrap();
    }
    let panel = &mut h.state_mut().panels.scanner;
    panel.session = Some(session);
    panel.session_task = Some(scan);
    panel.session_state = SessionState::Lost;
    // A live scan: its update channel is open (the sender is kept alive by leaking it).
    let (tx, rx) = std::sync::mpsc::channel();
    std::mem::forget(tx);
    panel.running = true;
    h.state_mut().scanner_updates = Some(rx);
    gate.pause();
    h.state_mut().workspace.tasks.select(scan).unwrap();
    scan
}

fn wait_until(h: &mut Harness<'_, App>, mut done: impl FnMut(&App) -> bool) -> bool {
    for _ in 0..100 {
        h.run_steps(3);
        if done(h.state()) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    false
}

#[test]
fn toolbar_resume_renews_the_session_before_the_gate_opens() {
    // The command every Resume control sends, not just the banner button.
    use gulpsuite::ui::panels::dashboard::{apply_command, DashboardCommand};
    let mut h = harness(false, 1440.0);
    let scan = lost_scan(&mut h, false);
    apply_command(h.state_mut(), DashboardCommand::Resume(scan));
    h.run_steps(3);
    // The scan never logged in, so renewing fails: it stays paused and says why.
    std::thread::sleep(std::time::Duration::from_millis(300));
    h.run_steps(3);
    let panel = &h.state().panels.scanner;
    assert!(panel.pause_gate.is_paused(), "a failed renewal keeps the scan paused");
    assert_eq!(panel.session_state, gulpsuite::scanner::session::SessionState::Lost);
    assert!(h.query_by_label_contains("Lost (paused): the scan never logged in").is_some());
    assert!(h.query_by_label_contains("Could not log in again").is_some());
}

#[test]
fn resume_opens_the_gate_once_the_session_is_renewed() {
    use gulpsuite::ui::panels::dashboard::{apply_command, DashboardCommand};
    let mut h = harness(false, 1440.0);
    let scan = lost_scan(&mut h, true);
    apply_command(h.state_mut(), DashboardCommand::Resume(scan));
    assert!(wait_until(&mut h, |app| !app.panels.scanner.pause_gate.is_paused()));
}

#[test]
fn only_the_scan_that_owns_the_session_shows_it() {
    use gulpsuite::scanner::session::SessionState;
    let mut h = harness(false, 1440.0);
    let owner = lost_scan(&mut h, true);
    let other = h.state().workspace.tasks.iter().find(|t| t.kind == TaskKind::Scan && t.id != owner).unwrap().id;
    let banner = "Session lost. Log in again in the browser, then resume.";
    h.state_mut().workspace.tasks.select(other).unwrap();
    h.run_steps(3);
    assert!(h.query_by_label(banner).is_none(), "another scan task shows no banner");
    assert!(h.query_by_label("Session:").is_none(), "nor a Session row");
    h.state_mut().workspace.tasks.select(owner).unwrap();
    h.run_steps(3);
    assert!(h.query_by_label(banner).is_some());

    // The scan finishes: no banner, no live session.
    let (tx, rx) = std::sync::mpsc::channel();
    h.state_mut().scanner_updates = Some(rx);
    tx.send(gulpsuite::ui::panels::scanner::ScanUpdate::Done { findings: vec![], pages: vec![] }).unwrap();
    h.run_steps(3);
    assert_eq!(h.state().panels.scanner.session_state, SessionState::NotUsed);
    assert!(h.state().panels.scanner.session.is_none());
    assert!(h.query_by_label(banner).is_none());
}

fn crawl_item(
    url: &str,
    found_by: gulpsuite::ui::panels::scanner::FoundBy,
    status: Option<u16>,
    requests: usize,
) -> gulpsuite::ui::panels::scanner::CrawlItem {
    gulpsuite::ui::panels::scanner::CrawlItem {
        url: url.into(),
        method: "GET".into(),
        found_by,
        depth: 1,
        status,
        requests,
    }
}

#[test]
fn crawl_paths_tab_sits_between_summary_and_audit_items() {
    let views = gulpsuite::ui::app::TOOL_VIEWS[gulpsuite::ui::app::SUITE];
    assert_eq!(&views[..3], &["Summary", "Crawl paths", "Audit items"]);
    let mut h = harness(false, 1440.0);
    let scan = h.state().workspace.tasks.iter().find(|t| t.kind == TaskKind::Scan).unwrap().id;
    h.state_mut().workspace.tasks.select(scan).unwrap();
    h.run();
    // The tab strip is painted text over unlabeled click areas, so neither a label query nor a
    // click by label reaches it: select the tab by index and check its table appears.
    h.state_mut().view = 1;
    h.run();
    for column in ["URL", "Found by", "Method", "Depth", "Status", "Requests"] {
        assert!(h.query_by_label(column).is_some(), "column {column}");
    }
}

#[test]
fn crawl_items_render_found_by_labels() {
    use gulpsuite::ui::panels::scanner::FoundBy;
    let mut h = harness(false, 1440.0);
    let kinds = [
        FoundBy::Link,
        FoundBy::Click("Sign in".into()),
        FoundBy::Form,
        FoundBy::Xhr,
        FoundBy::Fetch,
        FoundBy::Redirect,
        FoundBy::Sitemap,
        FoundBy::Robots,
    ];
    for (i, kind) in kinds.into_iter().enumerate() {
        h.state_mut().apply_crawl_item(crawl_item(&format!("http://c.test/{i}"), kind, Some(200), 1));
    }
    let scan = h.state().workspace.tasks.iter().find(|t| t.kind == TaskKind::Scan).unwrap().id;
    h.state_mut().workspace.tasks.select(scan).unwrap();
    h.state_mut().view = 1;
    h.run();
    for label in [
        "link", "click \"Sign in\"", "form", "XHR", "fetch", "redirect", "sitemap", "robots",
    ] {
        assert!(h.query_by_label(label).is_some(), "found-by label {label}");
    }
}

#[test]
fn repeated_url_updates_its_row() {
    use gulpsuite::ui::panels::scanner::FoundBy;
    let mut h = harness(false, 1440.0);
    h.state_mut().apply_crawl_item(crawl_item("http://c.test/a", FoundBy::Link, None, 1));
    h.state_mut().apply_crawl_item(crawl_item("http://c.test/b", FoundBy::Link, Some(200), 1));
    h.state_mut().apply_crawl_item(crawl_item("http://c.test/a", FoundBy::Xhr, Some(404), 7));
    let mut deeper = crawl_item("http://c.test/a", FoundBy::Form, None, 8);
    deeper.depth = 5;
    h.state_mut().apply_crawl_item(deeper);
    let items = &h.state().panels.scanner.crawl_items;
    assert_eq!(items.len(), 2);
    // Status and requests follow the latest sighting; how and how deep it was first found stay.
    assert_eq!((items[0].status, items[0].requests), (Some(404), 8));
    assert_eq!(items[0].found_by, FoundBy::Link);
    assert_eq!(items[0].depth, 1);
    let scan = h.state().workspace.tasks.iter().find(|t| t.kind == TaskKind::Scan).unwrap().id;
    h.state_mut().workspace.tasks.select(scan).unwrap();
    h.state_mut().view = 1;
    h.run();
    assert!(h.query_by_label("404").is_some());
    assert_eq!(h.query_all_by_label("http://c.test/a").count(), 1);
}

#[test]
fn starting_a_scan_stops_the_one_before_and_quitting_stops_the_last() {
    // Port 9 (discard) refuses the connection, so each scan ends on its own quickly.
    let mut h = harness(false, 1440.0);
    let first = h.state().panels.scanner.pause_gate.clone();
    h.state_mut().scan_url("http://127.0.0.1:9/", false);
    let second = h.state().panels.scanner.pause_gate.clone();
    assert!(
        first.is_stopped(),
        "the scan the panel followed before was left running"
    );
    assert!(!second.is_stopped(), "the new scan was stopped");
    h.state_mut().scan_url("http://127.0.0.1:9/", false);
    let third = h.state().panels.scanner.pause_gate.clone();
    assert!(second.is_stopped(), "the second scan was left running");
    // Quitting the app stops the running scan, and does not hang when no browser is running.
    let started = std::time::Instant::now();
    eframe::App::on_exit(h.state_mut(), None);
    assert!(third.is_stopped(), "quitting left the scan running");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

fn history_row(path: &str, tool: bool) -> gulpsuite::ui::app::Transaction {
    gulpsuite::ui::app::Transaction {
        method: "GET".into(),
        target: format!("https://history.test{path}"),
        status: 200,
        bytes: 42,
        host: "history.test".into(),
        secure: true,
        request: "GET / HTTP/1.1\r\nHost: history.test\r\n\r\n".into(),
        response: "HTTP/1.1 200 OK\r\n\r\n".into(),
        truncated: false,
        tool,
    }
}

/// A scan's requests are the Logger's, not Proxy history's: the operator's own traffic stays
/// readable while a scan runs.
#[test]
fn proxy_history_shows_the_operators_traffic_not_a_scans() {
    let mut h = harness(true, 1000.0);
    h.state_mut().record_history(history_row("/browsed", false), 42);
    h.state_mut().record_history(history_row("/scanner-probe", true), 42);
    h.get_by_label("Proxy").click();
    h.run();
    h.get_by_label("HTTP history").click();
    h.run();
    assert!(h.query_by_label("/browsed").is_some());
    assert!(
        h.query_by_label("/scanner-probe").is_none(),
        "scan traffic flooded Proxy history"
    );
}

/// The selected row, its note and its highlight stay on the same request while new traffic
/// pushes older rows out of the history.
#[test]
fn proxy_history_selection_stays_on_its_row_while_old_rows_drop() {
    use gulpsuite::ui::app::{LOG_CAPACITY, TOOL_LOG_RESERVE};
    let mut h = harness(true, 1000.0);
    h.state_mut().record_history(history_row("/first", false), 42);
    for index in 0..300 {
        h.state_mut().record_history(history_row(&format!("/early-probe-{index}"), true), 42);
    }
    h.state_mut().record_history(history_row("/picked", false), 42);
    h.get_by_label("Proxy").click();
    h.run();
    h.get_by_label("HTTP history").click();
    h.run();
    h.get_by_label("/first").click();
    h.run();
    let first = h.state().panels.proxy_panel.selected.expect("row selected");
    h.state_mut().panels.proxy_panel.notes.insert(first, "dropped with its row".into());
    h.get_by_label("/picked").click();
    h.run();
    let picked = h.state().panels.proxy_panel.selected.expect("row selected");
    h.state_mut().panels.proxy_panel.notes.insert(picked, "keep me".into());
    h.state_mut().panels.proxy_panel.highlights.insert(picked, 3);
    // A scan: its oldest requests, the ones before the picked row, are dropped first.
    for index in 0..LOG_CAPACITY {
        h.state_mut().record_history(history_row(&format!("/probe-{index}"), true), 42);
    }
    h.run();
    // Then browsing again, until the oldest operator row, `/first`, is dropped too.
    for index in 0..LOG_CAPACITY - 2 - TOOL_LOG_RESERVE + 1 {
        h.state_mut().record_history(history_row(&format!("/later-{index}"), false), 42);
    }
    h.run();
    assert!(h.state().log.iter().all(|tx| !tx.target.ends_with("/first")), "/first should be gone");
    let state = h.state();
    let selected = state.panels.proxy_panel.selected.expect("selection lost");
    assert!(state.log[selected].target.ends_with("/picked"), "selection moved to another request");
    assert_eq!(state.panels.proxy_panel.notes.get(&selected).map(String::as_str), Some("keep me"));
    assert_eq!(state.panels.proxy_panel.highlights.get(&selected), Some(&3));
    assert_eq!(state.panels.proxy_panel.notes.len(), 1, "a note was left on a dropped row");
}
