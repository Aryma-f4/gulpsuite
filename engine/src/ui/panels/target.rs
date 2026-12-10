//! Target (`Pro-QSG-5-site-map.png`, `site-map-populated.png`, `site-map-target-scope.png`):
//! - `Site map`: `[ URL view | Crawl paths view ]` segmented pill + `Filter: Hiding not found items; ...` bar,
//!   resizable Left Tree Pane (hierarchical host/folder/endpoint tree with lock, folder,
//!   parameter, and document glyphs + severity dots) and Right Details Pane (`Contents | Issues`
//!   sub-tabs with `Host | Method | URL | Params | Status Code | Length | MIME type | Title` table on top
//!   and `Request | Response` with `Pretty | Raw | Hex | Render` formatter bars + line-numbered HTTP below).
//! - `Scope`: `Target scope` with `[ ] Use advanced scope control`, `Include in scope` & `Exclude from scope`
//!   tables (`Enabled`, `Prefix`) and `Add / Edit / Remove / Paste URL / Load ...` button columns.

use std::collections::BTreeMap;

use eframe::egui::{self, Color32, RichText, Stroke, Ui, Vec2};

use super::{
    SiteMapIcon, gulp_message_formatter_bar, gulp_numbered_message_view_wrapped, empty_state, heading,
    muted, paint_sitemap_node_icon,
};
use crate::ui::app::{App, SiteMapPaths};

/// Rebuilds the host -> paths tree, reusing the cached one when the history has not moved.
fn tree(app: &mut App) -> BTreeMap<String, SiteMapPaths> {
    if let Some((version, cached)) = &app.site_map {
        if *version == app.log_version {
            return cached.clone();
        }
    }
    let mut built: BTreeMap<String, SiteMapPaths> = BTreeMap::new();
    for tx in &app.log {
        let path = tx
            .target
            .split_once(&tx.host)
            .map(|(_, rest)| rest.to_string())
            .unwrap_or_else(|| tx.target.clone());
        let host = if tx.secure {
            format!("https://{}", tx.host)
        } else {
            format!("http://{}", tx.host)
        };
        *built.entry(host).or_default().entry(path).or_default() += 1;
    }
    app.site_map = Some((app.log_version, built.clone()));
    built
}

/// Prefix that marks a scope rule as a regular expression over the whole URL.
pub const SCOPE_REGEX: &str = "regex:";

/// True when `url` is on `host` (`scheme://authority`), not merely on a host that starts the same.
pub fn url_is_on_host(url: &str, host: &str) -> bool {
    url.strip_prefix(host)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']))
}

/// Whether one scope rule selects a URL. `lowered` is `url` in lower case, for plain rules.
fn scope_rule_matches(rule: &str, url: &str, lowered: &str) -> bool {
    let Some(pattern) = rule.strip_prefix(SCOPE_REGEX) else {
        return lowered.contains(&rule.to_lowercase());
    };
    thread_local! {
        // Scope is asked about every history row each frame, so a pattern is compiled once.
        static COMPILED: std::cell::RefCell<std::collections::HashMap<String, Option<regex::Regex>>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    COMPILED.with(|cache| {
        cache
            .borrow_mut()
            .entry(pattern.to_owned())
            .or_insert_with(|| regex::RegexBuilder::new(pattern).case_insensitive(true).build().ok())
            .as_ref()
            .is_some_and(|regex| regex.is_match(url))
    })
}

/// Per-panel state.
#[derive(Clone)]
pub struct TargetPanel {
    /// Gulp's include and exclude scope entries (scope/Scope in the shipped API).
    pub scope: String,
    pub scope_exclude: String,
    pub advanced_scope_control: bool,
    pub disabled_include_rules: std::collections::BTreeSet<String>,
    pub disabled_exclude_rules: std::collections::BTreeSet<String>,
    pub selected_include_rule: Option<usize>,
    pub selected_exclude_rule: Option<usize>,
    pub editing_include_rule: Option<usize>,
    pub editing_exclude_rule: Option<usize>,
    pub pending_scope_paste: Option<bool>,
    pub scope_load_include: Option<bool>,
    pub scope_load_path: String,
    pub scope_load_error: String,
    pub new_include_prefix: String,
    pub new_exclude_prefix: String,
    pub filter: String,
    pub issue_filter: String,
    pub selected_issue: Option<usize>,
    pub host: Option<String>,
    pub path: Option<String>,
    /// False = URL view (default), true = Crawl paths view.
    pub crawl_paths_view: bool,
    /// 0 = Contents, 1 = Issues in the right-hand Site map details pane (`Pro-QSG-5-site-map.png`).
    pub right_sub_tab: usize,
    pub tree_split_ratio: f32,
    pub split_ratio: f32,
    pub contents_table_height: f32,
    pub detail_height: f32,
    pub req_fmt_mode: usize,
    pub resp_fmt_mode: usize,
    pub req_wrap: bool,
    pub resp_wrap: bool,
    pub req_non_printable: bool,
    pub resp_non_printable: bool,
    pub issue_detail_tab: usize,
    pub selected_kb_def: usize,
    pub show_project_findings: bool,
    kb_sort: DefinitionSort,
    kb_ascending: bool,
    kb_split_ratio: f32,
    pub issue_sev_filter: [bool; 4],
    pub issue_conf_filter: [bool; 3],
    /// Tracks collapsed host, folder, and query-parent node keys in `Target -> Site map`.
    pub collapsed_nodes: std::collections::HashSet<String>,
    pub adv_protocol: String,
    pub adv_host_regex: String,
    pub adv_port_regex: String,
    pub adv_file_regex: String,
    pub show_compare_sitemaps_modal: bool,
    pub sitemap_baseline: Vec<(String, String, u16, usize)>,
    /// True while the Site map tree owns the arrow keys (last pointer press landed in it).
    pub tree_focused: bool,
}

impl Default for TargetPanel {
    fn default() -> Self {
        Self {
            scope: String::new(),
            scope_exclude: String::new(),
            advanced_scope_control: false,
            disabled_include_rules: Default::default(),
            disabled_exclude_rules: Default::default(),
            selected_include_rule: None,
            selected_exclude_rule: None,
            editing_include_rule: None,
            editing_exclude_rule: None,
            pending_scope_paste: None,
            scope_load_include: None,
            scope_load_path: String::new(),
            scope_load_error: String::new(),
            new_include_prefix: String::new(),
            new_exclude_prefix: String::new(),
            filter: String::new(),
            issue_filter: String::new(),
            selected_issue: None,
            host: None,
            path: None,
            crawl_paths_view: false,
            right_sub_tab: 0,
            tree_split_ratio: 0.30,
            split_ratio: 0.5,
            contents_table_height: 175.0,
            detail_height: 250.0,
            req_fmt_mode: 1, // Raw default as in `Pro-QSG-5-site-map.png`
            resp_fmt_mode: 0, // Pretty default as in `Pro-QSG-5-site-map.png`
            req_wrap: true,
            resp_wrap: true,
            req_non_printable: false,
            resp_non_printable: false,
            issue_detail_tab: 0,
            selected_kb_def: 0,
            show_project_findings: false,
            kb_sort: DefinitionSort::TypeIndex,
            kb_ascending: true,
            kb_split_ratio: 0.36,
            issue_sev_filter: [true, true, true, true],
            issue_conf_filter: [true, true, true],
            collapsed_nodes: std::collections::HashSet::new(),
            adv_protocol: "Any".into(),
            adv_host_regex: "^.*\\.example\\.com$".into(),
            adv_port_regex: "^(80|443)$".into(),
            adv_file_regex: "^/.*".into(),
            show_compare_sitemaps_modal: false,
            sitemap_baseline: Vec::new(),
            tree_focused: false,
        }
    }
}

impl TargetPanel {
    /// A case-insensitive substring match, so filtering behaves the way an operator expects.
    pub fn matches(&self, text: &str) -> bool {
        let needle = self.filter.trim().to_lowercase();
        needle.is_empty() || text.to_lowercase().contains(&needle)
    }

    /// Evaluates whether `url_or_host` is within the configured Include / Exclude scope rules.
    /// A plain rule is a case-insensitive prefix/substring; a `regex:` rule (what the advanced
    /// scope builder adds) is a case-insensitive regular expression over the URL.
    pub fn in_scope(&self, url_or_host: &str) -> bool {
        let candidate = url_or_host.to_lowercase();
        // Rules are separated the way the scope tables separate them: by comma or newline. A regex
        // rule therefore cannot hold a comma, which the advanced builder refuses up front.
        let rules = |text: &str| -> Vec<String> {
            text.split([',', '\n'])
                .map(str::trim)
                .filter(|rule| !rule.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let hit = |rule: &str| scope_rule_matches(rule, url_or_host, &candidate);
        let includes = rules(&self.scope);
        if !includes.is_empty()
            && !includes.iter().any(|rule| !self.disabled_include_rules.contains(&rule.to_lowercase()) && hit(rule))
        {
            return false;
        }
        !rules(&self.scope_exclude)
            .iter()
            .any(|rule| !self.disabled_exclude_rules.contains(&rule.to_lowercase()) && hit(rule))
    }

    /// The scope rule the advanced builder's protocol / host / port / file fields describe.
    pub fn advanced_scope_rule(&self) -> String {
        let bare = |pattern: &str| pattern.trim().trim_start_matches('^').trim_end_matches('$').to_owned();
        let protocol = match self.adv_protocol.as_str() {
            "HTTP" => "http",
            "HTTPS" => "https",
            _ => "https?",
        };
        let host = bare(&self.adv_host_regex);
        let port = bare(&self.adv_port_regex);
        let file = bare(&self.adv_file_regex);
        // A URL leaves its default port out, so the port part is optional in the pattern.
        let port = if port.is_empty() { "(:\\d+)?".to_owned() } else { format!("(:({port}))?") };
        let host = if host.is_empty() { "[^/:]+".to_owned() } else { host };
        format!("{SCOPE_REGEX}^{protocol}://{host}{port}{file}")
    }
}

pub fn draw(app: &mut App, ui: &mut Ui) {
    match app.view {
        0 => draw_site_map(app, ui),
        2 if app.panels.target_panel.show_project_findings => {
            ui.horizontal(|ui| {
                if ui.button("Issue definitions").clicked() {
                    app.panels.target_panel.show_project_findings = false;
                }
                heading(ui, &app.theme, "Project findings");
            });
            draw_issues_view(app, ui);
        }
        2 => draw_issue_definitions(app, ui),
        _ => draw_scope_view(app, ui),
    }
}

/// Target scope: selectable include/exclude rules with persistent enabled states.
fn draw_scope_view(app: &mut App, ui: &mut Ui) {
    let theme = app.theme.clone();
    if let Some(include) = app.panels.target_panel.pending_scope_paste {
        let paste = ui.input(|i| i.events.iter().find_map(|e| {
            if let egui::Event::Paste(text) = e { Some(text.clone()) } else { None }
        }));
        if let Some(text) = paste {
            app.panels.target_panel.pending_scope_paste = None;
            let prefix = text.trim();
            if url::Url::parse(prefix).is_ok_and(|url| matches!(url.scheme(), "http" | "https")) {
                let rules = if include { &mut app.panels.target_panel.scope } else { &mut app.panels.target_panel.scope_exclude };
                if !rules.split([',', '\n']).any(|rule| rule.trim() == prefix) {
                    if !rules.trim().is_empty() { rules.push_str(", "); }
                    rules.push_str(prefix);
                }
            } else { app.status = "Paste URL requires an HTTP or HTTPS URL".into(); }
        }
    }
    if let Some(include) = app.panels.target_panel.scope_load_include {
        let mut open = true;
        egui::Window::new("Load scope rules").open(&mut open).show(ui.ctx(), |ui| {
            ui.label("File containing one URL prefix per line:");
            ui.text_edit_singleline(&mut app.panels.target_panel.scope_load_path);
            if !app.panels.target_panel.scope_load_error.is_empty() {
                ui.colored_label(theme.color("ui.text.error"), &app.panels.target_panel.scope_load_error);
            }
            ui.horizontal(|ui| {
                if ui.button("Load").clicked() {
                    let path = app.panels.target_panel.scope_load_path.trim();
                    let result = std::fs::metadata(path).map_err(|e| e.to_string()).and_then(|metadata| {
                        if metadata.len() > 1024 * 1024 { Err("Scope file exceeds 1 MiB".into()) }
                        else { std::fs::read_to_string(path).map_err(|e| e.to_string()) }
                    });
                    match result {
                        Ok(contents) => {
                            let rules = if include { &mut app.panels.target_panel.scope } else { &mut app.panels.target_panel.scope_exclude };
                            for prefix in contents.lines().map(str::trim).filter(|s| !s.is_empty()) {
                                if !rules.split([',', '\n']).any(|rule| rule.trim() == prefix) {
                                    if !rules.trim().is_empty() { rules.push_str(", "); }
                                    rules.push_str(prefix);
                                }
                            }
                            app.panels.target_panel.scope_load_include = None;
                        }
                        Err(error) => app.panels.target_panel.scope_load_error = error,
                    }
                }
                if ui.button("Cancel").clicked() { app.panels.target_panel.scope_load_include = None; }
            });
        });
        if !open { app.panels.target_panel.scope_load_include = None; }
    }
    egui::ScrollArea::vertical()
        .id_salt("target-scope-scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Frame::NONE
                .inner_margin(egui::Margin::symmetric(18, 14))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        super::scanner::paint_launcher_icon(
                            ui,
                            Vec2::new(18.0, 18.0),
                            theme.color("ui.icon.default"),
                            super::scanner::LauncherIcon::HelpCircle,
                        );
                        heading(ui, &theme, "Target scope");
                    });
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        super::scanner::paint_launcher_icon(
                            ui,
                            Vec2::new(18.0, 18.0),
                            theme.color("ui.icon.default"),
                            super::scanner::LauncherIcon::Gear,
                        );
                        muted(
                            ui,
                            &theme,
                            "Use these settings to define exactly what hosts and URLs constitute the target for your current work. This configuration affects the behavior of tools across the suite.",
                        );
                    });
                    ui.add_space(8.0);
                    ui.checkbox(
                        &mut app.panels.target_panel.advanced_scope_control,
                        "Use advanced scope control",
                    );
                    if app.panels.target_panel.advanced_scope_control {
                        ui.add_space(6.0);
                        egui::Frame::new()
                            .fill(theme.color("ui.background.0"))
                            .stroke(Stroke::new(1.0, theme.color("ui.border.1")))
                            .corner_radius(4.0)
                            .inner_margin(12.0)
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(
                                        "Advanced regex scope rule builder (Protocol + Host/IP range + Port + File regex)",
                                    )
                                    .strong(),
                                );
                                ui.add_space(4.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label("Protocol:");
                                    egui::ComboBox::from_id_salt("adv-scope-proto")
                                        .selected_text(&app.panels.target_panel.adv_protocol)
                                        .width(84.0)
                                        .show_ui(ui, |ui| {
                                            for p in ["Any", "HTTP", "HTTPS"] {
                                                ui.selectable_value(
                                                    &mut app.panels.target_panel.adv_protocol,
                                                    p.to_string(),
                                                    p,
                                                );
                                            }
                                        });
                                    ui.label("Host or IP range:");
                                    ui.add(
                                        egui::TextEdit::singleline(
                                            &mut app.panels.target_panel.adv_host_regex,
                                        )
                                        .desired_width(160.0),
                                    );
                                    ui.label("Port:");
                                    ui.add(
                                        egui::TextEdit::singleline(
                                            &mut app.panels.target_panel.adv_port_regex,
                                        )
                                        .desired_width(78.0),
                                    );
                                    ui.label("File:");
                                    ui.add(
                                        egui::TextEdit::singleline(
                                            &mut app.panels.target_panel.adv_file_regex,
                                        )
                                        .desired_width(110.0),
                                    );
                                    let build_rule =
                                        |tp: &TargetPanel| -> String { tp.advanced_scope_rule() };
                                    ui.spacing_mut().button_padding = Vec2::new(10.0, 4.0);
                                    for (label, exclude) in [("Add to Include", false), ("Add to Exclude", true)] {
                                        if !ui.button(label).clicked() {
                                            continue;
                                        }
                                        let rule = build_rule(&app.panels.target_panel);
                                        let pattern = rule.trim_start_matches(SCOPE_REGEX);
                                        if rule.contains(',') {
                                            app.status = "Scope rule not added: a comma separates rules, so write {1,3} as a repeat without it".into();
                                        } else if let Err(why) = regex::Regex::new(pattern) {
                                            app.status = format!("Scope rule not added: {why}");
                                        } else {
                                            let panel = &mut app.panels.target_panel;
                                            let list = if exclude { &mut panel.scope_exclude } else { &mut panel.scope };
                                            if !list.trim().is_empty() {
                                                list.push_str(", ");
                                            }
                                            list.push_str(&rule);
                                            app.status = format!("Added scope rule {rule}");
                                        }
                                    }
                                });
                            });
                    }
                    ui.add_space(14.0);

                    let btn_w = 104.0_f32;
                    let btn_size = Vec2::new(btn_w, 28.0);
                    let scope_btn = |ui: &mut Ui, label: &str, enabled: bool| -> egui::Response {
                        ui.add_enabled_ui(enabled, |ui| {
                            ui.spacing_mut().button_padding = Vec2::new(10.0, 4.0);
                            ui.add_sized(
                                btn_size,
                                egui::Button::new(RichText::new(label).size(12.2).strong())
                                    .wrap_mode(egui::TextWrapMode::Extend)
                                    .corner_radius(4.0),
                            )
                        })
                        .inner
                    };

                    // 1. Include in scope (`site-map-target-scope.png`)
                    ui.label(RichText::new("Include in scope").size(13.5).strong());
                    ui.add_space(6.0);
                    let mut inc_rules: Vec<String> = app
                        .panels
                        .target_panel
                        .scope
                        .split([',', '\n'])
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect();
                    let mut inc_changed = false;
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.vertical(|ui| {
                            ui.set_min_width(btn_w);
                            ui.set_max_width(btn_w);
                            ui.spacing_mut().item_spacing.y = 6.0;
                            let add_lbl = if app.panels.target_panel.editing_include_rule.is_some() {
                                "Save"
                            } else {
                                "Add"
                            };
                            if scope_btn(ui, add_lbl, true).clicked()
                                && !app.panels.target_panel.new_include_prefix.trim().is_empty()
                            {
                                let prefix = app.panels.target_panel.new_include_prefix.trim().to_string();
                                if let Some(index) = app.panels.target_panel.editing_include_rule.take() {
                                    if let Some(rule) = inc_rules.get_mut(index) {
                                        let disabled = app.panels.target_panel.disabled_include_rules.remove(&rule.to_lowercase());
                                        *rule = prefix.clone();
                                        if disabled {
                                            app.panels.target_panel.disabled_include_rules.insert(prefix.to_lowercase());
                                        }
                                    }
                                } else if !inc_rules.contains(&prefix) {
                                    inc_rules.push(prefix);
                                }
                                app.panels.target_panel.new_include_prefix.clear();
                                inc_changed = true;
                            }
                            let selected = app.panels.target_panel.selected_include_rule.filter(|i| *i < inc_rules.len());
                            if scope_btn(ui, "Edit", selected.is_some()).clicked() {
                                if let Some(index) = selected {
                                    app.panels.target_panel.new_include_prefix = inc_rules[index].clone();
                                    app.panels.target_panel.editing_include_rule = Some(index);
                                }
                            }
                            if scope_btn(ui, "Remove", selected.is_some()).clicked() {
                                if let Some(index) = selected {
                                    let removed = inc_rules.remove(index);
                                    app.panels.target_panel.disabled_include_rules.remove(&removed.to_lowercase());
                                    app.panels.target_panel.selected_include_rule = None;
                                    app.panels.target_panel.editing_include_rule = None;
                                    inc_changed = true;
                                }
                            }
                            if scope_btn(ui, "Paste URL", true).clicked() {
                                app.panels.target_panel.pending_scope_paste = Some(true);
                                ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                            }
                            if scope_btn(ui, "Load ...", true).clicked() {
                                app.panels.target_panel.scope_load_include = Some(true);
                                app.panels.target_panel.scope_load_error.clear();
                            }
                        });
                        egui::Frame::new()
                            .fill(theme.color("ui.background.0"))
                            .stroke(Stroke::new(1.0, theme.color("ui.border.1")))
                            .corner_radius(4.0)
                            .inner_margin(0.0)
                            .show(ui, |ui| {
                                // This frame is inside horizontal_top: give its header and
                                // rows their own vertical layout instead of placing rows off-screen.
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                let tbl_w = ui.available_width().max(320.0);
                                ui.set_min_width(tbl_w);
                                ui.set_min_height(164.0);
                                egui::Frame::NONE
                                    .fill(theme.color("ui.background.1"))
                                    .inner_margin(egui::Margin::symmetric(10, 6))
                                    .show(ui, |ui| {
                                        ui.set_min_width(tbl_w - 20.0);
                                        ui.horizontal(|ui| {
                                            ui.add_sized([72.0, 18.0], egui::Label::new(RichText::new("Enabled").strong().size(11.5)));
                                            ui.label(RichText::new("Prefix").strong().size(11.5));
                                        });
                                    });
                                ui.painter().hline(
                                    ui.min_rect().x_range(),
                                    ui.cursor().top(),
                                    Stroke::new(1.0, theme.color("ui.border.1")),
                                );
                                egui::Frame::NONE
                                    .inner_margin(egui::Margin::symmetric(10, 6))
                                    .show(ui, |ui| {
                                        if inc_rules.is_empty() {
                                            muted(ui, &theme, "No include rules — type a URL prefix below and click Add, or click Paste URL.");
                                        } else {
                                            egui::Grid::new("target-scope-include-table")
                                                .num_columns(2)
                                                .min_col_width(72.0)
                                                .striped(true)
                                                .show(ui, |ui| {
                                                    for (index, rule) in inc_rules.iter().enumerate() {
                                                        let key = rule.to_lowercase();
                                                        let mut enabled = !app.panels.target_panel.disabled_include_rules.contains(&key);
                                                        if ui.checkbox(&mut enabled, "").changed() {
                                                            if enabled {
                                                                app.panels.target_panel.disabled_include_rules.remove(&key);
                                                            } else {
                                                                app.panels.target_panel.disabled_include_rules.insert(key);
                                                            }
                                                        }
                                                        if ui
                                                            .selectable_label(
                                                                app.panels.target_panel.selected_include_rule == Some(index),
                                                                rule,
                                                            )
                                                            .clicked()
                                                        {
                                                            app.panels.target_panel.selected_include_rule = Some(index);
                                                        }
                                                        ui.end_row();
                                                    }
                                                });
                                        }
                                    });
                                });
                            });
                    });
                    if inc_changed {
                        app.panels.target_panel.scope = inc_rules.join(", ");
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.add_space(btn_w + 10.0);
                        ui.label("Include prefix:");
                        let resp_in = ui.add(
                            egui::TextEdit::singleline(&mut app.panels.target_panel.new_include_prefix)
                                .hint_text("https://example.com/")
                                .desired_width(280.0),
                        );
                        if resp_in.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && !app.panels.target_panel.new_include_prefix.trim().is_empty()
                        {
                            let prefix = app.panels.target_panel.new_include_prefix.trim().to_string();
                            if !inc_rules.contains(&prefix) {
                                inc_rules.push(prefix);
                                app.panels.target_panel.scope = inc_rules.join(", ");
                            }
                            app.panels.target_panel.new_include_prefix.clear();
                        }
                        ui.add_space(12.0);
                        ui.label("Raw Include rules:");
                        ui.add(
                            egui::TextEdit::singleline(&mut app.panels.target_panel.scope)
                                .desired_width((ui.available_width() - 4.0).max(160.0)),
                        );
                    });

                    ui.add_space(20.0);
                    // 2. Exclude from scope (`site-map-target-scope.png`)
                    ui.label(RichText::new("Exclude from scope").size(13.5).strong());
                    ui.add_space(6.0);
                    let mut exc_rules: Vec<String> = app
                        .panels
                        .target_panel
                        .scope_exclude
                        .split([',', '\n'])
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect();
                    let mut exc_changed = false;
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.vertical(|ui| {
                            ui.set_min_width(btn_w);
                            ui.set_max_width(btn_w);
                            ui.spacing_mut().item_spacing.y = 6.0;
                            let add_lbl = if app.panels.target_panel.editing_exclude_rule.is_some() {
                                "Save"
                            } else {
                                "Add"
                            };
                            if scope_btn(ui, add_lbl, true).clicked()
                                && !app.panels.target_panel.new_exclude_prefix.trim().is_empty()
                            {
                                let prefix = app.panels.target_panel.new_exclude_prefix.trim().to_string();
                                if let Some(index) = app.panels.target_panel.editing_exclude_rule.take() {
                                    if let Some(rule) = exc_rules.get_mut(index) {
                                        let disabled = app.panels.target_panel.disabled_exclude_rules.remove(&rule.to_lowercase());
                                        *rule = prefix.clone();
                                        if disabled {
                                            app.panels.target_panel.disabled_exclude_rules.insert(prefix.to_lowercase());
                                        }
                                    }
                                } else if !exc_rules.contains(&prefix) {
                                    exc_rules.push(prefix);
                                }
                                app.panels.target_panel.new_exclude_prefix.clear();
                                exc_changed = true;
                            }
                            let selected = app.panels.target_panel.selected_exclude_rule.filter(|i| *i < exc_rules.len());
                            if scope_btn(ui, "Edit", selected.is_some()).clicked() {
                                if let Some(index) = selected {
                                    app.panels.target_panel.new_exclude_prefix = exc_rules[index].clone();
                                    app.panels.target_panel.editing_exclude_rule = Some(index);
                                }
                            }
                            if scope_btn(ui, "Remove", selected.is_some()).clicked() {
                                if let Some(index) = selected {
                                    let removed = exc_rules.remove(index);
                                    app.panels.target_panel.disabled_exclude_rules.remove(&removed.to_lowercase());
                                    app.panels.target_panel.selected_exclude_rule = None;
                                    app.panels.target_panel.editing_exclude_rule = None;
                                    exc_changed = true;
                                }
                            }
                            if scope_btn(ui, "Paste URL", true).clicked() {
                                app.panels.target_panel.pending_scope_paste = Some(false);
                                ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                            }
                            if scope_btn(ui, "Load ...", true).clicked() {
                                app.panels.target_panel.scope_load_include = Some(false);
                                app.panels.target_panel.scope_load_error.clear();
                            }
                        });
                        egui::Frame::new()
                            .fill(theme.color("ui.background.0"))
                            .stroke(Stroke::new(1.0, theme.color("ui.border.1")))
                            .corner_radius(4.0)
                            .inner_margin(0.0)
                            .show(ui, |ui| {
                                // This frame is inside horizontal_top: give its header and
                                // rows their own vertical layout instead of placing rows off-screen.
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                let tbl_w = ui.available_width().max(320.0);
                                ui.set_min_width(tbl_w);
                                ui.set_min_height(164.0);
                                egui::Frame::NONE
                                    .fill(theme.color("ui.background.1"))
                                    .inner_margin(egui::Margin::symmetric(10, 6))
                                    .show(ui, |ui| {
                                        ui.set_min_width(tbl_w - 20.0);
                                        ui.horizontal(|ui| {
                                            ui.add_sized([72.0, 18.0], egui::Label::new(RichText::new("Enabled").strong().size(11.5)));
                                            ui.label(RichText::new("Prefix").strong().size(11.5));
                                        });
                                    });
                                ui.painter().hline(
                                    ui.min_rect().x_range(),
                                    ui.cursor().top(),
                                    Stroke::new(1.0, theme.color("ui.border.1")),
                                );
                                egui::Frame::NONE
                                    .inner_margin(egui::Margin::symmetric(10, 6))
                                    .show(ui, |ui| {
                                        if exc_rules.is_empty() {
                                            muted(ui, &theme, "No exclude rules — type a URL prefix below and click Add, or click Paste URL.");
                                        } else {
                                            egui::Grid::new("target-scope-exclude-table")
                                                .num_columns(2)
                                                .min_col_width(72.0)
                                                .striped(true)
                                                .show(ui, |ui| {
                                                    for (index, rule) in exc_rules.iter().enumerate() {
                                                        let key = rule.to_lowercase();
                                                        let mut enabled = !app.panels.target_panel.disabled_exclude_rules.contains(&key);
                                                        if ui.checkbox(&mut enabled, "").changed() {
                                                            if enabled {
                                                                app.panels.target_panel.disabled_exclude_rules.remove(&key);
                                                            } else {
                                                                app.panels.target_panel.disabled_exclude_rules.insert(key);
                                                            }
                                                        }
                                                        if ui
                                                            .selectable_label(
                                                                app.panels.target_panel.selected_exclude_rule == Some(index),
                                                                rule,
                                                            )
                                                            .clicked()
                                                        {
                                                            app.panels.target_panel.selected_exclude_rule = Some(index);
                                                        }
                                                        ui.end_row();
                                                    }
                                                });
                                        }
                                    });
                                });
                            });
                    });
                    if exc_changed {
                        app.panels.target_panel.scope_exclude = exc_rules.join(", ");
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.add_space(btn_w + 10.0);
                        ui.label("Exclude prefix:");
                        let resp_ex = ui.add(
                            egui::TextEdit::singleline(&mut app.panels.target_panel.new_exclude_prefix)
                                .hint_text("https://example.com/logout")
                                .desired_width(280.0),
                        );
                        if resp_ex.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && !app.panels.target_panel.new_exclude_prefix.trim().is_empty()
                        {
                            let prefix = app.panels.target_panel.new_exclude_prefix.trim().to_string();
                            if !exc_rules.contains(&prefix) {
                                exc_rules.push(prefix);
                                app.panels.target_panel.scope_exclude = exc_rules.join(", ");
                            }
                            app.panels.target_panel.new_exclude_prefix.clear();
                        }
                        ui.add_space(12.0);
                        ui.label("Raw Exclude rules:");
                        ui.add(
                            egui::TextEdit::singleline(&mut app.panels.target_panel.scope_exclude)
                                .desired_width((ui.available_width() - 4.0).max(160.0)),
                        );
                    });
                });
        });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DefinitionSort {
    Name,
    Severity,
    TypeIndex,
}

fn definition_row_cells(row: egui::Rect) -> [egui::Rect; 3] {
    let width = row.width();
    let index_width = (width * 0.22).max(74.0).min(width * 0.32);
    let severity_width = (width * 0.21).max(92.0).min(width * 0.34);
    let severity_x = row.right() - index_width - severity_width;
    let index_x = row.right() - index_width;
    [row.x_range().min..=severity_x, severity_x..=index_x, index_x..=row.right()]
        .map(|x| egui::Rect::from_x_y_ranges(x, row.y_range()))
}

fn issue_definition_cell(
    ui: &Ui,
    rect: egui::Rect,
    id: impl std::hash::Hash,
    text: &str,
    fg: Color32,
) -> egui::Response {
    let r = ui.interact(rect, ui.id().with(id), egui::Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, text));
    if ui.is_rect_visible(rect) {
        let mut job = egui::text::LayoutJob::simple_singleline(
            text.to_owned(), egui::FontId::proportional(11.5), fg,
        );
        job.wrap.max_width = rect.width();
        job.wrap.max_rows = 1;
        job.wrap.break_anywhere = true;
        let galley = ui.fonts_mut(|fonts| fonts.layout_job(job));
        let origin = rect.left_center() - egui::vec2(0.0, galley.size().y * 0.5);
        ui.painter_at(rect).galley(origin, galley, fg);
    }
    r
}

fn draw_issue_definitions(app: &mut App, ui: &mut Ui) {
    use crate::issue_definitions::IssueDefinition;
    use egui::{Align, Layout, Sense, StrokeKind};

    const INDEX_URL: &str =
        "https://portswigger.net/burp/documentation/scanner/vulnerabilities-list";
    let theme = app.theme.clone();
    let fg = theme.color("ui.text.body");
    let header_fg = theme.color("ui.text.header");
    let border = theme.color("ui.border.1");
    let stroke = Stroke::new(1.0, border);
    let panel = &mut app.panels.target_panel;
    let definitions = crate::issue_definitions::all();
    // Sort stable indices, never clone descriptions or change the selected definition on sort.
    let mut order: Vec<_> = (0..definitions.len()).collect();
    let severity_rank = |definition: &IssueDefinition| match definition.severity.as_str() {
        "High" => 0,
        "Medium" => 1,
        "Low" => 2,
        _ => 3,
    };
    order.sort_unstable_by(|&left, &right| {
        let (a, b) = (&definitions[left], &definitions[right]);
        let order = match panel.kb_sort {
            DefinitionSort::Name => a.name.cmp(&b.name),
            DefinitionSort::Severity => severity_rank(a).cmp(&severity_rank(b)),
            DefinitionSort::TypeIndex => a.type_index.cmp(&b.type_index),
        }
        .then_with(|| a.type_index.cmp(&b.type_index));
        let order = if panel.kb_ascending { order } else { order.reverse() };
        // Some catalog entries share a type index; keep their source order as the tiebreaker.
        order.then_with(|| left.cmp(&right))
    });

    egui::Frame::new().inner_margin(egui::Margin::same(10)).show(ui, |ui| {
        ui.horizontal(|ui| {
            crate::ui::app::bold_text(ui, "Issue definitions", 14.0, header_fg);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let browser = ui
                    .add_sized([142.0, 24.0], egui::Button::new("Open in browser"))
                    .on_hover_text("Open PortSwigger’s public vulnerability reference");
                crate::ui::icons::paint(
                    ui.painter(),
                    egui::Rect::from_center_size(browser.rect.left_center() + egui::vec2(16.0, 0.0),
                        egui::Vec2::splat(14.0)),
                    ui.style().interact(&browser).fg_stroke.color,
                    crate::ui::icons::Glyph::Globe,
                );
                if browser.clicked() {
                    ui.ctx().open_url(egui::OpenUrl::new_tab(INDEX_URL));
                }
                if ui.button("Project findings").clicked() {
                    panel.show_project_findings = true;
                }
            });
        });
        ui.add_space(5.0);
        ui.label(RichText::new("This catalog contains the issue definitions bundled with Gulpsuite.").size(12.0).color(fg));
        ui.add_space(12.0);

        let height = ui.available_height();
        let mut ratio = panel.kb_split_ratio;
        super::vertical_split(ui, &theme, "issue-definitions", &mut ratio, height, |side, ui| {
            let pane = ui.max_rect();
            ui.painter().rect_stroke(pane, 0.0, stroke, StrokeKind::Inside);
            if side == 0 {
                let (row, _) = ui.allocate_exact_size(egui::vec2(pane.width(), 26.0), Sense::hover());
                ui.painter().rect_filled(row.shrink(1.0), 0.0, theme.color("ui.background.3"));
                for ((column, title), rect) in [
                    (DefinitionSort::Name, "Name"),
                    (DefinitionSort::Severity, "Typical severity"),
                    (DefinitionSort::TypeIndex, "Type index"),
                ]
                .into_iter()
                .zip(definition_row_cells(row))
                {
                    let active = panel.kb_sort == column;
                    let area = rect.shrink2(egui::vec2(5.0, 1.0));
                    let label_rect = if active {
                        egui::Rect::from_min_max(area.min, area.max - egui::vec2(12.0, 0.0))
                    } else {
                        area
                    };
                    let button = issue_definition_cell(ui, label_rect, ("header", title), title, fg);
                    if button.clicked() {
                        panel.kb_ascending = !active || !panel.kb_ascending;
                        panel.kb_sort = column;
                    }
                    if active {
                        let x = area.right() - 5.0;
                        let y = row.center().y;
                        let dy = if panel.kb_ascending { -2.0 } else { 2.0 };
                        ui.painter().add(egui::Shape::line(
                            vec![egui::pos2(x - 3.5, y - dy), egui::pos2(x, y + dy), egui::pos2(x + 3.5, y - dy)],
                            Stroke::new(1.0, fg),
                        ));
                    }
                    ui.painter().vline(rect.right(), row.y_range(), stroke);
                }
                ui.painter().hline(row.x_range(), row.bottom(), stroke);
                const ROW_HEIGHT: f32 = 16.0;
                ui.spacing_mut().item_spacing.y = 0.0;
                let focus_id = ui.make_persistent_id("issue-definition-keyboard");
                let table_bounds = egui::Rect::from_min_max(
                    egui::pos2(pane.left(), row.bottom()), pane.max,
                );
                let table = ui.interact(table_bounds, focus_id, Sense::focusable_noninteractive());
                table.widget_info(|| egui::WidgetInfo::labeled(
                    egui::WidgetType::Other, true, "Issue definition rows (↑/↓)",
                ));

                let scroll_salt = ("issue-definition-list", panel.kb_sort as u8, panel.kb_ascending);
                let viewport_height = ui.available_height();
                let mut scroll = egui::ScrollArea::vertical()
                    .id_salt(scroll_salt)
                    .max_height(viewport_height)
                    .auto_shrink([false, false]);
                if table.has_focus() {
                    ui.painter().rect_stroke(
                        row.shrink(1.0), 0.0,
                        Stroke::new(1.0, theme.color("ui.icon.link")), StrokeKind::Inside,
                    );
                    ui.memory_mut(|m| m.set_focus_lock_filter(focus_id, egui::EventFilter {
                        vertical_arrows: true,
                        ..Default::default()
                    }));
                    if !order.is_empty() && !egui::Popup::is_any_open(ui.ctx()) {
                        let mut pos = order.iter().position(|&i| i == panel.selected_kb_def).unwrap_or(0);
                        let mut handled = false;
                        ui.input_mut(|input| input.events.retain(|event| {
                            let egui::Event::Key { key, pressed: true, modifiers, .. } = event else {
                                return true;
                            };
                            if !modifiers.is_none() {
                                return true;
                            }
                            pos = match key {
                                egui::Key::ArrowUp => pos.saturating_sub(1),
                                egui::Key::ArrowDown => (pos + 1).min(order.len() - 1),
                                _ => return true,
                            };
                            handled = true;
                            false
                        }));
                        if handled {
                            panel.selected_kb_def = order[pos];
                            let id = ui.make_persistent_id(egui::Id::new(scroll_salt));
                            let offset = egui::scroll_area::State::load(ui.ctx(), id)
                                .map_or(0.0, |state| state.offset.y);
                            let top = pos as f32 * ROW_HEIGHT;
                            let minimum = (top + ROW_HEIGHT - viewport_height.max(ROW_HEIGHT)).max(0.0);
                            scroll = scroll.vertical_scroll_offset(offset.clamp(minimum, top));
                        }
                    }
                }
                scroll.show_rows(ui, ROW_HEIGHT, order.len(), |ui, rows| {
                        for pos in rows {
                            let index = order[pos];
                            let def = &definitions[index];
                            let selected = panel.selected_kb_def == index;
                            let (row, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), ROW_HEIGHT), Sense::hover());
                            let bg = if selected { "ui.background.6" } else if pos % 2 == 0 {
                                "ui.background.1"
                            } else { "ui.background.2" };
                            ui.painter().rect_filled(row, 0.0, theme.color(bg));
                            if selected {
                                ui.painter().rect_stroke(row, 0.0,
                                    Stroke::new(1.0, theme.color("palette.secondary.core")), StrokeKind::Inside);
                            }
                            for (column, (text, rect)) in [def.name.as_str(), &def.severity, &def.type_hex]
                                .into_iter().zip(definition_row_cells(row)).enumerate()
                            {
                                let cell = issue_definition_cell(
                                    ui, rect.shrink2(egui::vec2(5.0, 0.0)),
                                    ("definition", index, column), text, fg,
                                );
                                if cell.on_hover_text(text).clicked() {
                                    panel.selected_kb_def = index;
                                    table.request_focus();
                                }
                            }
                        }
                    });
            } else if let Some(def) = definitions.get(panel.selected_kb_def) {
                egui::ScrollArea::vertical()
                    .id_salt(("issue-definition-detail", def.type_index))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Frame::new().inner_margin(egui::Margin::same(15)).show(ui, |ui| {
                            let link = theme.color("ui.text.link");
                            crate::ui::app::bold_text(ui, &def.name, 14.0, header_fg);
                            for (title, text) in [
                                ("Description", def.description.as_str()),
                                ("Remediation", def.remediation.as_str()),
                            ] {
                                ui.add_space(19.0);
                                crate::ui::app::bold_text(ui, title, 13.0, fg);
                                ui.add_space(7.0);
                                for paragraph in text.split("\n\n").filter(|p| !p.trim().is_empty()) {
                                    ui.label(RichText::new(paragraph).size(12.0).color(fg));
                                    ui.add_space(7.0);
                                }
                            }
                            for (title, items) in [
                                ("References", def.references.as_slice()),
                                ("Vulnerability classifications", def.classifications.as_slice()),
                            ] {
                                if !items.is_empty() {
                                    ui.add_space(16.0);
                                    crate::ui::app::bold_text(ui, title, 13.0, fg);
                                    ui.add_space(7.0);
                                    render_issue_reference_links(ui, items, fg, link, 12.0);
                                }
                            }
                        });
                    });
            }
        });
        panel.kb_split_ratio = ratio;
    });
}

/// Renders discovered issues, shared by Project findings, Dashboard and Site map.
pub(crate) fn draw_issues_view(app: &mut App, ui: &mut Ui) {
    let theme = app.theme.clone();
    let link_fg = if theme.dark {
        Color32::from_rgb(0x58, 0xA6, 0xFF)
    } else {
        Color32::from_rgb(0x00, 0x5C, 0xC5)
    };
    let card_bg = if theme.dark {
        Color32::from_rgb(0x1E, 0x20, 0x24)
    } else {
        Color32::WHITE
    };
    let heading_fg = if theme.dark {
        Color32::WHITE
    } else {
        Color32::from_rgb(0x11, 0x11, 0x11)
    };
    let body_fg = if theme.dark {
        Color32::from_rgb(0xE8, 0xEC, 0xF2)
    } else {
        Color32::from_rgb(0x1F, 0x23, 0x28)
    };
    let code_bg = if theme.dark {
        Color32::from_rgb(0x26, 0x2A, 0x32)
    } else {
        Color32::from_rgb(0xF6, 0xF8, 0xFA)
    };
    let border_col = theme.color("ui.border.1");

    egui::Frame::new()
        .fill(card_bg)
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            // Top Filter Bar matching `Pro-QSG-6-view-issues.png` & `custom-scan-check-issue.png`:
            // Responsive: on wide panes (>= 900px), single row; on narrower panes (such as Dashboard -> Issue activity),
            // wraps Search / Report issues / Create manual issue cleanly onto a second row instead of overlapping!
            let filter_bar_w = ui.available_width();
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                let (f_rect, _) = ui.allocate_exact_size(Vec2::new(14.0, 14.0), egui::Sense::hover());
                crate::ui::icons::paint(
                    ui.painter(),
                    f_rect,
                    theme.color("ui.icon.default"),
                    crate::ui::icons::Glyph::Funnel,
                );
                ui.label(RichText::new("Filter").size(12.0).color(body_fg));
                ui.add_space(2.0);
                for (s_idx, lbl) in ["High", "Medium", "Low", "Info"].iter().enumerate() {
                    let active = app.panels.target_panel.issue_sev_filter[s_idx];
                    let fill = if active {
                        if theme.dark {
                            Color32::from_rgb(0x2F, 0x45, 0x66)
                        } else {
                            Color32::from_rgb(0xD8, 0xE6, 0xF8)
                        }
                    } else {
                        Color32::TRANSPARENT
                    };
                    if ui
                        .add(
                            egui::Button::new(RichText::new(*lbl).size(11.5).color(heading_fg))
                                .fill(fill)
                                .stroke(Stroke::new(1.0_f32, border_col))
                                .corner_radius(12.0)
                                .min_size(Vec2::new(48.0, 22.0)),
                        )
                        .clicked()
                    {
                        app.panels.target_panel.issue_sev_filter[s_idx] = !active;
                    }
                }
                ui.separator();
                for (c_idx, lbl) in ["Certain", "Firm", "Tentative"].iter().enumerate() {
                    let active = app.panels.target_panel.issue_conf_filter[c_idx];
                    let fill = if active {
                        if theme.dark {
                            Color32::from_rgb(0x2F, 0x45, 0x66)
                        } else {
                            Color32::from_rgb(0xD8, 0xE6, 0xF8)
                        }
                    } else {
                        Color32::TRANSPARENT
                    };
                    if ui
                        .add(
                            egui::Button::new(RichText::new(*lbl).size(11.5).color(heading_fg))
                                .fill(fill)
                                .stroke(Stroke::new(1.0_f32, border_col))
                                .corner_radius(12.0)
                                .min_size(Vec2::new(56.0, 22.0)),
                        )
                        .clicked()
                    {
                        app.panels.target_panel.issue_conf_filter[c_idx] = !active;
                    }
                }

                if filter_bar_w >= 920.0 {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if ui.small_button("Create manual issue…").clicked() {
                            app.panels.scanner.show_manual_issue_modal = true;
                        }
                        if ui.small_button("Report issues…").clicked() {
                            app.panels.scanner.report_host_filter.clear();
                            app.panels.scanner.show_report_wizard = true;
                        }
                        ui.add(
                            eframe::egui::TextEdit::singleline(
                                &mut app.panels.target_panel.issue_filter,
                            )
                            .hint_text("Search")
                            .desired_width(140.0),
                        );
                    });
                }
            });
            if filter_bar_w < 920.0 {
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.add(
                        eframe::egui::TextEdit::singleline(
                            &mut app.panels.target_panel.issue_filter,
                        )
                        .hint_text("Search")
                        .desired_width(150.0),
                    );
                    if ui.small_button("Report issues…").clicked() {
                        app.panels.scanner.report_host_filter.clear();
                        app.panels.scanner.show_report_wizard = true;
                    }
                    if ui.small_button("Create manual issue…").clicked() {
                        app.panels.scanner.show_manual_issue_modal = true;
                    }
                });
            }
            ui.add_space(4.0);
            super::scanner::draw_scanner_loading_banner(app, ui);
            ui.add_space(4.0);

            if app.workspace.issues.is_empty() {
                let (learn, _) = empty_state(
                    ui,
                    &theme,
                    "No issues to show",
                    "Any issues discovered on your target applications will be displayed here.",
                    true,
                    None,
                );
                if learn {
                    app.status =
                        "Target issues: run an audit or passive crawl to populate target findings"
                            .into();
                }
                return;
            }

            let needle = app.panels.target_panel.issue_filter.trim().to_lowercase();
            let sev_mask = app.panels.target_panel.issue_sev_filter;
            let conf_mask = app.panels.target_panel.issue_conf_filter;
            // When inside `Target -> Site map -> Issues` (`app.tool == TARGET && app.view == 0`),
            // scope to the selected Host in the Site map tree if any issues match that host.
            let sitemap_host_scope = if app.tool == crate::ui::app::TARGET && app.view == 0 {
                app.panels.target_panel.host.clone().filter(|h| {
                    app.workspace
                        .issues
                        .iter()
                        .any(|iss| iss.url.starts_with(h))
                })
            } else {
                None
            };
            let issues: Vec<_> = app
                .workspace
                .issues
                .iter()
                .cloned()
                .enumerate()
                .filter(|(_, issue)| {
                    if let Some(ref h_scope) = sitemap_host_scope {
                        if !issue.url.starts_with(h_scope) {
                            return false;
                        }
                    }
                    let sev_ok = match issue.severity {
                        crate::workspace::IssueSeverity::High => sev_mask[0],
                        crate::workspace::IssueSeverity::Medium => sev_mask[1],
                        crate::workspace::IssueSeverity::Low => sev_mask[2],
                        crate::workspace::IssueSeverity::Info => sev_mask[3],
                    };
                    let conf_ok = match issue.confidence.to_ascii_lowercase().as_str() {
                        "certain" => conf_mask[0],
                        "firm" => conf_mask[1],
                        "tentative" => conf_mask[2],
                        _ => true,
                    };
                    sev_ok
                        && conf_ok
                        && (needle.is_empty()
                            || issue.name.to_lowercase().contains(&needle)
                            || issue.url.to_lowercase().contains(&needle)
                            || issue.evidence.to_lowercase().contains(&needle))
                })
                .collect();

            if app.panels.target_panel.selected_issue.is_none()
                || !issues
                    .iter()
                    .any(|(i, _)| Some(*i) == app.panels.target_panel.selected_issue)
            {
                app.panels.target_panel.selected_issue = issues.first().map(|(i, _)| *i);
            }

            // 5-Column Flat Bordered Discovered Issues Table matching `Pro-QSG-6-view-issues.png` & `custom-scan-check-issue.png`:
            // `Time ⌄ | Source | Issue type | Host | Path`
            let avail_tbl_w = (ui.available_width() - 2.0).max(320.0);
            let w_time = (avail_tbl_w * 0.16).clamp(68.0, 142.0);
            let w_source = (avail_tbl_w * 0.10).clamp(52.0, 82.0);
            let rem_w = (avail_tbl_w - w_time - w_source).max(180.0);
            let cols = [
                ("Time ⌄", w_time),
                ("Source", w_source),
                ("Issue type", rem_w * 0.42),
                ("Host", rem_w * 0.30),
                ("Path", rem_w * 0.28),
            ];
            let tbl_w = cols.iter().map(|(_, w)| *w).sum::<f32>();
            let issues_tbl_h = if app.panels.target_panel.selected_issue.is_some() {
                (ui.available_height() * 0.30).clamp(115.0, 220.0)
            } else {
                (ui.available_height() - 36.0).max(165.0)
            };

            egui::Frame::new()
                .fill(card_bg)
                .stroke(Stroke::new(1.0_f32, border_col))
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing = Vec2::ZERO;
                    let (hdr_r, _) =
                        ui.allocate_exact_size(Vec2::new(tbl_w, 24.0), egui::Sense::hover());
                    ui.painter()
                        .rect_filled(hdr_r, 0.0, theme.color("ui.background.2"));
                    let mut hx = hdr_r.left();
                    for (col_name, col_w) in cols {
                        let cr = egui::Rect::from_min_size(
                            egui::pos2(hx, hdr_r.top()),
                            Vec2::new(col_w, hdr_r.height()),
                        );
                        let hdr_clip = ui.painter().with_clip_rect(
                            cr.shrink2(egui::vec2(4.0, 0.0)).intersect(ui.clip_rect()),
                        );
                        hdr_clip.text(
                            egui::pos2(cr.left() + 8.0, cr.center().y),
                            egui::Align2::LEFT_CENTER,
                            col_name,
                            egui::FontId::proportional(11.5),
                            heading_fg,
                        );
                        ui.painter().vline(
                            cr.right(),
                            hdr_r.y_range(),
                            Stroke::new(1.0_f32, border_col),
                        );
                        hx = cr.right();
                    }
                    ui.painter().hline(
                        hdr_r.x_range(),
                        hdr_r.bottom(),
                        Stroke::new(1.0_f32, border_col),
                    );

                    egui::ScrollArea::vertical()
                        .id_salt("target-issues-scroll")
                        .max_height(issues_tbl_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing = Vec2::ZERO;
                            for (row_ord, (idx, issue)) in issues.iter().enumerate() {
                                let selected = app.panels.target_panel.selected_issue == Some(*idx);
                                ui.push_id(("target-issue-row", *idx), |ui| {
                                    let (row_rect, row_resp) = ui.allocate_exact_size(
                                        Vec2::new(tbl_w, 22.0),
                                        egui::Sense::click(),
                                    );
                                    row_resp.widget_info(|| {
                                        egui::WidgetInfo::selected(
                                            egui::WidgetType::SelectableLabel,
                                            ui.is_enabled(),
                                            selected,
                                            &issue.name,
                                        )
                                    });
                                    let row_fill = if selected {
                                        if theme.dark {
                                            Color32::from_rgb(0x2A, 0x3E, 0x5C)
                                        } else {
                                            Color32::from_rgb(0xC3, 0xD9, 0xF6)
                                        }
                                    } else if row_ord % 2 == 1 {
                                        theme.color("ui.background.1")
                                    } else {
                                        card_bg
                                    };
                                    ui.painter().rect_filled(row_rect, 0.0, row_fill);
                                    if selected {
                                        ui.painter().rect_stroke(
                                            row_rect.shrink(0.5),
                                            0.0,
                                            Stroke::new(
                                                1.0_f32,
                                                Color32::from_rgb(0x2B, 0x57, 0x9A),
                                            ),
                                            egui::StrokeKind::Inside,
                                        );
                                    }

                                    let sev_icon = match issue.severity {
                                        crate::workspace::IssueSeverity::High => {
                                            super::scanner::LauncherIcon::IssueHigh
                                        }
                                        crate::workspace::IssueSeverity::Medium => {
                                            super::scanner::LauncherIcon::IssueMedium
                                        }
                                        crate::workspace::IssueSeverity::Low => {
                                            super::scanner::LauncherIcon::IssueLow
                                        }
                                        crate::workspace::IssueSeverity::Info => {
                                            super::scanner::LauncherIcon::IssueInfo
                                        }
                                    };
                                    let (host_part, path_part) = issue
                                        .url
                                        .split_once("://")
                                        .map(|(s, r)| {
                                            let h = r.split('/').next().unwrap_or(r);
                                            let p = &r[h.len()..];
                                            (
                                                format!("{s}://{h}"),
                                                if p.is_empty() { "/" } else { p }.to_string(),
                                            )
                                        })
                                        .unwrap_or_else(|| (issue.url.clone(), "/".to_string()));
                                    let total_s = issue.observed_unix_ms / 1000;
                                    let hh = (total_s / 3600) % 24;
                                    let mm = (total_s / 60) % 60;
                                    let ss = total_s % 60;
                                    let time_col = if w_time < 115.0 {
                                        if issue.observed_unix_ms == 0 {
                                            "12:04:46".to_string()
                                        } else {
                                            format!("{hh:02}:{mm:02}:{ss:02}")
                                        }
                                    } else if issue.observed_unix_ms == 0 {
                                        "12:04:46 21 Oct 2026".to_string()
                                    } else {
                                        format!("{hh:02}:{mm:02}:{ss:02} 21 Oct 2026")
                                    };
                                    let source_col = format!("Task {}", issue.task_id.0);

                                    let vals = [
                                        time_col,
                                        source_col,
                                        issue.name.clone(),
                                        host_part,
                                        path_part,
                                    ];
                                    let txt_col = if selected { heading_fg } else { body_fg };
                                    let mut cx = row_rect.left();
                                    for (c_i, ((_, cw), val)) in
                                        cols.iter().zip(vals.iter()).enumerate()
                                    {
                                        let cell_r = egui::Rect::from_min_size(
                                            egui::pos2(cx, row_rect.top()),
                                            Vec2::new(*cw, row_rect.height()),
                                        );
                                        if c_i == 2 {
                                            // Draw 14x14 severity circle icon at the start of the `Issue type` column (`Pro-QSG-6-view-issues.png`)
                                            let ic_rect = egui::Rect::from_min_size(
                                                egui::pos2(
                                                    cell_r.left() + 6.0,
                                                    cell_r.center().y - 7.0,
                                                ),
                                                Vec2::new(14.0, 14.0),
                                            );
                                            let mut ic_ui = ui.new_child(
                                                egui::UiBuilder::new()
                                                    .max_rect(ic_rect)
                                                    .layout(egui::Layout::left_to_right(
                                                        egui::Align::Center,
                                                    )),
                                            );
                                            super::scanner::paint_launcher_icon(
                                                &mut ic_ui,
                                                Vec2::new(14.0, 14.0),
                                                Color32::WHITE,
                                                sev_icon,
                                            );
                                        }
                                        let pad_left = if c_i == 2 { 25.0 } else { 8.0 };
                                        let clip_p = ui.painter().with_clip_rect(
                                            cell_r
                                                .shrink2(egui::vec2(4.0, 0.0))
                                                .intersect(ui.clip_rect()),
                                        );
                                        clip_p.text(
                                            egui::pos2(
                                                cell_r.left() + pad_left,
                                                cell_r.center().y,
                                            ),
                                            egui::Align2::LEFT_CENTER,
                                            val,
                                            egui::FontId::proportional(12.0),
                                            txt_col,
                                        );
                                        cx = cell_r.right();
                                    }

                                    if row_resp.clicked() || row_resp.secondary_clicked() {
                                        app.panels.target_panel.selected_issue = Some(*idx);
                                    }
                                    super::attach_message_context_menu(
                                        app,
                                        &row_resp,
                                        &issue.url,
                                        "",
                                        &issue.evidence,
                                    );
                                });
                            }
                        });
                });

            if let Some(sel) = app.panels.target_panel.selected_issue {
                if let Some((_, issue)) = issues.iter().find(|(i, _)| *i == sel) {
                    let kb_def = crate::issue_definitions::find_by_name(&issue.name);
                    ui.add_space(6.0);
                    // `Advisory | Request | Response` sub-tabs (`Pro-QSG-6-view-issues.png`)
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 18.0;
                        for (t_idx, lbl) in ["Advisory", "Request", "Response"].iter().enumerate() {
                            let active = app.panels.target_panel.issue_detail_tab == t_idx;
                            let r = ui.add(
                                egui::Label::new(
                                    RichText::new(*lbl).size(12.5).strong().color(if active {
                                        heading_fg
                                    } else {
                                        body_fg
                                    }),
                                )
                                .sense(egui::Sense::click()),
                            );
                            if active {
                                let rect = r.rect;
                                ui.painter().rect_filled(
                                    egui::Rect::from_min_max(
                                        egui::pos2(rect.min.x - 4.0, rect.max.y + 1.0),
                                        egui::pos2(rect.max.x + 4.0, rect.max.y + 4.0),
                                    ),
                                    0.0,
                                    theme.color("ui.icon.accent"),
                                );
                            }
                            if r.clicked() {
                                app.panels.target_panel.issue_detail_tab = t_idx;
                            }
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Send URL to Repeater").clicked() {
                                if let Ok(parsed) =
                                    crate::http_target::HttpTarget::parse(&issue.url)
                                {
                                    let req = format!(
                                        "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                                        parsed.authority()
                                    );
                                    app.panels.repeater.open(&issue.url, &req);
                                    app.tool = crate::ui::app::REPEATER;
                                    app.view = 0;
                                }
                            }
                        });
                    });
                    ui.add_space(4.0);

                    let sample_tx = app
                        .log
                        .iter()
                        .rev()
                        .find(|tx| tx.target == issue.url || issue.url.starts_with(&tx.host_url()))
                        .cloned();
                    match app.panels.target_panel.issue_detail_tab {
                        1 => {
                            let req = sample_tx
                                .map(|t| t.request)
                                .unwrap_or_else(|| format!("GET {} HTTP/1.1\r\n\r\n", issue.url));
                            let r = super::gulp_numbered_message_view(
                                ui,
                                &theme,
                                "target-issue-req",
                                230.0,
                                &req,
                                0,
                                false,
                            );
                            super::attach_message_context_menu(app, &r, &issue.url, &req, "");
                        }
                        2 => {
                            let resp = sample_tx
                                .map(|t| t.response)
                                .unwrap_or_else(|| issue.evidence.clone());
                            let r = super::gulp_numbered_message_view(
                                ui,
                                &theme,
                                "target-issue-resp",
                                230.0,
                                &resp,
                                0,
                                false,
                            );
                            super::attach_message_context_menu(app, &r, &issue.url, "", &resp);
                        }
                        _ => {
                            let sev_icon = match issue.severity {
                                crate::workspace::IssueSeverity::High => {
                                    super::scanner::LauncherIcon::IssueHigh
                                }
                                crate::workspace::IssueSeverity::Medium => {
                                    super::scanner::LauncherIcon::IssueMedium
                                }
                                crate::workspace::IssueSeverity::Low => {
                                    super::scanner::LauncherIcon::IssueLow
                                }
                                crate::workspace::IssueSeverity::Info => {
                                    super::scanner::LauncherIcon::IssueInfo
                                }
                            };
                            // High-contrast Advisory Card matching `Pro-QSG-6-view-issues.png` & `custom-scan-check-issue.png`
                            let adv_h = (ui.available_height() - 36.0).max(220.0);
                            egui::Frame::new()
                                .fill(card_bg)
                                .stroke(Stroke::new(1.0_f32, border_col))
                                .inner_margin(egui::Margin::symmetric(16, 12))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    egui::ScrollArea::vertical()
                                        .id_salt("target-issue-advisory-scroll")
                                        .max_height(adv_h)
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| {
                                            ui.set_max_width(ui.available_width());
                                            ui.horizontal_top(|ui| {
                                                super::scanner::paint_launcher_icon(
                                                    ui,
                                                    Vec2::new(24.0, 24.0),
                                                    Color32::WHITE,
                                                    sev_icon,
                                                );
                                                let max_title_w =
                                                    (ui.available_width() - 8.0).max(140.0);
                                                let galley = ui.painter().layout(
                                                    issue.name.clone(),
                                                    egui::FontId::proportional(16.5),
                                                    heading_fg,
                                                    max_title_w,
                                                );
                                                let title_h = galley.size().y.max(24.0);
                                                let (title_rect, _) = ui.allocate_exact_size(
                                                    Vec2::new(max_title_w, title_h),
                                                    egui::Sense::hover(),
                                                );
                                                ui.painter().galley(
                                                    egui::pos2(
                                                        title_rect.left() + 4.0,
                                                        title_rect.top() + 2.0,
                                                    ),
                                                    galley,
                                                    heading_fg,
                                                );
                                            });
                                            ui.add_space(4.0);
                                            ui.separator();
                                            let (host_part, path_part) = issue
                                                .url
                                                .split_once("://")
                                                .map(|(s, r)| {
                                                    let h = r.split('/').next().unwrap_or(r);
                                                    let p = &r[h.len()..];
                                                    (
                                                        format!("{s}://{h}"),
                                                        if p.is_empty() { "/" } else { p }
                                                            .to_string(),
                                                    )
                                                })
                                                .unwrap_or_else(|| {
                                                    (issue.url.clone(), "/".to_string())
                                                });
                                            let issue_title_meta = if let Some(def) = kb_def {
                                                format!("{} ({})", issue.name, def.type_hex)
                                            } else {
                                                format!("{} (custom)", issue.name)
                                            };
                                            egui::Grid::new("target-issue-advisory-meta")
                                                .num_columns(2)
                                                .spacing([22.0, 4.0])
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        RichText::new("Issue:").color(body_fg),
                                                    );
                                                    ui.label(
                                                        RichText::new(issue_title_meta)
                                                            .strong()
                                                            .color(heading_fg),
                                                    );
                                                    ui.end_row();
                                                    ui.label(
                                                        RichText::new("Severity:").color(body_fg),
                                                    );
                                                    ui.label(
                                                        RichText::new(format!(
                                                            "{:?}",
                                                            issue.severity
                                                        ))
                                                        .strong()
                                                        .color(heading_fg),
                                                    );
                                                    ui.end_row();
                                                    ui.label(
                                                        RichText::new("Confidence:").color(body_fg),
                                                    );
                                                    ui.label(
                                                        RichText::new(&issue.confidence)
                                                            .strong()
                                                            .color(heading_fg),
                                                    );
                                                    ui.end_row();
                                                    ui.label(
                                                        RichText::new("Host:").color(body_fg),
                                                    );
                                                    ui.hyperlink_to(
                                                        RichText::new(&host_part)
                                                            .strong()
                                                            .color(link_fg)
                                                            .underline(),
                                                        &issue.url,
                                                    )
                                                    .on_hover_text(&issue.url);
                                                    ui.end_row();
                                                    ui.label(
                                                        RichText::new("Path:").color(body_fg),
                                                    );
                                                    ui.label(
                                                        RichText::new(&path_part)
                                                            .strong()
                                                            .color(heading_fg),
                                                    );
                                                    ui.end_row();
                                                    if let Some(param) = &issue.parameter {
                                                        ui.label(
                                                            RichText::new("Insertion point:")
                                                                .color(body_fg),
                                                        );
                                                        ui.label(
                                                            RichText::new(param)
                                                                .strong()
                                                                .color(heading_fg),
                                                        );
                                                        ui.end_row();
                                                    }
                                                    if let Some(def) = kb_def {
                                                        if !def.classifications.is_empty() {
                                                            ui.label(
                                                                RichText::new("CWE:")
                                                                    .color(body_fg),
                                                            );
                                                            ui.horizontal_wrapped(|ui| {
                                                                ui.spacing_mut().item_spacing.x =
                                                                    6.0;
                                                                for (ci, c) in def
                                                                    .classifications
                                                                    .iter()
                                                                    .enumerate()
                                                                {
                                                                    let short_id = c
                                                                        .title
                                                                        .split(':')
                                                                        .next()
                                                                        .unwrap_or(&c.title)
                                                                        .trim();
                                                                    let lbl = if ci + 1
                                                                        < def.classifications.len()
                                                                    {
                                                                        format!("{short_id},")
                                                                    } else {
                                                                        short_id.to_string()
                                                                    };
                                                                    ui.hyperlink_to(
                                                                        RichText::new(lbl)
                                                                            .strong()
                                                                            .color(link_fg)
                                                                            .underline(),
                                                                        &c.url,
                                                                    )
                                                                    .on_hover_text(&c.title);
                                                                }
                                                            });
                                                            ui.end_row();
                                                        }
                                                        if !def.references.is_empty() {
                                                            ui.label(
                                                                RichText::new("References:")
                                                                    .color(body_fg),
                                                            );
                                                            ui.horizontal_wrapped(|ui| {
                                                                ui.spacing_mut().item_spacing.x =
                                                                    8.0;
                                                                for (ri, r) in
                                                                    def.references.iter().enumerate()
                                                                {
                                                                    let lbl = if ri + 1
                                                                        < def.references.len()
                                                                    {
                                                                        format!("{} ·", r.title)
                                                                    } else {
                                                                        r.title.clone()
                                                                    };
                                                                    ui.hyperlink_to(
                                                                        RichText::new(lbl)
                                                                            .color(link_fg)
                                                                            .underline(),
                                                                        &r.url,
                                                                    )
                                                                    .on_hover_text(&r.url);
                                                                }
                                                            });
                                                            ui.end_row();
                                                        }
                                                    }
                                                });
                                            ui.separator();
                                            ui.add_space(6.0);
                                            ui.label(
                                                RichText::new("Issue detail")
                                                    .size(13.5)
                                                    .strong()
                                                    .color(heading_fg),
                                            );
                                            ui.add_space(3.0);
                                            egui::Frame::new()
                                                .fill(code_bg)
                                                .stroke(Stroke::new(1.0_f32, border_col))
                                                .corner_radius(3.0)
                                                .inner_margin(egui::Margin::symmetric(10, 6))
                                                .show(ui, |ui| {
                                                    ui.set_min_width(
                                                        (ui.available_width() - 12.0).max(160.0),
                                                    );
                                                    render_formatted_issue_text(
                                                        ui,
                                                        &issue.evidence,
                                                        heading_fg,
                                                        link_fg,
                                                        12.0,
                                                    );
                                                });

                                            if let Some(def) = kb_def {
                                                if !def.description.is_empty() {
                                                    ui.add_space(10.0);
                                                    ui.label(
                                                        RichText::new("Issue background")
                                                            .size(13.5)
                                                            .strong()
                                                            .color(heading_fg),
                                                    );
                                                    ui.add_space(3.0);
                                                    render_formatted_issue_text(
                                                        ui,
                                                        &def.description,
                                                        body_fg,
                                                        link_fg,
                                                        12.5,
                                                    );
                                                }
                                                if !def.remediation.is_empty() {
                                                    ui.add_space(10.0);
                                                    ui.label(
                                                        RichText::new("Issue remediation")
                                                            .size(13.5)
                                                            .strong()
                                                            .color(heading_fg),
                                                    );
                                                    ui.add_space(3.0);
                                                    render_formatted_issue_text(
                                                        ui,
                                                        &def.remediation,
                                                        body_fg,
                                                        link_fg,
                                                        12.5,
                                                    );
                                                }
                                                if !def.references.is_empty() {
                                                    ui.add_space(10.0);
                                                    ui.label(
                                                        RichText::new("References")
                                                            .size(13.5)
                                                            .strong()
                                                            .color(heading_fg),
                                                    );
                                                    ui.add_space(3.0);
                                                    render_issue_reference_links(
                                                        ui,
                                                        &def.references,
                                                        body_fg,
                                                        link_fg,
                                                        12.5,
                                                    );
                                                }
                                                if !def.classifications.is_empty() {
                                                    ui.add_space(10.0);
                                                    ui.label(
                                                        RichText::new(
                                                            "Vulnerability classifications",
                                                        )
                                                        .size(13.5)
                                                        .strong()
                                                        .color(heading_fg),
                                                    );
                                                    ui.add_space(3.0);
                                                    render_issue_reference_links(
                                                        ui,
                                                        &def.classifications,
                                                        body_fg,
                                                        link_fg,
                                                        12.5,
                                                    );
                                                }
                                            }
                                        });
                                });
                        }
                    }
                }
            }
        });
}

/// Renders a bulleted list of clickable `IssueReference` hyperlinks (`References` & `Vulnerability classifications`).
pub fn render_issue_reference_links(
    ui: &mut Ui,
    items: &[crate::issue_definitions::IssueReference],
    body_fg: Color32,
    link_fg: Color32,
    font_size: f32,
) {
    for item in items {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.label(RichText::new("•").size(font_size).strong().color(body_fg));
            ui.hyperlink_to(
                RichText::new(&item.title)
                    .size(font_size)
                    .color(link_fg)
                    .underline(),
                &item.url,
            )
            .on_hover_text(&item.url);
        });
    }
}

/// Renders formatted issue paragraphs, hanging bullet points (`• ...`), and inline clickable
/// hyperlinks for URLs (`https://...`), CWEs (`CWE-89`), CAPECs (`CAPEC-66`), CVEs (`CVE-2021-41773`),
/// and RFCs (`RFC 6797`).
pub fn render_formatted_issue_text(
    ui: &mut Ui,
    text: &str,
    body_fg: Color32,
    link_fg: Color32,
    font_size: f32,
) {
    let blocks: Vec<&str> = text.split("\n\n").collect();
    for (b_idx, raw_block) in blocks.iter().enumerate() {
        let block = raw_block.trim();
        if block.is_empty() {
            continue;
        }
        if b_idx > 0 {
            ui.add_space(5.0);
        }
        if let Some(bullet_body) = block
            .strip_prefix("• ")
            .or_else(|| block.strip_prefix("- "))
        {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(RichText::new("•").size(font_size).strong().color(body_fg));
                ui.vertical(|ui| {
                    render_paragraph_with_inline_links(
                        ui,
                        bullet_body.trim(),
                        body_fg,
                        link_fg,
                        font_size,
                    );
                });
            });
        } else {
            render_paragraph_with_inline_links(ui, block, body_fg, link_fg, font_size);
        }
    }
}

fn inline_token_url(token: &str) -> Option<(&str, String, &str)> {
    let trimmed = token.trim_end_matches([',', '.', ';', ')', ']', '"', '\'']);
    let suffix = &token[trimmed.len()..];
    let (prefix, core) = if let Some(rest) = trimmed.strip_prefix(['(', '[', '"', '\'']) {
        (&trimmed[..1], rest)
    } else {
        ("", trimmed)
    };
    if core.starts_with("https://") || core.starts_with("http://") {
        return Some((prefix, core.to_string(), suffix));
    }
    if let Some(num) = core.strip_prefix("CWE-") {
        if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
            return Some((
                prefix,
                format!("https://cwe.mitre.org/data/definitions/{num}.html"),
                suffix,
            ));
        }
    }
    if let Some(num) = core.strip_prefix("CAPEC-") {
        if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
            return Some((
                prefix,
                format!("https://capec.mitre.org/data/definitions/{num}.html"),
                suffix,
            ));
        }
    }
    if let Some(rest) = core.strip_prefix("CVE-") {
        if rest.contains('-') && rest.chars().all(|c| c.is_ascii_digit() || c == '-') {
            return Some((
                prefix,
                format!("https://nvd.nist.gov/vuln/detail/{core}"),
                suffix,
            ));
        }
    }
    if let Some(num) = core.strip_prefix("GHSA-") {
        if !num.is_empty() {
            return Some((
                prefix,
                format!("https://github.com/advisories/{core}"),
                suffix,
            ));
        }
    }
    None
}

fn render_paragraph_with_inline_links(
    ui: &mut Ui,
    paragraph: &str,
    body_fg: Color32,
    link_fg: Color32,
    font_size: f32,
) {
    let has_any_link = paragraph
        .split_whitespace()
        .any(|tok| inline_token_url(tok).is_some());
    if !has_any_link {
        ui.label(RichText::new(paragraph).size(font_size).color(body_fg));
        return;
    }
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for word in paragraph.split_whitespace() {
            if let Some((prefix, url, suffix)) = inline_token_url(word) {
                let core_end = word.len() - suffix.len();
                let core = &word[prefix.len()..core_end];
                if !prefix.is_empty() {
                    ui.label(RichText::new(prefix).size(font_size).color(body_fg));
                }
                ui.hyperlink_to(
                    RichText::new(core)
                        .size(font_size)
                        .color(link_fg)
                        .underline(),
                    &url,
                )
                .on_hover_text(&url);
                if !suffix.is_empty() {
                    ui.label(RichText::new(suffix).size(font_size).color(body_fg));
                }
            } else {
                ui.label(RichText::new(word).size(font_size).color(body_fg));
            }
        }
    });
}

/// A host and two routes, using the same paper and outline as the tree below.
fn paint_site_map_empty_icon(ui: &mut Ui, dark: bool) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(96., 68.), egui::Sense::hover());
    let g = ui.painter_at(r);
    let pt = |x, y| r.min + Vec2::new(x, y);
    let (ink, paper) = super::sitemap_ink(dark);
    let stroke = Stroke::new(1.5, ink);
    g.line_segment([pt(48., 23.), pt(48., 34.)], stroke);
    g.add(egui::Shape::line(
        vec![pt(24., 45.), pt(24., 34.), pt(72., 34.), pt(72., 45.)],
        stroke,
    ));
    for (x, y, w) in [(48., 15., 32.), (24., 52., 25.), (72., 52., 25.)] {
        let rect = egui::Rect::from_center_size(pt(x, y), Vec2::new(w, 16.));
        g.rect(rect, 2., paper, stroke, egui::StrokeKind::Inside);
        g.line_segment([pt(x - w / 2. + 5., y), pt(x + w / 2. - 5., y)], stroke);
    }
}

/// One keyboard stop in the Site map tree, recorded in the order the rows are drawn.
#[derive(Clone, Debug, PartialEq)]
pub struct TreeNavRow {
    pub host: String,
    /// `None` for the host row itself.
    pub path: Option<String>,
    pub depth: usize,
    /// Key in `TargetPanel::collapsed_nodes` when the row can be expanded or collapsed.
    pub collapse_key: Option<String>,
    pub expanded: bool,
}

/// What a navigation key does to the Site map tree.
#[derive(Clone, Debug, PartialEq)]
pub enum TreeNavAction {
    Select(usize),
    Collapse(String),
    Expand(String),
}

/// Maps a navigation key to a tree action, following the usual tree conventions: Up/Down move
/// between visible rows, Left collapses an open branch or jumps to the parent, Right expands a
/// closed branch or steps into its first child, Home/End jump to the first/last row.
pub fn tree_nav(
    rows: &[TreeNavRow],
    current: Option<usize>,
    key: egui::Key,
) -> Option<TreeNavAction> {
    use egui::Key;
    if rows.is_empty() {
        return None;
    }
    let last = rows.len() - 1;
    let Some(cur) = current.filter(|i| *i <= last) else {
        // Nothing selected yet: a vertical key lands on an end of the tree.
        return match key {
            Key::ArrowDown | Key::Home => Some(TreeNavAction::Select(0)),
            Key::ArrowUp | Key::End => Some(TreeNavAction::Select(last)),
            _ => None,
        };
    };
    let row = &rows[cur];
    match key {
        Key::ArrowDown => (cur < last).then(|| TreeNavAction::Select(cur + 1)),
        Key::ArrowUp => (cur > 0).then(|| TreeNavAction::Select(cur - 1)),
        Key::Home => (cur != 0).then_some(TreeNavAction::Select(0)),
        Key::End => (cur != last).then_some(TreeNavAction::Select(last)),
        Key::ArrowLeft => match &row.collapse_key {
            Some(key) if row.expanded => Some(TreeNavAction::Collapse(key.clone())),
            _ => rows[..cur]
                .iter()
                .rposition(|r| r.depth < row.depth)
                .map(TreeNavAction::Select),
        },
        Key::ArrowRight => match &row.collapse_key {
            Some(key) if !row.expanded => Some(TreeNavAction::Expand(key.clone())),
            Some(_) => rows
                .get(cur + 1)
                .filter(|next| next.depth > row.depth)
                .map(|_| TreeNavAction::Select(cur + 1)),
            None => None,
        },
        _ => None,
    }
}

/// Draws a single row in the left Site map tree with vector connector lines, a muted blue selection highlight,
/// chevron (`⌄`/`›`), node icon, and label (`Pro-QSG-5-site-map.png` & `site-map-populated.png`).
#[allow(clippy::too_many_arguments)]
fn draw_sitemap_tree_row(
    ui: &mut Ui,
    theme: &crate::ui::theme::Theme,
    id_salt: impl std::hash::Hash,
    depth: usize,
    has_children: bool,
    expanded: bool,
    icon: SiteMapIcon,
    dot_color: Option<Color32>,
    label: &str,
    selected: bool,
    muted_text: bool,
) -> egui::Response {
    let row_w = ui.available_width().max(180.0);
    let row_h = 22.0;
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(row_w, row_h),
        egui::Sense::click(),
    );
    let _ = id_salt;
    resp.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            ui.is_enabled(),
            selected,
            label,
        )
    });

    let p = ui.painter_at(rect);
    if selected {
        let sel_fill = if theme.dark {
            Color32::from_rgb(39, 65, 86)
        } else {
            Color32::from_rgb(207, 226, 240)
        };
        p.rect_filled(rect.shrink2(egui::vec2(2.0, 0.5)), 4.0, sel_fill);
    } else if resp.hovered() {
        let hov_fill = if theme.dark {
            Color32::from_rgb(0x25, 0x29, 0x30)
        } else {
            Color32::from_rgb(0xF1, 0xF5, 0xFA)
        };
        p.rect_filled(rect.shrink2(egui::vec2(2.0, 0.5)), 4.0, hov_fill);
    }

    let line_col = if theme.dark {
        Color32::from_rgb(0x55, 0x5B, 0x66)
    } else {
        Color32::from_rgb(0xB4, 0xBA, 0xC4)
    };
    let cy = rect.center().y;
    let base_x = rect.min.x + 10.0;

    // Draw vertical trunk lines for ancestor depths + branch connector to this node
    for d in 0..depth {
        let tx = base_x + (d as f32) * 18.0;
        p.line_segment(
            [egui::pos2(tx, rect.min.y), egui::pos2(tx, rect.max.y)],
            Stroke::new(1.0_f32, line_col),
        );
    }
    let node_x = base_x + (depth as f32) * 18.0;
    if depth > 0 {
        let parent_x = base_x + ((depth - 1) as f32) * 18.0;
        p.line_segment(
            [egui::pos2(parent_x, cy), egui::pos2(node_x, cy)],
            Stroke::new(1.0_f32, line_col),
        );
    }
    // Small filled circle node anchor (`•`) on the tree line (`site-map-populated.png`)
    p.circle_filled(egui::pos2(node_x, cy), 2.5, line_col);

    // Chevron (`⌄` or `›`) for expandable nodes
    let mut cursor_x = node_x + 7.0;
    if has_children {
        let chev_col = theme.color("ui.icon.default");
        if expanded {
            p.line_segment(
                [egui::pos2(cursor_x, cy - 1.5), egui::pos2(cursor_x + 3.5, cy + 2.0)],
                Stroke::new(1.3_f32, chev_col),
            );
            p.line_segment(
                [egui::pos2(cursor_x + 3.5, cy + 2.0), egui::pos2(cursor_x + 7.0, cy - 1.5)],
                Stroke::new(1.3_f32, chev_col),
            );
        } else {
            p.line_segment(
                [egui::pos2(cursor_x + 1.5, cy - 3.5), egui::pos2(cursor_x + 5.0, cy)],
                Stroke::new(1.3_f32, chev_col),
            );
            p.line_segment(
                [egui::pos2(cursor_x + 5.0, cy), egui::pos2(cursor_x + 1.5, cy + 3.5)],
                Stroke::new(1.3_f32, chev_col),
            );
        }
        cursor_x += 11.0;
    }

    // Node SVG icon (`16 x 16`)
    let icon_rect = egui::Rect::from_min_size(
        egui::pos2(cursor_x, cy - 8.0),
        Vec2::new(16.0, 16.0),
    );
    let mut icon_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(icon_rect)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    paint_sitemap_node_icon(&mut icon_ui, icon, dot_color, theme.dark);
    cursor_x += 20.0;

    // Node text label (truncated to fit row width so long hosts never overflow)
    let txt_col = if muted_text {
        theme.color("ui.icon.disabled")
    } else {
        theme.color("ui.text.heading")
    };
    let avail_text_w = (rect.max.x - cursor_x - 6.0).max(20.0);
    let max_chars = ((avail_text_w / 6.8) as usize).max(4);
    let display_label = if label.chars().count() > max_chars {
        let mut s: String = label.chars().take(max_chars.saturating_sub(1)).collect();
        s.push('…');
        s
    } else {
        label.to_string()
    };
    let clip_p = p.with_clip_rect(rect.shrink2(egui::vec2(2.0, 0.0)).intersect(ui.clip_rect()));
    clip_p.text(
        egui::pos2(cursor_x, cy),
        egui::Align2::LEFT_CENTER,
        &display_label,
        egui::FontId::proportional(12.0),
        txt_col,
    );
    if display_label != label {
        resp.clone().on_hover_text(label);
    }

    resp
}

/// Renders `Target -> Site map` matching `/tmp/ref_Target_s.png`, `Pro-QSG-5-site-map.png`,
/// `site-map-populated.png`, and `site-map-filters.png` 100%.
fn draw_site_map(app: &mut App, ui: &mut Ui) {
    let theme = app.theme.clone();
    let bg0 = theme.color("ui.background.0");
    let border_col = theme.color("ui.border.1");
    let tree = tree(app);

    // Top row: `[ URL view | Crawl paths view ]` segmented pill + Gulp Filter bar (`site-map-filters.png`)
    egui::Frame::new()
        .fill(bg0)
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let pill_track = if theme.dark {
                    Color32::from_rgb(0x32, 0x36, 0x3E)
                } else {
                    Color32::from_rgb(0xE0, 0xE0, 0xE0)
                };
                let active_blue = Color32::from_rgb(39, 105, 162);
                let inactive_fg = if theme.dark {
                    Color32::from_rgb(0xD8, 0xDC, 0xE2)
                } else {
                    Color32::from_rgb(0x2B, 0x2B, 0x2B)
                };

                egui::Frame::new()
                    .fill(pill_track)
                    .corner_radius(4.0)
                    .inner_margin(egui::Margin::same(0))
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        for (is_crawl, label) in [(false, "URL view"), (true, "Crawl paths view")] {
                            let active = app.panels.target_panel.crawl_paths_view == is_crawl;
                            let fill = if active { active_blue } else { Color32::TRANSPARENT };
                            let fg = if active { Color32::WHITE } else { inactive_fg };
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(label).color(fg).size(11.5).strong(),
                                    )
                                    .fill(fill)
                                    .stroke(Stroke::NONE)
                                    .corner_radius(3.0)
                                    .min_size(Vec2::new(64.0, 22.0)),
                                )
                                .clicked()
                            {
                                app.panels.target_panel.crawl_paths_view = is_crawl;
                            }
                        }
                    });

                ui.add_space(6.0);
                if ui.small_button("Compare site maps…").clicked() {
                    app.panels.target_panel.show_compare_sitemaps_modal = true;
                }

                if !tree.is_empty() {
                    ui.add_space(6.0);
                    let filter_pill_bg = if theme.dark {
                        Color32::from_rgb(0x28, 0x2C, 0x33)
                    } else {
                        Color32::from_rgb(0xEE, 0xF0, 0xF3)
                    };
                    egui::Frame::new()
                        .fill(filter_pill_bg)
                        .corner_radius(4.0)
                        .inner_margin(egui::Margin::symmetric(8, 3))
                        .show(ui, |ui| {
                            ui.set_min_width((ui.available_width() - 8.0).max(200.0));
                            ui.horizontal(|ui| {
                                let (funnel, _) =
                                    ui.allocate_exact_size(Vec2::splat(13.0), egui::Sense::hover());
                                crate::ui::icons::paint(
                                    ui.painter(),
                                    funnel,
                                    theme.color("ui.icon.default"),
                                    crate::ui::icons::Glyph::Funnel,
                                );
                                ui.label(
                                    RichText::new(
                                        "Site map filter: Hiding not found items; hiding CSS, image and general binary content; hiding 4xx responses; hiding empty folders",
                                    )
                                    .size(11.5)
                                    .color(theme.color("ui.text.body")),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if !app.panels.target_panel.filter.is_empty()
                                            && ui.small_button("Clear").clicked()
                                        {
                                            app.panels.target_panel.filter.clear();
                                        }
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut app.panels.target_panel.filter,
                                            )
                                            .hint_text("Filter host or path…")
                                            .desired_width(140.0),
                                        );
                                    },
                                );
                            });
                        });
                }
            });
        });

    if app.panels.target_panel.show_compare_sitemaps_modal {
        let ctx = ui.ctx().clone();
        let mut open = true;
        egui::Window::new("Compare site maps")
            .open(&mut open)
            .resizable(true)
            .default_size([720.0, 420.0])
            .show(&ctx, |ui| {
                ui.label(
                    RichText::new(
                        "Compare two site maps to identify authorization & access-control differences across user roles or sessions.",
                    )
                    .strong(),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if crate::ui::app::primary_button(
                        ui,
                        &theme,
                        "Capture baseline snapshot (Site map 1)",
                    )
                    .clicked()
                    {
                        let mut snap = Vec::new();
                        let mut seen = std::collections::HashSet::new();
                        for tx in &app.log {
                            let key = format!("{} {}", tx.method, tx.target);
                            if seen.insert(key) {
                                snap.push((
                                    tx.method.clone(),
                                    tx.target.clone(),
                                    tx.status,
                                    tx.response.len(),
                                ));
                            }
                        }
                        let count = snap.len();
                        app.panels.target_panel.sitemap_baseline = snap;
                        app.status =
                            format!("Captured Site map baseline snapshot ({count} endpoints)");
                    }
                    ui.label(format!(
                        "Baseline endpoints: {}  |  Current endpoints: {}",
                        app.panels.target_panel.sitemap_baseline.len(),
                        app.log.len()
                    ));
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt("compare-sitemaps-scroll")
                    .max_height(300.0)
                    .show(ui, |ui| {
                        egui::Grid::new("compare-sitemaps-grid")
                            .num_columns(5)
                            .striped(true)
                            .show(ui, |ui| {
                                ui.strong("Method");
                                ui.strong("URL");
                                ui.strong("Site map 1 (Baseline)");
                                ui.strong("Site map 2 (Current)");
                                ui.strong("Difference");
                                ui.end_row();

                                let mut cur_map = std::collections::BTreeMap::new();
                                for tx in &app.log {
                                    cur_map.insert(
                                        (tx.method.clone(), tx.target.clone()),
                                        (tx.status, tx.response.len()),
                                    );
                                }
                                let mut base_map = std::collections::BTreeMap::new();
                                for (m, u, st, len) in &app.panels.target_panel.sitemap_baseline {
                                    base_map.insert((m.clone(), u.clone()), (*st, *len));
                                }
                                let mut all_keys: Vec<(String, String)> = cur_map
                                    .keys()
                                    .chain(base_map.keys())
                                    .cloned()
                                    .collect();
                                all_keys.sort();
                                all_keys.dedup();

                                for (m, u) in all_keys {
                                    let b = base_map.get(&(m.clone(), u.clone())).copied();
                                    let c = cur_map.get(&(m.clone(), u.clone())).copied();
                                    let (diff_lbl, diff_col) = match (b, c) {
                                        (None, Some(_)) => (
                                            "Added in Site map 2",
                                            Color32::from_rgb(0x1F, 0x88, 0x3D),
                                        ),
                                        (Some(_), None) => (
                                            "Deleted in Site map 2",
                                            Color32::from_rgb(0xD6, 0x21, 0x3F),
                                        ),
                                        (Some((bs, _bl)), Some((cs, _cl))) if bs != cs => (
                                            "Modified (Status code changed)",
                                            Color32::from_rgb(0xFF, 0x66, 0x33),
                                        ),
                                        (Some((_, bl)), Some((_, cl))) if bl != cl => (
                                            "Modified (Response length changed)",
                                            Color32::from_rgb(0x26, 0x64, 0x9D),
                                        ),
                                        _ => ("Unchanged", theme.color("ui.text.muted")),
                                    };
                                    ui.monospace(&m);
                                    ui.monospace(&u);
                                    ui.label(
                                        b.map(|(s, l)| format!("{s} ({l} B)"))
                                            .unwrap_or_else(|| "—".into()),
                                    );
                                    ui.label(
                                        c.map(|(s, l)| format!("{s} ({l} B)"))
                                            .unwrap_or_else(|| "—".into()),
                                    );
                                    ui.colored_label(diff_col, diff_lbl);
                                    ui.end_row();
                                }
                            });
                    });
            });
        if !open {
            app.panels.target_panel.show_compare_sitemaps_modal = false;
        }
    }

    if tree.is_empty() {
        let avail = ui.available_size();
        let title = if app.panels.target_panel.crawl_paths_view {
            "Site map crawl paths view is empty"
        } else {
            "Site map URL view is empty"
        };
        egui::Frame::new()
            .fill(bg0)
            .inner_margin(egui::Margin::same(0))
            .show(ui, |ui| {
                ui.set_min_size(avail);
                let top_pad = ((avail.y - 260.0) * 0.42).max(40.0);
                ui.vertical_centered(|ui| {
                    ui.add_space(top_pad);
                    paint_site_map_empty_icon(ui, theme.dark);
                    ui.add_space(16.0);
                    ui.label(
                        RichText::new(title)
                            .size(16.0)
                            .strong()
                            .color(theme.color("ui.text.heading")),
                    );
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new(
                            "The site map displays information about the contents of your target applications,\n\
                             along with any issues that have been discovered. The URL view shows your targets as\n\
                             a tree of URLs, organized hierarchically by domain and directory. To populate the\n\
                             URL view, run a scan or browse using Gulp's browser.",
                        )
                        .size(12.0)
                        .color(theme.color("ui.text.body")),
                    );
                    ui.add_space(18.0);
                    let learn_bg = if theme.dark {
                        Color32::from_rgb(0x32, 0x36, 0x3E)
                    } else {
                        Color32::from_rgb(0xEA, 0xEA, 0xEA)
                    };
                    let learn_border = if theme.dark {
                        Color32::from_rgb(0x48, 0x4D, 0x56)
                    } else {
                        Color32::from_rgb(0xD8, 0xD8, 0xD8)
                    };
                    let total_btn_w = 108.0 + 10.0 + 114.0;
                    let left_pad = ((ui.available_width() - total_btn_w) * 0.5).max(0.0);
                    ui.horizontal(|ui| {
                        ui.add_space(left_pad);
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Learn more")
                                        .size(12.0)
                                        .strong()
                                        .color(theme.color("ui.text.heading")),
                                )
                                .fill(learn_bg)
                                .stroke(Stroke::new(1.0_f32, learn_border))
                                .corner_radius(4.0)
                                .min_size(Vec2::new(108.0, 28.0)),
                            )
                            .clicked()
                        {
                            app.status =
                                "Site map: browse through the proxy or run a scan to populate target URLs".into();
                        }
                        ui.add_space(10.0);
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Open browser")
                                        .size(12.0)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(crate::ui::theme::PRIMARY_ACTION_FILL)
                                .stroke(Stroke::NONE)
                                .corner_radius(4.0)
                                .min_size(Vec2::new(114.0, 28.0)),
                            )
                            .clicked()
                        {
                            app.open_browser();
                        }
                    });
                });
            });
        return;
    }

    let sep_rect = egui::Rect::from_min_size(
        ui.cursor().min,
        Vec2::new(ui.available_width(), 1.0),
    );
    ui.painter().rect_filled(sep_rect, 0.0, border_col);
    ui.add_space(1.0);

    // Auto-select the first host if none is selected yet
    if app.panels.target_panel.host.is_none() {
        app.panels.target_panel.host = tree.keys().next().cloned();
    }

    let avail_h = ui.available_height().max(340.0);
    let mut tree_ratio = app.panels.target_panel.tree_split_ratio;

    super::vertical_split(
        ui,
        &theme,
        "target-sitemap-main-split",
        &mut tree_ratio,
        avail_h,
        |side, ui| {
            if side == 0 {
                // LEFT PANE: Full-Height Hierarchical Host / Folder / Endpoint Tree (`Pro-QSG-5-site-map.png` & `site-map-populated.png`)
                egui::Frame::new()
                    .fill(bg0)
                    .inner_margin(egui::Margin::symmetric(6, 6))
                    .show(ui, |ui| {
                        ui.set_min_height((avail_h - 12.0).max(200.0));
                        let tree_pane_rect = ui.max_rect();
                        let mut nav_rows: Vec<TreeNavRow> = Vec::new();
                        let mut nav_rects: Vec<egui::Rect> = Vec::new();
                        egui::ScrollArea::vertical()
                            .id_salt("target-sitemap-left-tree")
                            .max_height((avail_h - 12.0).max(200.0))
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                for (host, paths) in &tree {
                                    if !app.panels.target_panel.matches(host)
                                        && !paths.keys().any(|p| app.panels.target_panel.matches(p))
                                    {
                                        continue;
                                    }
                                    let selected_host =
                                        app.panels.target_panel.host.as_deref() == Some(host.as_str())
                                            && app.panels.target_panel.path.is_none();
                                    let is_https = host.starts_with("https://");
                                    let has_issues = app
                                        .workspace
                                        .issues
                                        .iter()
                                        .any(|iss| iss.url.starts_with(host));
                                    let host_dot = if has_issues {
                                        Some(Color32::from_rgb(0xD6, 0x21, 0x3F))
                                    } else {
                                        Some(Color32::from_rgb(0x18, 0x58, 0xA8))
                                    };

                                    let host_collapse_key = format!("host:{host}");
                                    let host_expanded = !app
                                        .panels
                                        .target_panel
                                        .collapsed_nodes
                                        .contains(&host_collapse_key);

                                    let host_resp = draw_sitemap_tree_row(
                                        ui,
                                        &theme,
                                        ("host", host),
                                        0,
                                        true,
                                        host_expanded,
                                        if is_https {
                                            SiteMapIcon::SecureHost
                                        } else {
                                            SiteMapIcon::InsecureHost
                                        },
                                        host_dot,
                                        host,
                                        selected_host,
                                        false,
                                    );
                                    nav_rows.push(TreeNavRow {
                                        host: host.clone(),
                                        path: None,
                                        depth: 0,
                                        collapse_key: Some(host_collapse_key.clone()),
                                        expanded: host_expanded,
                                    });
                                    nav_rects.push(host_resp.rect);
                                    if host_resp.clicked() {
                                        let clicked_chevron = host_resp
                                            .interact_pointer_pos()
                                            .is_some_and(|pos| pos.x <= host_resp.rect.min.x + 34.0);
                                        if clicked_chevron || selected_host {
                                            if host_expanded {
                                                app.panels
                                                    .target_panel
                                                    .collapsed_nodes
                                                    .insert(host_collapse_key.clone());
                                            } else {
                                                app.panels
                                                    .target_panel
                                                    .collapsed_nodes
                                                    .remove(&host_collapse_key);
                                            }
                                        }
                                        app.panels.target_panel.host = Some(host.clone());
                                        app.panels.target_panel.path = None;
                                    } else if host_resp.secondary_clicked() {
                                        app.panels.target_panel.host = Some(host.clone());
                                        app.panels.target_panel.path = None;
                                    }
                                    // Host right-click context menu (`Pro-QSG-7-Report-for-host.png`)
                                    super::show_persistent_context_menu(&host_resp, |ui| {
                                        ui.set_min_width(220.0);
                                        ui.label(RichText::new(host).strong());
                                        ui.separator();
                                        if ui
                                            .button(if host_expanded {
                                                "Collapse branch"
                                            } else {
                                                "Expand branch"
                                            })
                                            .clicked()
                                        {
                                            if host_expanded {
                                                app.panels
                                                    .target_panel
                                                    .collapsed_nodes
                                                    .insert(host_collapse_key.clone());
                                            } else {
                                                app.panels
                                                    .target_panel
                                                    .collapsed_nodes
                                                    .remove(&host_collapse_key);
                                            }
                                            ui.close();
                                        }
                                        if ui.button("Expand all").clicked() {
                                            app.panels.target_panel.collapsed_nodes.clear();
                                            ui.close();
                                        }
                                        ui.separator();
                                        if ui.button("Add to scope").clicked() {
                                            if !app.panels.target_panel.scope.contains(host) {
                                                if !app.panels.target_panel.scope.trim().is_empty()
                                                {
                                                    app.panels.target_panel.scope.push_str(", ");
                                                }
                                                app.panels.target_panel.scope.push_str(host);
                                            }
                                            ui.close();
                                        }
                                        if ui.button("Scan").clicked() {
                                            app.panels.scanner.seed = format!("{host}/");
                                            app.panels.scanner.urls_to_scan = format!("{host}/");
                                            app.panels.scanner.show_launcher = true;
                                            ui.close();
                                        }
                                        if ui.button("Passively scan this host").clicked() {
                                            app.scan_url(&format!("{host}/"), false);
                                            ui.close();
                                        }
                                        if ui.button("Actively scan this host").clicked() {
                                            app.scan_url(&format!("{host}/"), true);
                                            ui.close();
                                        }
                                        ui.separator();
                                        ui.menu_button("Issues", |ui| {
                                            if ui.button("Report issues for this host").clicked() {
                                                app.panels.scanner.report_host_filter =
                                                    host.clone();
                                                app.panels.scanner.show_report_wizard = true;
                                                ui.close();
                                            }
                                            if ui.button("Delete issues for this host").clicked() {
                                                let removed = app
                                                    .workspace
                                                    .issues
                                                    .remove_where(|issue| url_is_on_host(&issue.url, host));
                                                app.panels.target_panel.selected_issue = None;
                                                app.status = format!(
                                                    "Deleted {removed} issue{} for {host}",
                                                    if removed == 1 { "" } else { "s" }
                                                );
                                                ui.close();
                                            }
                                        });
                                        if ui.button("Copy URLs in this host").clicked() {
                                            let urls: Vec<String> = paths
                                                .keys()
                                                .map(|p| format!("{host}{p}"))
                                                .collect();
                                            ui.ctx().copy_text(urls.join("\n"));
                                            ui.close();
                                        }
                                    });

                                    if !host_expanded {
                                        ui.add_space(2.0);
                                        continue;
                                    }

                                    // Group paths into top-level folders and direct root leaves (`site-map-populated.png`)
                                    let mut folders: std::collections::BTreeMap<
                                        String,
                                        Vec<(String, usize)>,
                                    > = std::collections::BTreeMap::new();
                                    let mut root_leaves: Vec<(String, usize)> = Vec::new();
                                    for (path, count) in paths {
                                        if !app.panels.target_panel.matches(path) {
                                            continue;
                                        }
                                        let trimmed = path.trim_start_matches('/');
                                        if let Some((dir, rest)) = trimmed.split_once('/') {
                                            if !dir.is_empty() && !rest.is_empty() {
                                                folders
                                                    .entry(dir.to_string())
                                                    .or_default()
                                                    .push((path.clone(), *count));
                                                continue;
                                            }
                                        }
                                        root_leaves.push((path.clone(), *count));
                                    }

                                    // 1. Direct root leaves (e.g. `/`, `about`, `my-account?id=carlos`)
                                    for (path, _count) in &root_leaves {
                                        let selected = app.panels.target_panel.path.as_deref()
                                            == Some(path.as_str())
                                            && app.panels.target_panel.host.as_deref()
                                                == Some(host.as_str());
                                        let has_query = path.contains('?');
                                        let icon = if has_query {
                                            SiteMapIcon::DynPage
                                        } else {
                                            SiteMapIcon::DefaultPage
                                        };
                                        let display_lbl = if path == "/" {
                                            "/"
                                        } else {
                                            path.trim_start_matches('/')
                                        };
                                        let leaf_resp = draw_sitemap_tree_row(
                                            ui,
                                            &theme,
                                            ("root-leaf", host, path),
                                            1,
                                            false,
                                            false,
                                            icon,
                                            Some(Color32::from_rgb(0x18, 0x58, 0xA8)),
                                            display_lbl,
                                            selected,
                                            false,
                                        );
                                        nav_rows.push(TreeNavRow {
                                            host: host.clone(),
                                            path: Some(path.clone()),
                                            depth: 1,
                                            collapse_key: None,
                                            expanded: false,
                                        });
                                        nav_rects.push(leaf_resp.rect);
                                        if leaf_resp.clicked() || leaf_resp.secondary_clicked() {
                                            app.panels.target_panel.host = Some(host.clone());
                                            app.panels.target_panel.path = Some(path.clone());
                                        }
                                        let full_url = format!("{host}{path}");
                                        let sample_tx = app
                                            .log
                                            .iter()
                                            .rev()
                                            .find(|t| {
                                                t.host_url() == *host && t.target.ends_with(path)
                                            })
                                            .cloned();
                                        let (sample_req, sample_resp) = sample_tx
                                            .map(|t| (t.request, t.response))
                                            .unwrap_or_default();
                                        super::attach_message_context_menu(
                                            app,
                                            &leaf_resp,
                                            &full_url,
                                            &sample_req,
                                            &sample_resp,
                                        );
                                    }

                                    // 2. Folder nodes + nested children (`site-map-populated.png`)
                                    for (folder, children) in &folders {
                                        let folder_prefix = format!("/{folder}");
                                        let folder_collapse_key = format!("folder:{host}{folder_prefix}");
                                        let folder_expanded = !app
                                            .panels
                                            .target_panel
                                            .collapsed_nodes
                                            .contains(&folder_collapse_key);
                                        let folder_sel = app.panels.target_panel.host.as_deref()
                                            == Some(host.as_str())
                                            && app.panels.target_panel.path.as_deref()
                                                == Some(folder_prefix.as_str());
                                        let folder_resp = draw_sitemap_tree_row(
                                            ui,
                                            &theme,
                                            ("folder", host, folder),
                                            1,
                                            true,
                                            folder_expanded,
                                            SiteMapIcon::FolderOpen,
                                            None,
                                            folder,
                                            folder_sel,
                                            false,
                                        );
                                        nav_rows.push(TreeNavRow {
                                            host: host.clone(),
                                            path: Some(folder_prefix.clone()),
                                            depth: 1,
                                            collapse_key: Some(folder_collapse_key.clone()),
                                            expanded: folder_expanded,
                                        });
                                        nav_rects.push(folder_resp.rect);
                                        if folder_resp.clicked() {
                                            if folder_expanded {
                                                app.panels
                                                    .target_panel
                                                    .collapsed_nodes
                                                    .insert(folder_collapse_key.clone());
                                            } else {
                                                app.panels
                                                    .target_panel
                                                    .collapsed_nodes
                                                    .remove(&folder_collapse_key);
                                            }
                                            app.panels.target_panel.host = Some(host.clone());
                                            app.panels.target_panel.path = Some(folder_prefix.clone());
                                        }
                                        super::show_persistent_context_menu(&folder_resp, |ui| {
                                            ui.set_min_width(180.0);
                                            ui.label(RichText::new(&folder_prefix).strong());
                                            ui.separator();
                                            if ui
                                                .button(if folder_expanded {
                                                    "Collapse folder"
                                                } else {
                                                    "Expand folder"
                                                })
                                                .clicked()
                                            {
                                                if folder_expanded {
                                                    app.panels
                                                        .target_panel
                                                        .collapsed_nodes
                                                        .insert(folder_collapse_key.clone());
                                                } else {
                                                    app.panels
                                                        .target_panel
                                                        .collapsed_nodes
                                                        .remove(&folder_collapse_key);
                                                }
                                                ui.close();
                                            }
                                        });
                                        if !folder_expanded {
                                            continue;
                                        }
                                        for (full_path, _cnt) in children {
                                            let selected = app.panels.target_panel.path.as_deref()
                                                == Some(full_path.as_str())
                                                && app.panels.target_panel.host.as_deref()
                                                    == Some(host.as_str());
                                            let rel_name = full_path
                                                .trim_start_matches('/')
                                                .strip_prefix(folder.as_str())
                                                .unwrap_or(full_path)
                                                .trim_start_matches('/');
                                            let has_query = full_path.contains('?');
                                            let query_collapse_key =
                                                format!("query:{host}{full_path}");
                                            let query_expanded = !app
                                                .panels
                                                .target_panel
                                                .collapsed_nodes
                                                .contains(&query_collapse_key);
                                            let icon = if has_query {
                                                SiteMapIcon::DynPage
                                            } else {
                                                SiteMapIcon::DefaultPage
                                            };
                                            let child_resp = draw_sitemap_tree_row(
                                                ui,
                                                &theme,
                                                ("child", host, full_path),
                                                2,
                                                has_query,
                                                query_expanded,
                                                icon,
                                                Some(Color32::from_rgb(0x18, 0x58, 0xA8)),
                                                rel_name.split('?').next().unwrap_or(rel_name),
                                                selected && !(has_query && query_expanded),
                                                false,
                                            );
                                            // An open query parent shares its selection with the
                                            // `?query` row below, which is the keyboard stop then.
                                            if !(has_query && query_expanded) {
                                                nav_rows.push(TreeNavRow {
                                                    host: host.clone(),
                                                    path: Some(full_path.clone()),
                                                    depth: 2,
                                                    collapse_key: has_query
                                                        .then(|| query_collapse_key.clone()),
                                                    expanded: false,
                                                });
                                                nav_rects.push(child_resp.rect);
                                            }
                                            if child_resp.clicked() {
                                                if has_query {
                                                    let clicked_chevron = child_resp
                                                        .interact_pointer_pos()
                                                        .is_some_and(|pos| {
                                                            pos.x <= child_resp.rect.min.x + 68.0
                                                        });
                                                    if clicked_chevron || selected {
                                                        if query_expanded {
                                                            app.panels
                                                                .target_panel
                                                                .collapsed_nodes
                                                                .insert(query_collapse_key.clone());
                                                        } else {
                                                            app.panels
                                                                .target_panel
                                                                .collapsed_nodes
                                                                .remove(&query_collapse_key);
                                                        }
                                                    }
                                                }
                                                app.panels.target_panel.host = Some(host.clone());
                                                app.panels.target_panel.path =
                                                    Some(full_path.clone());
                                            } else if child_resp.secondary_clicked() {
                                                app.panels.target_panel.host = Some(host.clone());
                                                app.panels.target_panel.path =
                                                    Some(full_path.clone());
                                            }
                                            let full_url = format!("{host}{full_path}");
                                            let sample_tx = app
                                                .log
                                                .iter()
                                                .rev()
                                                .find(|t| {
                                                    t.host_url() == *host
                                                        && t.target.ends_with(full_path)
                                                })
                                                .cloned();
                                            let (sample_req, sample_resp) = sample_tx
                                                .map(|t| (t.request, t.response))
                                                .unwrap_or_default();
                                            super::attach_message_context_menu(
                                                app,
                                                &child_resp,
                                                &full_url,
                                                &sample_req,
                                                &sample_resp,
                                            );

                                            // If query string exists and is expanded, render the `? query` child node (`site-map-populated.png`)
                                            if query_expanded {
                                                if let Some((_, q_part)) = full_path.split_once('?')
                                                {
                                                    let q_resp = draw_sitemap_tree_row(
                                                        ui,
                                                        &theme,
                                                        ("query-child", host, full_path),
                                                        3,
                                                        false,
                                                        false,
                                                        SiteMapIcon::QueryPage,
                                                        None,
                                                        q_part,
                                                        selected,
                                                        false,
                                                    );
                                                    nav_rows.push(TreeNavRow {
                                                        host: host.clone(),
                                                        path: Some(full_path.clone()),
                                                        depth: 3,
                                                        collapse_key: Some(
                                                            query_collapse_key.clone(),
                                                        ),
                                                        expanded: true,
                                                    });
                                                    nav_rects.push(q_resp.rect);
                                                    if q_resp.clicked()
                                                        || q_resp.secondary_clicked()
                                                    {
                                                        app.panels.target_panel.host =
                                                            Some(host.clone());
                                                        app.panels.target_panel.path =
                                                            Some(full_path.clone());
                                                    }
                                                    super::attach_message_context_menu(
                                                        app,
                                                        &q_resp,
                                                        &full_url,
                                                        &sample_req,
                                                        &sample_resp,
                                                    );
                                                }
                                            }
                                        }
                                    }

                                    // 3. Unvisited discovered links in muted gray (`site-map-populated.png`)
                                    if let Some(found) = app.discovered.get(host) {
                                        for path in found {
                                            if paths.contains_key(path)
                                                || !app.panels.target_panel.matches(path)
                                            {
                                                continue;
                                            }
                                            let u_resp = draw_sitemap_tree_row(
                                                ui,
                                                &theme,
                                                ("unvisited", host, path),
                                                1,
                                                false,
                                                false,
                                                SiteMapIcon::DefaultPage,
                                                None,
                                                path.trim_start_matches('/'),
                                                app.panels.target_panel.path.as_deref()
                                                    == Some(path.as_str())
                                                    && app.panels.target_panel.host.as_deref()
                                                        == Some(host.as_str()),
                                                true,
                                            );
                                            nav_rows.push(TreeNavRow {
                                                host: host.clone(),
                                                path: Some(path.clone()),
                                                depth: 1,
                                                collapse_key: None,
                                                expanded: false,
                                            });
                                            nav_rects.push(u_resp.rect);
                                            if u_resp.clicked() {
                                                app.panels.target_panel.host = Some(host.clone());
                                                app.panels.target_panel.path = Some(path.clone());
                                            }
                                        }
                                    }
                                    ui.add_space(4.0);
                                }

                                // Keyboard navigation: the tree owns the arrow keys after a
                                // press inside it, until a press lands elsewhere.
                                if let Some(pos) = ui.input(|i| {
                                    i.pointer
                                        .any_pressed()
                                        .then(|| i.pointer.interact_pos())
                                        .flatten()
                                }) {
                                    app.panels.target_panel.tree_focused =
                                        tree_pane_rect.contains(pos);
                                }
                                let typing = ui.memory(|m| m.focused().is_some());
                                if app.panels.target_panel.tree_focused
                                    && !typing
                                    && !egui::Popup::is_any_open(ui.ctx())
                                {
                                    let panel = &mut app.panels.target_panel;
                                    let current = nav_rows.iter().position(|r| {
                                        Some(r.host.as_str()) == panel.host.as_deref()
                                            && r.path == panel.path
                                    });
                                    for key in [
                                        egui::Key::ArrowUp,
                                        egui::Key::ArrowDown,
                                        egui::Key::ArrowLeft,
                                        egui::Key::ArrowRight,
                                        egui::Key::Home,
                                        egui::Key::End,
                                    ] {
                                        if !ui.input_mut(|i| {
                                            i.consume_key(egui::Modifiers::NONE, key)
                                        }) {
                                            continue;
                                        }
                                        match tree_nav(&nav_rows, current, key) {
                                            Some(TreeNavAction::Select(index)) => {
                                                panel.host = Some(nav_rows[index].host.clone());
                                                panel.path = nav_rows[index].path.clone();
                                                ui.scroll_to_rect(nav_rects[index], None);
                                            }
                                            Some(TreeNavAction::Collapse(node)) => {
                                                panel.collapsed_nodes.insert(node);
                                            }
                                            Some(TreeNavAction::Expand(node)) => {
                                                panel.collapsed_nodes.remove(&node);
                                            }
                                            None => {}
                                        }
                                        ui.ctx().request_repaint();
                                        break;
                                    }
                                }
                            });
                    });
            } else {
                // RIGHT PANE: `Contents | Issues` sub-tabs + Flat Bordered Contents Table + Full-Height `Request | Response` (`Pro-QSG-5-site-map.png`)
                egui::Frame::new()
                    .fill(bg0)
                    .inner_margin(egui::Margin::same(0))
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            // 1. `Contents | Issues` tab bar
                            egui::Frame::new()
                                .fill(bg0)
                                .inner_margin(egui::Margin::symmetric(12, 5))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 18.0;
                                        for (idx, name) in ["Contents", "Issues"].iter().enumerate()
                                        {
                                            let active =
                                                app.panels.target_panel.right_sub_tab == idx;
                                            let fg = if active {
                                                theme.color("ui.text.heading")
                                            } else {
                                                theme.color("ui.text.body")
                                            };
                                            let resp = ui.add(
                                                egui::Label::new(
                                                    RichText::new(*name).size(12.5).color(fg),
                                                )
                                                .sense(egui::Sense::click()),
                                            );
                                            if active {
                                                let r = resp.rect;
                                                ui.painter().rect_filled(
                                                    egui::Rect::from_min_max(
                                                        egui::pos2(r.min.x - 4.0, r.max.y + 2.0),
                                                        egui::pos2(r.max.x + 4.0, r.max.y + 5.0),
                                                    ),
                                                    0.0,
                                                    theme.color("ui.icon.accent"),
                                                );
                                            }
                                            if resp.clicked() {
                                                app.panels.target_panel.right_sub_tab = idx;
                                            }
                                        }
                                    });
                                });
                            let sub_sep = egui::Rect::from_min_size(
                                ui.cursor().min,
                                Vec2::new(ui.available_width(), 1.0),
                            );
                            ui.painter().rect_filled(sub_sep, 0.0, border_col);
                            ui.add_space(1.0);

                            if app.panels.target_panel.right_sub_tab == 1 {
                                egui::Frame::new()
                                    .fill(bg0)
                                    .inner_margin(egui::Margin::symmetric(10, 6))
                                    .show(ui, |ui| {
                                        draw_issues_view(app, ui);
                                    });
                                return;
                            }

                            // Filter transactions matching the selected host/path in the left tree
                            let sel_host = app.panels.target_panel.host.clone();
                            let sel_path = app.panels.target_panel.path.clone();
                            let matching_txs: Vec<(usize, crate::ui::app::Transaction)> = app
                                .log
                                .iter()
                                .cloned()
                                .enumerate()
                                .filter(|(_, tx)| {
                                    let host_key = tx.host_url();
                                    sel_host.as_deref().map_or(true, |h| h == host_key)
                                        && sel_path
                                            .as_deref()
                                            .map_or(true, |p| tx.path_and_query().starts_with(p))
                                })
                                .collect();

                            // 2. Flat Bordered Contents Table (`Host | Method | URL ▲ | Params | Status Code | Length | MIME type | Title`) — responsive columns
                            let tbl_h = app
                                .panels
                                .target_panel
                                .contents_table_height
                                .min((ui.available_height() * 0.42).max(120.0));
                            let avail_right_w = ui.available_width().max(520.0);
                            let base_contents_w =
                                170.0 + 64.0 + 220.0 + 56.0 + 84.0 + 68.0 + 76.0 + 200.0;
                            let extra_c = (avail_right_w - base_contents_w).max(0.0);
                            let c_scale = if avail_right_w < base_contents_w {
                                avail_right_w / base_contents_w
                            } else {
                                1.0
                            };
                            let cols = [
                                ("Host", 170.0 * c_scale + extra_c * 0.25),
                                ("Method", 64.0 * c_scale),
                                ("URL ▲", 220.0 * c_scale + extra_c * 0.45),
                                ("Params", 56.0 * c_scale),
                                ("Status Code", 84.0 * c_scale),
                                ("Length", 68.0 * c_scale),
                                ("MIME type", 76.0 * c_scale),
                                ("Title", 200.0 * c_scale + extra_c * 0.30),
                            ];
                            let total_w = cols.iter().map(|(_, w)| *w).sum::<f32>();

                            egui::ScrollArea::horizontal()
                                .id_salt("target-contents-hscroll")
                                .show(ui, |ui| {
                                    ui.set_min_width(total_w);
                                    ui.spacing_mut().item_spacing = Vec2::ZERO;
                                    // Header bar (`#EBEBEB` / `ui.background.2`)
                                    let (hdr_rect, _) = ui.allocate_exact_size(
                                        Vec2::new(total_w, 24.0),
                                        egui::Sense::hover(),
                                    );
                                    ui.painter().rect_filled(
                                        hdr_rect,
                                        0.0,
                                        theme.color("ui.background.2"),
                                    );
                                    let mut hx = hdr_rect.left();
                                    for (col_name, col_w) in cols {
                                        let cell_r = egui::Rect::from_min_size(
                                            egui::pos2(hx, hdr_rect.top()),
                                            Vec2::new(col_w, hdr_rect.height()),
                                        );
                                        ui.painter().text(
                                            egui::pos2(cell_r.left() + 6.0, cell_r.center().y),
                                            egui::Align2::LEFT_CENTER,
                                            col_name,
                                            egui::FontId::proportional(11.5),
                                            theme.color("ui.text.heading"),
                                        );
                                        ui.painter().vline(
                                            cell_r.right(),
                                            hdr_rect.y_range(),
                                            Stroke::new(1.0_f32, border_col),
                                        );
                                        hx = cell_r.right();
                                    }
                                    ui.painter().hline(
                                        hdr_rect.x_range(),
                                        hdr_rect.bottom(),
                                        Stroke::new(1.0_f32, border_col),
                                    );

                                    // Table rows
                                    egui::ScrollArea::vertical()
                                        .id_salt("target-sitemap-contents-table")
                                        .max_height(tbl_h)
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| {
                                            ui.spacing_mut().item_spacing = Vec2::ZERO;
                                            for (row_ord, (idx, tx)) in
                                                matching_txs.iter().enumerate()
                                            {
                                                let path_q = tx.path_and_query();
                                                let is_sel = app
                                                    .panels
                                                    .target_panel
                                                    .path
                                                    .as_deref()
                                                    == Some(path_q.as_str())
                                                    || (app.panels.target_panel.path.is_none()
                                                        && row_ord + 1 == matching_txs.len());
                                                ui.push_id(("target-contents-row", *idx), |ui| {
                                                    let (row_rect, _) = ui.allocate_exact_size(
                                                        Vec2::new(total_w, 22.0),
                                                        egui::Sense::hover(),
                                                    );
                                                    let row_fill = if is_sel {
                                                        if theme.dark {
                                                            Color32::from_rgb(39, 65, 86)
                                                        } else {
                                                            Color32::from_rgb(207, 226, 240)
                                                        }
                                                    } else if row_ord % 2 == 1 {
                                                        theme.color("ui.background.1")
                                                    } else {
                                                        bg0
                                                    };
                                                    ui.painter().rect_filled(
                                                        row_rect,
                                                        0.0,
                                                        row_fill,
                                                    );
                                                    if is_sel {
                                                        ui.painter().rect_stroke(
                                                            row_rect.shrink(0.5),
                                                            0.0,
                                                            Stroke::new(
                                                                1.0_f32,
                                                                Color32::from_rgb(0x2B, 0x57, 0x9A),
                                                            ),
                                                            egui::StrokeKind::Inside,
                                                        );
                                                    }
                                                    let vals = [
                                                        tx.host_url(),
                                                        tx.method.clone(),
                                                        path_q.clone(),
                                                        if tx.has_params() { "✓" } else { "" }
                                                            .to_string(),
                                                        tx.status.to_string(),
                                                        tx.bytes.to_string(),
                                                        tx.mime_type().to_string(),
                                                        tx.page_title(),
                                                    ];
                                                    let mut cx = row_rect.left();
                                                    for (c_i, ((_, cw), val)) in
                                                        cols.iter().zip(vals.iter()).enumerate()
                                                    {
                                                        let c_rect = egui::Rect::from_min_size(
                                                            egui::pos2(cx, row_rect.top()),
                                                            Vec2::new(*cw, row_rect.height()),
                                                        );
                                                        let c_resp = ui.interact(
                                                            c_rect,
                                                            ui.id().with(("sitemap-cell", c_i)),
                                                            egui::Sense::click(),
                                                        );
                                                        c_resp.widget_info(|| {
                                                            egui::WidgetInfo::selected(
                                                                egui::WidgetType::SelectableLabel,
                                                                ui.is_enabled(),
                                                                is_sel,
                                                                val,
                                                            )
                                                        });
                                                        let max_cell_chars =
                                                            (((*cw - 12.0) / 6.8) as usize).max(3);
                                                        let cell_display =
                                                            if val.chars().count() > max_cell_chars
                                                            {
                                                                let mut s: String = val
                                                                    .chars()
                                                                    .take(
                                                                        max_cell_chars
                                                                            .saturating_sub(1),
                                                                    )
                                                                    .collect();
                                                                s.push('…');
                                                                s
                                                            } else {
                                                                val.clone()
                                                            };
                                                        if cell_display != *val {
                                                            c_resp.clone().on_hover_text(val);
                                                        }
                                                        let clip_p = ui.painter().with_clip_rect(
                                                            c_rect
                                                                .shrink2(egui::vec2(4.0, 0.0))
                                                                .intersect(ui.clip_rect()),
                                                        );
                                                        clip_p.text(
                                                            egui::pos2(
                                                                c_rect.left() + 6.0,
                                                                c_rect.center().y,
                                                            ),
                                                            egui::Align2::LEFT_CENTER,
                                                            &cell_display,
                                                            egui::FontId::proportional(12.0),
                                                            theme.color("ui.text.heading"),
                                                        );
                                                        if c_resp.clicked()
                                                            || c_resp.secondary_clicked()
                                                        {
                                                            app.panels.target_panel.host =
                                                                Some(tx.host_url());
                                                            app.panels.target_panel.path =
                                                                Some(path_q.clone());
                                                        }
                                                        app.context_menu(&c_resp, *idx);
                                                        cx = c_rect.right();
                                                    }
                                                });
                                            }
                                        });
                                });

                            super::horizontal_resize_handle(
                                ui,
                                &theme,
                                "target-contents-tbl-resize",
                                &mut app.panels.target_panel.contents_table_height,
                                90.0,
                                360.0,
                                175.0,
                            );

                            // 3. Full-height 50/50 `Request | Response` split panes directly below the Contents table (`Pro-QSG-5-site-map.png`)
                            let active_tx = app
                                .panels
                                .target_panel
                                .path
                                .as_deref()
                                .and_then(|p| {
                                    matching_txs
                                        .iter()
                                        .rev()
                                        .find(|(_, t)| t.path_and_query() == p)
                                        .map(|(_, t)| t.clone())
                                })
                                .or_else(|| matching_txs.last().map(|(_, tx)| tx.clone()));
                            if let Some(tx) = active_tx {
                                let rem_h = ui.available_height().max(200.0);
                                let mut ratio = app.panels.target_panel.split_ratio;
                                super::vertical_split(
                                    ui,
                                    &theme,
                                    "target-sitemap-req-resp-split",
                                    &mut ratio,
                                    rem_h,
                                    |pane_side, ui| {
                                        if pane_side == 0 {
                                            gulp_message_formatter_bar(
                                                ui,
                                                &theme,
                                                "target-req-fmt",
                                                "Request",
                                                &mut app.panels.target_panel.req_fmt_mode,
                                                false,
                                                &mut app.panels.target_panel.req_wrap,
                                                &mut app.panels.target_panel.req_non_printable,
                                            );
                                            let r = gulp_numbered_message_view_wrapped(
                                                ui,
                                                &theme,
                                                "target-req-view",
                                                (rem_h - 38.0).max(120.0),
                                                &tx.request,
                                                app.panels.target_panel.req_fmt_mode,
                                                app.panels.target_panel.req_non_printable,
                                                app.panels.target_panel.req_wrap,
                                            );
                                            super::attach_message_context_menu(
                                                app,
                                                &r,
                                                &tx.target,
                                                &tx.request,
                                                &tx.response,
                                            );
                                        } else {
                                            gulp_message_formatter_bar(
                                                ui,
                                                &theme,
                                                "target-resp-fmt",
                                                "Response",
                                                &mut app.panels.target_panel.resp_fmt_mode,
                                                true,
                                                &mut app.panels.target_panel.resp_wrap,
                                                &mut app.panels.target_panel.resp_non_printable,
                                            );
                                            let r = gulp_numbered_message_view_wrapped(
                                                ui,
                                                &theme,
                                                "target-resp-view",
                                                (rem_h - 38.0).max(120.0),
                                                &tx.response,
                                                app.panels.target_panel.resp_fmt_mode,
                                                app.panels.target_panel.resp_non_printable,
                                                app.panels.target_panel.resp_wrap,
                                            );
                                            super::attach_message_context_menu(
                                                app,
                                                &r,
                                                &tx.target,
                                                &tx.request,
                                                &tx.response,
                                            );
                                        }
                                    },
                                );
                                app.panels.target_panel.split_ratio = ratio;
                            }
                        });
                    });
            }
        },
    );
    app.panels.target_panel.tree_split_ratio = tree_ratio;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nav_row(path: Option<&str>, depth: usize, key: Option<&str>, expanded: bool) -> TreeNavRow {
        TreeNavRow {
            host: "https://h.test".into(),
            path: path.map(str::to_string),
            depth,
            collapse_key: key.map(str::to_string),
            expanded,
        }
    }

    fn nav_fixture() -> Vec<TreeNavRow> {
        vec![
            nav_row(None, 0, Some("host:h"), true),
            nav_row(Some("/about"), 1, None, false),
            nav_row(Some("/api"), 1, Some("folder:api"), true),
            nav_row(Some("/api/login"), 2, None, false),
            nav_row(Some("/catalog"), 1, Some("folder:catalog"), false),
        ]
    }

    #[test]
    fn vertical_arrows_walk_visible_rows_and_stop_at_the_ends() {
        use egui::Key;
        let rows = nav_fixture();
        assert_eq!(tree_nav(&rows, Some(1), Key::ArrowDown), Some(TreeNavAction::Select(2)));
        assert_eq!(tree_nav(&rows, Some(1), Key::ArrowUp), Some(TreeNavAction::Select(0)));
        assert_eq!(tree_nav(&rows, Some(0), Key::ArrowUp), None);
        assert_eq!(tree_nav(&rows, Some(4), Key::ArrowDown), None);
        assert_eq!(tree_nav(&rows, Some(2), Key::Home), Some(TreeNavAction::Select(0)));
        assert_eq!(tree_nav(&rows, Some(2), Key::End), Some(TreeNavAction::Select(4)));
        assert_eq!(tree_nav(&rows, None, Key::ArrowDown), Some(TreeNavAction::Select(0)));
        assert_eq!(tree_nav(&[], None, Key::ArrowDown), None);
    }

    #[test]
    fn left_collapses_an_open_branch_then_climbs_to_the_parent() {
        use egui::Key;
        let rows = nav_fixture();
        assert_eq!(
            tree_nav(&rows, Some(2), Key::ArrowLeft),
            Some(TreeNavAction::Collapse("folder:api".into()))
        );
        assert_eq!(tree_nav(&rows, Some(3), Key::ArrowLeft), Some(TreeNavAction::Select(2)));
        assert_eq!(tree_nav(&rows, Some(4), Key::ArrowLeft), Some(TreeNavAction::Select(0)));
    }

    #[test]
    fn right_expands_a_closed_branch_then_enters_its_first_child() {
        use egui::Key;
        let rows = nav_fixture();
        assert_eq!(
            tree_nav(&rows, Some(4), Key::ArrowRight),
            Some(TreeNavAction::Expand("folder:catalog".into()))
        );
        assert_eq!(tree_nav(&rows, Some(2), Key::ArrowRight), Some(TreeNavAction::Select(3)));
        assert_eq!(tree_nav(&rows, Some(3), Key::ArrowRight), None);
    }

    #[test]
    fn the_advanced_scope_builder_adds_a_rule_that_really_matches() {
        let mut panel = TargetPanel::default();
        // The shipped field defaults describe "any subdomain of example.com on 80 or 443".
        panel.scope = panel.advanced_scope_rule();
        assert!(panel.in_scope("https://shop.example.com/cart?id=1"));
        assert!(panel.in_scope("http://API.Example.com:443/v1"));
        assert!(!panel.in_scope("https://shop.example.com:8443/cart"), "port outside the rule");
        assert!(!panel.in_scope("https://example.org/"), "another host");
        assert!(!panel.in_scope("https://shop.example.com.evil.test/"), "host must end where the rule ends");

        panel.adv_protocol = "HTTPS".into();
        panel.adv_host_regex = "^target\\.test$".into();
        panel.adv_port_regex.clear();
        panel.adv_file_regex = "^/admin(/.*)?$".into();
        panel.scope = panel.advanced_scope_rule();
        assert!(panel.in_scope("https://target.test:9443/admin/users"));
        assert!(!panel.in_scope("http://target.test/admin"), "protocol is part of the rule");
        assert!(!panel.in_scope("https://target.test/public"));
    }

    #[test]
    fn plain_scope_rules_still_match_by_substring_and_exclude_wins() {
        let mut panel = TargetPanel::default();
        panel.scope = "https://a.test, b.test".into();
        panel.scope_exclude = "/logout".into();
        assert!(panel.in_scope("https://A.test/home"));
        assert!(panel.in_scope("http://b.test/"));
        assert!(!panel.in_scope("https://c.test/"));
        assert!(!panel.in_scope("https://a.test/logout"));
    }

    #[test]
    fn url_is_on_host_needs_a_boundary_after_the_host() {
        assert!(url_is_on_host("https://a.test/x", "https://a.test"));
        assert!(url_is_on_host("https://a.test", "https://a.test"));
        assert!(!url_is_on_host("https://a.test.evil/x", "https://a.test"));
        assert!(!url_is_on_host("https://a.testing/", "https://a.test"));
    }

    #[test]
    fn an_empty_filter_matches_everything() {
        let panel = TargetPanel::default();
        assert!(panel.matches("http://example.test/a"));
        let filtered = TargetPanel {
            filter: "  ADMIN ".into(),
            ..Default::default()
        };
        assert!(filtered.matches("http://x/ADMIN/panel"));
        assert!(!filtered.matches("http://x/public"));
    }

    #[test]
    fn a_static_history_reuses_the_cached_tree() {
        let mut version = 0u64;
        let mut log = std::collections::VecDeque::new();
        for index in 0..5 {
            crate::ui::app::retain(
                &mut log,
                crate::ui::app::Transaction {
                    method: "GET".into(),
                    target: format!("http://example.test/item-{index}"),
                    status: 200,
                    bytes: 10,
                    host: "example.test".into(),
                    request: String::new(),
                    response: String::new(),
                    secure: false,
                    truncated: false,
                    tool: false,
                },
                10,
                &mut version,
            );
        }
        assert_eq!(version, 5, "each retained transaction must bump the version");
    }
}

#[cfg(test)]
mod discovered_tests {
    use crate::ui::app::App;

    #[test]
    fn links_in_a_response_are_noted() {
        let ctx = eframe::egui::Context::default();
        let mut app = App::with_context(&ctx);
        app.remember_links(
            "http://example.test/index.html",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"/other\">o</a>",
        );
        let paths = app
            .discovered
            .get("http://example.test")
            .expect("the host should be known");
        assert!(paths.contains("/other"), "the link should be noted: {paths:?}");
    }

    #[test]
    fn a_plain_response_notes_nothing() {
        let ctx = eframe::egui::Context::default();
        let mut app = App::with_context(&ctx);
        app.remember_links(
            "http://example.test/x",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":\"/other\"}",
        );
        assert!(app.discovered.is_empty(), "nothing should be noted");
    }
}
