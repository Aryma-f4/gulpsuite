//! The tool panels. Each tool owns its own state; the shell only routes.

pub mod collaborator;
mod comparer;
pub(crate) mod dashboard;
pub(crate) mod dashboard_icons;
pub(crate) mod decoder;
mod extender;
pub mod discover;
pub mod organizer;
pub(crate) mod intruder;
pub mod logger;
pub(crate) mod proxy;
pub(crate) mod repeater;
pub mod scanner;
pub mod replayer;
pub(crate) mod sequencer;
mod websocket;
pub mod target;

use std::sync::Arc;

use eframe::egui::Ui;

use crate::proxy::Proxy;
use crate::ui::app::{self, App};
use crate::ui::theme::Theme;

pub use dashboard::DashboardState;

/// Per-tool state.
#[derive(Clone)]
pub struct Panels {
    pub theme: Theme,
    pub proxy: Arc<Proxy>,
    pub proxy_panel: proxy::ProxyPanel,
    pub intruder: intruder::IntruderPanel,
    pub repeater: repeater::RepeaterPanel,
    pub sequencer: sequencer::SequencerPanel,
    pub decoder: decoder::DecoderPanel,
    pub comparer: comparer::ComparerPanel,
    pub logger: logger::LoggerPanel,
    pub extender: extender::ExtenderPanel,
    pub organizer: organizer::OrganizerPanel,
    pub target_panel: target::TargetPanel,
    pub scanner: scanner::ScannerPanel,
    pub replayer: replayer::ReplayerPanel,
    /// Path to a saved Bambda script.
    pub extender_path: String,
    /// Where a saved project lives.
    pub project_path: String,
    /// WebSocket view state.
    pub ws_filter: String,
    pub ws_selected: Option<(u64, u64)>,
    pub ws_handshake: Option<(u64, bool)>,
    /// Collaborator state.
    pub collaborator_panel: collaborator::CollaboratorPanel,
    pub collaborator_local: bool,
    pub collaborator_port: Option<u16>,
    /// The port the collaborator's resolver listens on, when it runs.
    pub collaborator_dns_port: Option<u16>,
    pub collaborator_token: String,
    pub collaborator_stop: bool,
    pub collaborator_hits: Vec<crate::collaborator::Hit>,
    /// Discover state.
    /// Whether the match-and-replace rules are live on the proxy.
    pub match_replace_enabled: bool,
    /// Where saved extension scripts live, and the name for the next one.
    pub extender_folder: String,
    pub extender_new_name: String,
    pub discover_paths: String,
    pub discover_results: Vec<(String, u16)>,
    /// True while a discovery run is in flight, so the view can disable Start.
    pub discover_running: bool,
    /// Progress from the running discovery, e.g. "3/12 a.test".
    pub discover_progress: String,
}

impl Default for Panels {
    fn default() -> Self {
        Panels {
            theme: Theme::load(true),
            proxy: Arc::new(Proxy::new().0),
            proxy_panel: proxy::ProxyPanel::default(),
            intruder: intruder::IntruderPanel::default(),
            repeater: repeater::RepeaterPanel::default(),
            sequencer: sequencer::SequencerPanel::default(),
            decoder: decoder::DecoderPanel::default(),
            comparer: comparer::ComparerPanel::default(),
            extender: extender::ExtenderPanel::default(),
            organizer: organizer::OrganizerPanel::default(),
            target_panel: target::TargetPanel::default(),
            scanner: scanner::ScannerPanel::default(),
            replayer: replayer::ReplayerPanel::default(),
            extender_path: String::new(),
            project_path: String::new(),
            ws_filter: String::new(),
            ws_selected: None,
            ws_handshake: None,
            collaborator_panel: collaborator::CollaboratorPanel::default(),
            collaborator_local: true,
            collaborator_port: None,
            collaborator_dns_port: None,
            collaborator_token: crate::collaborator::new_token(),
            collaborator_stop: false,
            collaborator_hits: Vec::new(),
            logger: logger::LoggerPanel::default(),
            match_replace_enabled: false,
            extender_folder: default_extension_folder(),
            extender_new_name: String::new(),
            discover_paths: discover::default_paths(),
            discover_results: Vec::new(),
            discover_running: false,
            discover_progress: String::new(),
        }
    }
}

/// Draws the currently selected tool.
/// The default folder for saved scripts: `~/.gulpsuite/extensions` when the home directory is
/// known, otherwise the working directory.
pub fn default_extension_folder() -> String {
    match std::env::var("HOME") {
        Ok(home) if !home.is_empty() => format!("{home}/.gulpsuite/extensions"),
        _ => ".gulpsuite/extensions".to_string(),
    }
}

pub fn draw(app: &mut App, ui: &mut Ui) {
    // Named indices, so reordering `TOOLS` cannot silently point a panel at the wrong tool.
    match app.tool {
        app::SUITE => dashboard::draw(app, ui),
        app::TARGET => target::draw(app, ui),
        app::PROXY => proxy::draw(app, ui),
        app::COLLABORATOR => collaborator::draw(app, ui),
        app::INTRUDER => intruder::draw(app, ui),
        app::REPEATER => repeater::draw(app, ui),
        app::LOGGER => logger::draw(app, ui),
        app::SEQUENCER => sequencer::draw(app, ui),
        app::DECODER => decoder::draw(app, ui),
        app::COMPARER => comparer::draw(app, ui),
        app::EXTENSIONS => extender::draw(app, ui),
        app::ORGANIZER => organizer::draw(app, ui),
        app::DISCOVER => discover::draw(app, ui),
        _ => {}
    }
}

/// A heading with Gulp's title colour.
pub fn heading(ui: &mut Ui, theme: &Theme, text: &str) {
    crate::ui::app::bold_text(ui, text, 15.0, theme.color("ui.text.body"));
}

pub fn label(ui: &mut Ui, theme: &Theme, text: &str) {
    ui.label(
        eframe::egui::RichText::new(text).size(12.0).color(theme.color("ui.text.body")),
    );
}

pub fn muted(ui: &mut Ui, theme: &Theme, text: &str) {
    ui.label(
        eframe::egui::RichText::new(text).size(12.0).color(theme.color("ui.icon.default")),
    );
}

/// Gulp's isometric three-tile illustration shown above centered empty states.
pub fn empty_illustration(ui: &mut Ui, colour: eframe::egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(
        eframe::egui::Vec2::new(140.0, 84.0),
        eframe::egui::Sense::hover(),
    );
    let painter = ui.painter_at(rect);
    for (dx, dy, angle) in [(-28.0, 4.0, -0.3_f32), (0.0, -14.0, 0.0), (28.0, 12.0, 0.3)] {
        let center = rect.center() + eframe::egui::Vec2::new(dx, dy);
        let (sin, cos) = angle.sin_cos();
        let corner = |x: f32, y: f32| {
            center + eframe::egui::Vec2::new(x * cos - y * sin, x * sin + y * cos)
        };
        painter.add(eframe::egui::Shape::convex_polygon(
            vec![
                corner(-18.0, -11.0),
                corner(18.0, -11.0),
                corner(18.0, 11.0),
                corner(-18.0, 11.0),
            ],
            colour,
            eframe::egui::Stroke::NONE,
        ));
        painter.line_segment(
            [corner(-19.0, 0.0), corner(19.0, 0.0)],
            eframe::egui::Stroke::new(2.0, eframe::egui::Color32::WHITE),
        );
    }
}

/// Proxy empty-view artwork, drawn as vectors so it stays crisp at every UI scale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyEmptyIcon {
    Intercept,
    History,
    Frames,
}

fn proxy_empty_illustration(ui: &mut Ui, icon: ProxyEmptyIcon) {
    use eframe::egui::{vec2, Color32, Rect, Stroke, StrokeKind};
    let (area, _) = ui.allocate_exact_size(vec2(150.0, 108.0), eframe::egui::Sense::hover());
    let draw = ui.painter_at(area);
    let pos = |x, y| area.min + vec2(x, y);
    let box_at = |x, y, w, h| Rect::from_min_size(pos(x, y), vec2(w, h));
    let blue = Color32::from_rgb(39, 105, 162);
    let ink = Color32::from_rgb(34, 66, 91);
    let paper = Color32::from_rgb(227, 237, 244);
    let steel = Color32::from_rgb(157, 186, 208);
    let line = |x, y, xx, yy, color| {
        draw.line_segment([pos(x, y), pos(xx, yy)], Stroke::new(2.0, color));
    };
    // An offset back plate and a single keyline give each object the same depth.
    let plate = |x, y, w, h| {
        draw.rect_filled(box_at(x - 4.0, y + 4.0, w, h), 5.0, blue);
        let front = box_at(x, y, w, h);
        draw.rect_filled(front, 5.0, paper);
        draw.rect_stroke(front, 5.0, Stroke::new(2.0, ink), StrokeKind::Inside);
    };
    match icon {
        ProxyEmptyIcon::Intercept => {
            draw.rect_filled(box_at(72.0, 70.0, 6.0, 22.0), 2.0, steel);
            draw.rect_filled(box_at(62.0, 91.0, 26.0, 4.0), 2.0, ink);
            plate(56.0, 12.0, 42.0, 66.0);
            for (y, lens) in [(33.0, steel), (59.0, Color32::from_rgb(79, 173, 120))] {
                draw.circle_filled(pos(77.0, y), 10.0, ink);
                draw.circle_filled(pos(77.0, y), 7.5, lens);
                line(74.0, y - 3.0, 77.0, y - 4.0, paper);
            }
        }
        ProxyEmptyIcon::History => {
            // A bound request journal with a time stamp and three ruled entries.
            plate(43.0, 20.0, 69.0, 69.0);
            draw.rect_filled(box_at(46.0, 23.0, 10.0, 63.0), 2.0, blue);
            draw.circle_stroke(pos(91.0, 40.0), 10.0, Stroke::new(2.0, ink));
            line(91.0, 34.0, 91.0, 40.0, ink);
            line(91.0, 40.0, 96.0, 42.0, ink);
            for (y, end) in [(59.0, 100.0), (67.0, 100.0), (75.0, 87.0)] {
                line(65.0, y, end, y, blue);
            }
        }
        ProxyEmptyIcon::Frames => {
            // Two independent lanes, each travelling toward the other endpoint.
            plate(29.0, 28.0, 95.0, 52.0);
            for (y, start, tip, delta) in [(44.0, 43.0, 108.0, -6.0), (64.0, 108.0, 43.0, 6.0)] {
                draw.circle_filled(pos(start, y), 3.5, blue);
                line(start, y, tip, y, blue);
                line(tip + delta, y - 5.0, tip, y, blue);
                line(tip, y, tip + delta, y + 5.0, blue);
            }
        }
    }
}

pub fn proxy_empty_state(
    ui: &mut Ui,
    theme: &Theme,
    icon: ProxyEmptyIcon,
    title: &str,
    description: &str,
) -> (bool, bool) {
    let mut learned = false;
    let mut opened = false;
    ui.add_space((ui.available_height() * 0.28).clamp(50.0, 220.0));
    ui.vertical_centered(|ui| {
        proxy_empty_illustration(ui, icon);
        ui.add_space(18.0);
        crate::ui::app::bold_text(ui, title, 22.0, theme.color("ui.text.header"));
        ui.add_space(22.0);
        ui.add_sized(
            [560.0_f32.min(ui.available_width()), 48.0],
            eframe::egui::Label::new(
                eframe::egui::RichText::new(description)
                    .size(14.0)
                    .color(theme.color("ui.text.body")),
            )
            .wrap()
            .halign(eframe::egui::Align::Center),
        );
        ui.add_space(26.0);
        ui.horizontal(|ui| {
            ui.add_space(((ui.available_width() - 256.0) / 2.0).max(0.0));
            if ui
                .add_sized(
                    [108.0, 28.0],
                    eframe::egui::Button::new(crate::ui::app::bold_label("Learn more")),
                )
                .clicked()
            {
                learned = true;
            }
            ui.add_space(14.0);
            if ui
                .add_sized(
                    [134.0, 28.0],
                    eframe::egui::Button::new(
                        eframe::egui::RichText::new("Open browser")
                            .strong()
                            .color(eframe::egui::Color32::WHITE),
                    )
                    .fill(crate::ui::theme::PRIMARY_ACTION_FILL),
                )
                .clicked()
            {
                opened = true;
            }
        });
    });
    (learned, opened)
}

/// Centered Gulp-style empty state: isometric icon, 20px bold headline, description,
/// and optional `Learn more` + primary action buttons. Returns `(learn_more_clicked, primary_clicked)`.
pub fn empty_state(
    ui: &mut Ui,
    theme: &Theme,
    title: &str,
    description: &str,
    learn_more: bool,
    primary_action: Option<&str>,
) -> (bool, bool) {
    let mut learned = false;
    let mut acted = false;
    ui.add_space((ui.available_height() * 0.22).clamp(48.0, 160.0));
    ui.vertical_centered(|ui| {
        if title != "Logger is empty" || !dashboard_icons::paint(ui, theme.dark, "logger", 100.0) {
            empty_illustration(ui, theme.color("palette.secondary.core"));
        }
        ui.add_space(18.0);
        crate::ui::app::bold_text(ui, title, 20.0, theme.color("ui.text.header"));
        ui.add_space(12.0);
        ui.scope(|ui| {
            ui.set_max_width(460.0);
            ui.with_layout(
                eframe::egui::Layout::top_down(eframe::egui::Align::Center),
                |ui| {
                    ui.label(
                        eframe::egui::RichText::new(description)
                            .size(12.0)
                            .color(theme.color("ui.text.body")),
                    );
                },
            );
        });
        if learn_more || primary_action.is_some() {
            ui.add_space(18.0);
            let width = match (learn_more, primary_action.is_some()) {
                (true, true) => 230.0,
                _ => 110.0,
            };
            ui.allocate_ui(eframe::egui::Vec2::new(width, 28.0), |ui| {
                ui.horizontal(|ui| {
                    if learn_more && crate::ui::app::gulp_button(ui, "Learn more").clicked() {
                        learned = true;
                    }
                    if let Some(label) = primary_action {
                        if crate::ui::app::primary_button(ui, theme, label).clicked() {
                            acted = true;
                        }
                    }
                });
            });
        }
    });
    (learned, acted)
}

/// A full-width draggable horizontal splitter bar that resizes `height` between `min_h` and `max_h`.
/// Double-clicking resets `height` to `default_h`.
pub fn horizontal_resize_handle(
    ui: &mut Ui,
    theme: &Theme,
    _id: &str,
    height: &mut f32,
    min_h: f32,
    max_h: f32,
    default_h: f32,
) {
    let width = ui.available_width().max(40.0);
    let (rect, response) = ui.allocate_exact_size(
        eframe::egui::Vec2::new(width, 8.0),
        eframe::egui::Sense::click_and_drag(),
    );
    if response.hovered() || response.dragged() {
        ui.ctx().set_cursor_icon(eframe::egui::CursorIcon::ResizeVertical);
    }
    if response.dragged() {
        *height = (*height + response.drag_delta().y).clamp(min_h, max_h.max(min_h));
    }
    if response.double_clicked() {
        *height = default_h.clamp(min_h, max_h.max(min_h));
    }
    let painter = ui.painter_at(rect);
    let line_col = if response.hovered() || response.dragged() {
        theme.color("ui.icon.link")
    } else {
        theme.color("ui.border.1")
    };
    let y = rect.center().y;
    painter.line_segment(
        [eframe::egui::pos2(rect.min.x, y), eframe::egui::pos2(rect.max.x, y)],
        eframe::egui::Stroke::new(1.0, line_col),
    );
    for dx in [-8.0_f32, 0.0, 8.0] {
        painter.circle_filled(
            eframe::egui::pos2(rect.center().x + dx, y),
            1.6,
            line_col,
        );
    }
}

/// Side-by-side two-pane split with a draggable vertical divider.
/// Calls `pane(0, ui)` for the left pane and `pane(1, ui)` for the right pane.
/// Dragging adjusts `ratio` (`0.18..=0.82`); double-clicking resets to `0.5`.
pub fn vertical_split(
    ui: &mut Ui,
    theme: &Theme,
    id: &str,
    ratio: &mut f32,
    height: f32,
    mut pane: impl FnMut(usize, &mut Ui),
) {
    use eframe::egui::{pos2, Layout, Rect, Sense, UiBuilder, Vec2};

    let total_width = ui.available_width().max(0.0);
    let height = height.max(120.0);
    let handle_w = 10.0_f32.min(total_width);
    *ratio = ratio.clamp(0.18, 0.82);
    let usable_width = (total_width - handle_w).max(0.0);
    let left_w = usable_width * *ratio;

    // Reserve the split once. allocate_ui_with_layout grows to fit oversized
    // child contents, which used to move the divider and sibling off-screen.
    let (bounds, _) = ui.allocate_exact_size(Vec2::new(total_width, height), Sense::hover());
    let left = Rect::from_min_size(bounds.min, Vec2::new(left_w, height));
    let handle = Rect::from_min_size(
        pos2(left.right(), bounds.top()),
        Vec2::new(handle_w, height),
    );
    let right = Rect::from_min_max(pos2(handle.right(), bounds.top()), bounds.max);
    let parent_clip = ui.clip_rect();
    let mut left_ui = ui.new_child(
        UiBuilder::new()
            .id_salt((id, "left"))
            .max_rect(left)
            .layout(Layout::top_down(eframe::egui::Align::Min)),
    );
    left_ui.set_clip_rect(left.intersect(parent_clip));
    pane(0, &mut left_ui);

    let response = ui.interact(
        handle,
        ui.id().with((id, "divider")),
        Sense::click_and_drag(),
    );
    if response.hovered() || response.dragged() {
        ui.ctx()
            .set_cursor_icon(eframe::egui::CursorIcon::ResizeHorizontal);
    }
    if response.dragged() && usable_width > 0.0 {
        *ratio = (*ratio + response.drag_delta().x / usable_width).clamp(0.18, 0.82);
    }
    if response.double_clicked() {
        *ratio = 0.5;
    }
    let painter = ui.painter_at(handle);
    let line_col = if response.hovered() || response.dragged() {
        theme.color("ui.icon.link")
    } else {
        theme.color("ui.border.1")
    };
    painter.line_segment(
        [
            pos2(handle.center().x, handle.top()),
            pos2(handle.center().x, handle.bottom()),
        ],
        eframe::egui::Stroke::new(1.0, line_col),
    );
    for dy in [-8.0, 0.0, 8.0] {
        painter.circle_filled(
            pos2(handle.center().x, handle.center().y + dy),
            1.6,
            line_col,
        );
    }

    let mut right_ui = ui.new_child(
        UiBuilder::new()
            .id_salt((id, "right"))
            .max_rect(right)
            .layout(Layout::top_down(eframe::egui::Align::Min)),
    );
    right_ui.set_clip_rect(right.intersect(parent_clip));
    pane(1, &mut right_ui);
}

thread_local! {
    static LAST_MESSAGE_SELECTION: std::cell::RefCell<Option<(String, std::ops::Range<usize>, String)>> =
        const { std::cell::RefCell::new(None) };
    static PENDING_EDITOR_CURSOR: std::cell::RefCell<Option<(String, std::ops::Range<usize>)>> =
        const { std::cell::RefCell::new(None) };
}

/// Returns the most recent non-empty character selection `(char_range, selected_text)` for `id_salt`.
pub fn latest_selection_for(id_salt: &str) -> Option<(std::ops::Range<usize>, String)> {
    LAST_MESSAGE_SELECTION.with(|cell| {
        cell.borrow()
            .as_ref()
            .filter(|(id, range, txt)| id == id_salt && range.start < range.end && !txt.is_empty())
            .map(|(_, range, txt)| (range.clone(), txt.clone()))
    })
}

/// Returns the most recent non-empty selection `(id_salt, char_range, selected_text)` across any pane.
pub fn latest_selection_full() -> Option<(String, std::ops::Range<usize>, String)> {
    LAST_MESSAGE_SELECTION.with(|cell| {
        cell.borrow()
            .as_ref()
            .filter(|(_, range, txt)| range.start < range.end && !txt.is_empty())
            .cloned()
    })
}

/// Returns the most recent non-empty selected ("blocked") text across any HTTP message pane.
pub fn latest_selected_text() -> Option<String> {
    latest_selection_full().map(|(_, _, txt)| txt)
}

pub fn take_pending_editor_cursor(id_salt: &str) -> Option<std::ops::Range<usize>> {
    PENDING_EDITOR_CURSOR.with(|cell| {
        let mut borrow = cell.borrow_mut();
        if borrow.as_ref().is_some_and(|(id, _)| id == id_salt) {
            borrow.take().map(|(_, r)| r)
        } else {
            None
        }
    })
}

pub fn set_pending_editor_cursor(id_salt: &str, range: std::ops::Range<usize>) {
    PENDING_EDITOR_CURSOR.with(|cell| {
        *cell.borrow_mut() = Some((id_salt.to_string(), range));
    });
}

pub fn record_message_selection(id_salt: &str, range: std::ops::Range<usize>, full_text: &str) {
    if range.start >= range.end {
        return;
    }
    let start_b = full_text
        .char_indices()
        .nth(range.start)
        .map(|(i, _)| i)
        .unwrap_or(full_text.len());
    let end_b = full_text
        .char_indices()
        .nth(range.end)
        .map(|(i, _)| i)
        .unwrap_or(full_text.len());
    if start_b < end_b && end_b <= full_text.len() {
        let slice = full_text[start_b..end_b].to_string();
        LAST_MESSAGE_SELECTION.with(|cell| {
            *cell.borrow_mut() = Some((id_salt.to_string(), range, slice));
        });
    }
}

/// Replaces `range` (or `expected_selected` if char offsets shifted) inside `target` with `replacement`,
/// returning the updated character range covering `replacement`.
pub fn replace_selection_in_text(
    target: &mut String,
    range: &std::ops::Range<usize>,
    expected_selected: &str,
    replacement: &str,
) -> Option<std::ops::Range<usize>> {
    let start_b = target
        .char_indices()
        .nth(range.start)
        .map(|(i, _)| i)
        .unwrap_or(target.len());
    let end_b = target
        .char_indices()
        .nth(range.end)
        .map(|(i, _)| i)
        .unwrap_or(target.len());
    if start_b < end_b && end_b <= target.len() && &target[start_b..end_b] == expected_selected {
        target.replace_range(start_b..end_b, replacement);
        let new_end = range.start + replacement.chars().count();
        return Some(range.start..new_end);
    }
    if !expected_selected.is_empty() {
        if let Some(byte_pos) = target.find(expected_selected) {
            let char_start = target[..byte_pos].chars().count();
            target.replace_range(byte_pos..byte_pos + expected_selected.len(), replacement);
            let char_end = char_start + replacement.chars().count();
            return Some(char_start..char_end);
        }
    }
    None
}

/// Starts Collaborator listeners if needed, generates a Collaborator payload, replaces the
/// active blocked selection in-place inside Repeater/Intruder/Proxy/Decoder (matching
/// `collaborator/getting-started.html#step-4-inject-a-collaborator-payload-into-the-request`),
/// and copies the payload to the clipboard.
pub fn insert_collaborator_payload_in_place(
    app: &mut App,
    ctx: &eframe::egui::Context,
    fallback_req: &str,
    fallback_resp: &str,
) {
    collaborator::ensure_listeners_started(app);
    let payload = collaborator::generate_payloads(app, 1, app.panels.collaborator_local)
        .into_iter()
        .next()
        .unwrap_or_else(|| {
            format!(
                "{}.{}",
                app.panels.collaborator_token,
                crate::collaborator::DOMAIN
            )
        });
    ctx.copy_text(payload.clone());

    if let Some((source_id, range, selected_txt)) = latest_selection_full() {
        let mut replaced = None;
        if source_id.starts_with("repeater-req") || app.tool == app::REPEATER {
            let raw = &mut app.panels.repeater.active_mut().raw;
            if let Some(new_r) = replace_selection_in_text(raw, &range, &selected_txt, &payload) {
                replaced = Some(("repeater-req-edit", new_r));
            }
        } else if source_id.starts_with("intruder-") || app.tool == app::INTRUDER {
            let tmpl = &mut app.panels.intruder.template;
            if let Some(new_r) = replace_selection_in_text(tmpl, &range, &selected_txt, &payload) {
                replaced = Some(("intruder-positions-edit", new_r));
            }
        } else if source_id.starts_with("proxy-intercept")
            || (app.tool == app::PROXY && app.view == 0)
        {
            if let Some(sel_idx) = app.panels.proxy_panel.held_selected {
                if app
                    .panels
                    .proxy_panel
                    .held_edit
                    .as_ref()
                    .is_none_or(|(idx, _)| *idx != sel_idx)
                {
                    let seed = if !fallback_req.is_empty() {
                        fallback_req.to_string()
                    } else {
                        fallback_resp.to_string()
                    };
                    if !seed.is_empty() {
                        app.panels.proxy_panel.held_edit = Some((sel_idx, seed));
                    }
                }
            }
            if let Some((_, ref mut buf)) = app.panels.proxy_panel.held_edit {
                if let Some(new_r) = replace_selection_in_text(buf, &range, &selected_txt, &payload)
                {
                    replaced = Some(("proxy-intercept-editor", new_r));
                }
            }
        }
        if let Some((editor_id, new_range)) = replaced {
            LAST_MESSAGE_SELECTION.with(|cell| {
                *cell.borrow_mut() =
                    Some((editor_id.to_string(), new_range.clone(), payload.clone()));
            });
            set_pending_editor_cursor(editor_id, new_range);
            app.status = format!("Inserted Collaborator payload in-place: {payload}");
            return;
        }
    }

    if app.tool == app::REPEATER {
        app.panels.repeater.active_mut().raw.push_str(&payload);
        app.status = format!("Inserted Collaborator payload: {payload}");
    } else if app.tool == app::INTRUDER {
        app.panels.intruder.template.push_str(&payload);
        app.status = format!("Inserted Collaborator payload: {payload}");
    } else {
        app.status = format!("Copied Collaborator payload {payload}");
    }
}

/// Runs `op_name` (`Base64 encode`, `Base64 decode`, `URL encode`, `URL decode`, `HTML encode`,
/// `HTML decode`, `Hex encode`, `Hex decode`) on the active blocked selection, replaces it IN-PLACE
/// when the selection belongs to an editable buffer (`Repeater`, `Intruder`, `Proxy -> Intercept`, `Decoder`),
/// updates the active selection to cover the converted text, and copies the result to the clipboard.
pub fn apply_convert_selection(
    app: &mut App,
    ctx: &eframe::egui::Context,
    op_name: &str,
    fallback_req: &str,
    fallback_resp: &str,
) {
    let Some(op) = crate::logic::find_op(op_name) else {
        return;
    };
    if let Some((source_id, range, selected_txt)) = latest_selection_full() {
        let converted = (op.run)(&selected_txt)
            .or_else(|_| (op.run)(selected_txt.trim()))
            .unwrap_or_default();
        if converted.is_empty() && !selected_txt.is_empty() {
            app.status = format!("{op_name} failed on selected text");
            return;
        }
        ctx.copy_text(converted.clone());

        let mut replaced_in_editor = None;
        if source_id.starts_with("repeater-req") || app.tool == app::REPEATER {
            let raw = &mut app.panels.repeater.active_mut().raw;
            if let Some(new_r) = replace_selection_in_text(raw, &range, &selected_txt, &converted) {
                replaced_in_editor = Some(("repeater-req-edit", new_r));
            }
        } else if source_id.starts_with("intruder-") || app.tool == app::INTRUDER {
            let tmpl = &mut app.panels.intruder.template;
            if let Some(new_r) = replace_selection_in_text(tmpl, &range, &selected_txt, &converted)
            {
                replaced_in_editor = Some(("intruder-positions-edit", new_r));
            }
        } else if source_id.starts_with("proxy-intercept")
            || (app.tool == app::PROXY && app.view == 0)
        {
            if let Some(sel_idx) = app.panels.proxy_panel.held_selected {
                if app
                    .panels
                    .proxy_panel
                    .held_edit
                    .as_ref()
                    .is_none_or(|(idx, _)| *idx != sel_idx)
                {
                    let seed = if !fallback_req.is_empty() {
                        fallback_req.to_string()
                    } else {
                        fallback_resp.to_string()
                    };
                    if !seed.is_empty() {
                        app.panels.proxy_panel.held_edit = Some((sel_idx, seed));
                    }
                }
            }
            if let Some((_, ref mut buf)) = app.panels.proxy_panel.held_edit {
                if let Some(new_r) =
                    replace_selection_in_text(buf, &range, &selected_txt, &converted)
                {
                    replaced_in_editor = Some(("proxy-intercept-editor", new_r));
                }
            }
        } else if source_id.starts_with("decoder-") || app.tool == app::DECODER {
            let inp = &mut app.panels.decoder.input;
            if let Some(new_r) = replace_selection_in_text(inp, &range, &selected_txt, &converted) {
                app.panels.decoder.output = converted.clone();
                replaced_in_editor = Some(("decoder-input", new_r));
            }
        }

        if let Some((editor_id, new_range)) = replaced_in_editor {
            LAST_MESSAGE_SELECTION.with(|cell| {
                *cell.borrow_mut() =
                    Some((editor_id.to_string(), new_range.clone(), converted.clone()));
            });
            set_pending_editor_cursor(editor_id, new_range);
            app.status = format!("Applied {op_name} to selection in-place (and copied)");
        } else {
            let new_end = range.start + converted.chars().count();
            LAST_MESSAGE_SELECTION.with(|cell| {
                *cell.borrow_mut() = Some((source_id, range.start..new_end, converted.clone()));
            });
            app.panels.decoder.input = selected_txt;
            app.panels.decoder.output = converted;
            app.status = format!("Applied {op_name} to selection and copied to clipboard");
        }
    } else {
        let fallback = if !fallback_req.trim().is_empty() {
            fallback_req
        } else {
            fallback_resp
        };
        if let Ok(out) = (op.run)(fallback) {
            ctx.copy_text(out.clone());
            app.panels.decoder.output = out;
            app.status = format!("Applied {op_name} and copied to clipboard");
        }
    }
}

/// Opens a persistent right-click context menu whenever the pointer is secondary-clicked
/// anywhere inside `trigger.rect` (including selectable labels, text editors, gutters, and blank space),
/// and keeps it open across subsequent frames until dismissed or an action calls `ui.close()`.
pub fn show_persistent_context_menu(
    trigger: &eframe::egui::Response,
    add_contents: impl FnOnce(&mut eframe::egui::Ui),
) {
    let any_open = eframe::egui::Popup::is_any_open(&trigger.ctx);
    let secondary_in_rect = trigger.secondary_clicked()
        || trigger.ctx.input(|i| {
            (i.pointer
                .button_clicked(eframe::egui::PointerButton::Secondary)
                || i.pointer
                    .button_released(eframe::egui::PointerButton::Secondary))
                && i.pointer
                    .interact_pos()
                    .is_some_and(|pos| trigger.rect.contains(pos))
        });
    if !any_open && !secondary_in_rect {
        return;
    }
    eframe::egui::Popup::context_menu(trigger)
        .close_behavior(eframe::egui::PopupCloseBehavior::CloseOnClick)
        .open_memory(if secondary_in_rect {
            Some(eframe::egui::SetOpenCommand::Bool(true))
        } else {
            None
        })
        .show(add_contents);
}

/// Attaches Gulpsuite Professional's universal right-click context menu
/// (`quick-start-pro-send-to-repeater.png`, `getting-started-logger-tab-3-context-menu.png`, `context-menu.html`)
/// to any HTTP message or row widget.
pub fn attach_message_context_menu(
    app: &mut App,
    trigger: &eframe::egui::Response,
    url: &str,
    raw_request: &str,
    raw_response: &str,
) {
    show_persistent_context_menu(trigger, |ui| {
        ui.set_min_width(235.0);
        let url = url.to_string();
        let req = raw_request.to_string();
        let resp = raw_response.to_string();
        let has_req = !req.trim().is_empty();
        let has_resp = !resp.trim().is_empty();
        let host_origin = url
            .split_once("://")
            .map(|(s, r)| format!("{}://{}/", s, r.split('/').next().unwrap_or(r)))
            .unwrap_or_else(|| url.clone());

        if !url.is_empty() {
            let short_u: String = url.chars().take(48).collect();
            ui.label(eframe::egui::RichText::new(short_u).strong());
            ui.separator();
            if ui.button("Add to scope").clicked() {
                if !app.panels.target_panel.scope.contains(&host_origin) {
                    if !app.panels.target_panel.scope.trim().is_empty() {
                        app.panels.target_panel.scope.push_str(", ");
                    }
                    app.panels.target_panel.scope.push_str(&host_origin);
                }
                app.status = format!("Added {host_origin} to Target scope");
                ui.close();
            }
            if ui.button("Exclude from scope").clicked() {
                if !app.panels.target_panel.scope_exclude.contains(&host_origin) {
                    if !app.panels.target_panel.scope_exclude.trim().is_empty() {
                        app.panels.target_panel.scope_exclude.push_str(", ");
                    }
                    app.panels.target_panel.scope_exclude.push_str(&host_origin);
                }
                app.status = format!("Excluded {host_origin} from Target scope");
                ui.close();
            }
            ui.separator();
        }

        // Scan section (`Scan`, `Do passive scan`, `Do active scan`)
        if !url.is_empty() && ui.button("Scan").clicked() {
            app.panels.scanner.seed = url.clone();
            app.panels.scanner.urls_to_scan = url.clone();
            app.panels.scanner.show_launcher = true;
            app.panels.scanner.launcher_tab = 0;
            app.status = format!("Opened scan launcher for {url}");
            ui.close();
        }
        if has_resp && ui.button("Do passive scan").clicked() {
            app.passive_scan_transaction(&url, &resp);
            ui.close();
        }
        if !url.is_empty() && ui.button("Do active scan").clicked() {
            app.scan_url(&url, true);
            ui.close();
        }
        ui.separator();

        // Send to... tools (`Send to Intruder`, `Send to Repeater`, `Send to Sequencer`, `Send to Comparer`, `Send to Decoder`, `Send to Organizer`)
        if has_req && ui.button("Send to Intruder").clicked() {
            app.send_to_intruder(&url, &req);
            ui.close();
        }
        if has_req && ui.button("Send to Repeater").clicked() {
            let clean_req = req.replace('§', "");
            let target_host = if url.trim().is_empty() {
                let (head, _) = crate::analysis::split_message(&clean_req);
                head.lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("host")
                            .then(|| format!("http://{}", v.trim()))
                    })
                    .unwrap_or_else(|| "http://localhost".to_string())
            } else {
                url.clone()
            };
            app.panels.repeater.open(&target_host, &clean_req);
            app.tool = app::REPEATER;
            app.view = 0;
            app.status = "Sent to Repeater".into();
            ui.close();
        }
        if has_resp && ui.button("Send to Sequencer").clicked() {
            app.panels.sequencer.text = resp.clone();
            app.tool = app::SEQUENCER;
            app.view = 0;
            app.status = "Sent response to Sequencer".into();
            ui.close();
        }
        if has_req && ui.button("Send to Comparer (request)").clicked() {
            if app.panels.comparer.left.trim().is_empty() {
                app.panels.comparer.left = req.clone();
            } else {
                app.panels.comparer.right = req.clone();
            }
            app.tool = app::COMPARER;
            app.view = 0;
            app.status = "Sent request to Comparer".into();
            ui.close();
        }
        if has_resp && ui.button("Send to Comparer (response)").clicked() {
            if app.panels.comparer.left.trim().is_empty() {
                app.panels.comparer.left = resp.clone();
            } else {
                app.panels.comparer.right = resp.clone();
            }
            app.tool = app::COMPARER;
            app.view = 0;
            app.status = "Sent response to Comparer".into();
            ui.close();
        }
        if (has_req || has_resp) && ui.button("Send to Decoder").clicked() {
            app.panels.decoder.input = if has_req { req.clone() } else { resp.clone() };
            app.tool = app::DECODER;
            app.view = 0;
            app.status = "Sent to Decoder".into();
            ui.close();
        }
        if (has_req || has_resp) && ui.button("Send to Organizer").clicked() {
            let next = app.organizer.len() + 1;
            organizer::retain(
                app,
                organizer::OrganizerItem {
                    host: url.clone(),
                    name: format!("item-{next}"),
                    notes: String::new(),
                    request: req.clone(),
                    response: resp.clone(),
                },
            );
            app.status = "Saved to Organizer".into();
            ui.close();
        }
        ui.separator();

        // Extensions, Engagement tools & Request in browser
        ui.menu_button("Extensions", |ui| {
            if ui.button("Open in Bambda editor").clicked() {
                app.tool = app::EXTENSIONS;
                app.view = 0;
                ui.close();
            }
        });
        ui.menu_button("Engagement tools", |ui| {
            if !url.is_empty() && ui.button("Find references").clicked() {
                app.open_find_references(&url);
                ui.close();
            }
            if ui.button("Discover content").clicked() {
                app.tool = app::DISCOVER;
                app.view = 0;
                ui.close();
            }
            if ui.button("Schedule task").clicked() {
                app.show_schedule_task_modal = true;
                ui.close();
            }
            if has_req && ui.button("Generate CSRF PoC").clicked() {
                app.open_csrf_poc(&url, &req);
                ui.close();
            }
            if !url.is_empty() && ui.button("Clickbandit (Clickjacking PoC)").clicked() {
                app.open_clickbandit(&url);
                ui.close();
            }
            if ui.button("Search").clicked() {
                app.show_search = true;
                ui.close();
            }
        });
        if !url.is_empty() && ui.button("Request in browser").clicked() {
            app.open_browser_at(Some(url.to_owned()));
            ui.close();
        }
        ui.separator();

        // Request manipulation & Copy helpers
        let selected_snippet = latest_selected_text();
        if let Some(sel_txt) = &selected_snippet {
            if ui.button("Copy selection").clicked() {
                ui.ctx().copy_text(sel_txt.clone());
                app.status = format!("Copied {} selected character(s)", sel_txt.chars().count());
                ui.close();
            }
            if ui.button("Base64 encode selection").clicked() {
                apply_convert_selection(app, ui.ctx(), "Base64 encode", &req, &resp);
                ui.close();
            }
            if ui.button("Base64 decode selection").clicked() {
                apply_convert_selection(app, ui.ctx(), "Base64 decode", &req, &resp);
                ui.close();
            }
            if ui.button("URL encode selection").clicked() {
                apply_convert_selection(app, ui.ctx(), "URL encode", &req, &resp);
                ui.close();
            }
            if ui.button("URL decode selection").clicked() {
                apply_convert_selection(app, ui.ctx(), "URL decode", &req, &resp);
                ui.close();
            }
            if ui.button("Send selection to Decoder").clicked() {
                app.panels.decoder.input = sel_txt.clone();
                app.tool = app::DECODER;
                app.view = 0;
                app.status = "Sent selected text to Decoder".into();
                ui.close();
            }
            if ui.button("Send selection to Comparer").clicked() {
                if app.panels.comparer.left.trim().is_empty() {
                    app.panels.comparer.left = sel_txt.clone();
                } else {
                    app.panels.comparer.right = sel_txt.clone();
                }
                app.tool = app::COMPARER;
                app.view = 0;
                app.status = "Sent selected text to Comparer".into();
                ui.close();
            }
            ui.separator();
        }
        if has_req && ui.button("Change request method (GET ↔ POST)").clicked() {
            let toggled = crate::ui::app::Transaction::toggle_request_method(&req);
            app.panels.repeater.open(&url, &toggled);
            app.tool = app::REPEATER;
            app.view = 0;
            app.status = "Converted request method and opened in Repeater".into();
            ui.close();
        }
        ui.menu_button("Convert selection", |ui| {
            for op_name in [
                "URL encode",
                "URL decode",
                "Base64 encode",
                "Base64 decode",
                "HTML encode",
                "HTML decode",
                "Hex encode",
                "Hex decode",
            ] {
                if ui.button(op_name).clicked() {
                    apply_convert_selection(app, ui.ctx(), op_name, &req, &resp);
                    ui.close();
                }
            }
        });
        if ui.button("Insert Collaborator payload").clicked() {
            insert_collaborator_payload_in_place(app, ui.ctx(), &req, &resp);
            ui.close();
        }
        if !url.is_empty() && ui.button("Copy URL").clicked() {
            ui.ctx().copy_text(url.clone());
            app.status = "URL copied".into();
            ui.close();
        }
        if has_req && ui.button("Copy as curl command").clicked() {
            let curl = app::Transaction::to_curl_command(&url, &req);
            ui.ctx().copy_text(curl);
            app.status = "Copied as curl command".into();
            ui.close();
        }
        if has_req && ui.button("Copy as Python requests").clicked() {
            let py = app::Transaction::to_python_requests(&url, &req);
            ui.ctx().copy_text(py);
            app.status = "Copied as Python requests script".into();
            ui.close();
        }
        if has_req && ui.button("Copy as JavaScript fetch()").clicked() {
            let js = app::Transaction::to_javascript_fetch(&url, &req);
            ui.ctx().copy_text(js);
            app.status = "Copied as JavaScript fetch() snippet".into();
            ui.close();
        }
        if has_resp && ui.button("Copy links").clicked() {
            let links = crate::scanner::crawler::links(&resp, &url);
            ui.ctx().copy_text(links.join("\n"));
            app.status = format!("Copied {} link(s) to clipboard", links.len());
            ui.close();
        }
        if has_req && ui.button("Copy request").clicked() {
            ui.ctx().copy_text(req);
            app.status = "Request copied".into();
            ui.close();
        }
        if has_resp && ui.button("Copy response").clicked() {
            ui.ctx().copy_text(resp);
            app.status = "Response copied".into();
            ui.close();
        }
        ui.separator();

        if !url.is_empty() && ui.button("Record an issue › Create an issue").clicked() {
            app.panels.scanner.manual_issue_service = url.clone();
            app.panels.scanner.show_manual_issue_modal = true;
            ui.close();
        }
        if ui.button("Report issues…").clicked() {
            app.panels.scanner.report_host_filter.clear();
            app.panels.scanner.show_report_wizard = true;
            ui.close();
        }
    });
}

fn is_meaningful_decode(op_name: &str, input: &str, output: &str) -> bool {
    if output.is_empty() || output == input {
        return false;
    }
    if output
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
    {
        return false;
    }
    match op_name {
        "URL decode" => input.contains('%') || input.contains('+'),
        "HTML decode" => input.contains('&') && input.contains(';'),
        "Base64 decode" | "Base64 URL-safe decode" => input.ends_with('=') || input.len() >= 16,
        "Hex decode" => input.len() >= 12 && !input.chars().all(|c| c.is_ascii_digit()),
        _ => false,
    }
}

fn auto_decode_value(val: &str) -> String {
    let mut cur = val.to_string();
    for _ in 0..3 {
        let Some(op_name) = crate::logic::magic_decode(&cur) else {
            break;
        };
        let Some(op) = crate::logic::find_op(op_name) else {
            break;
        };
        let Ok(next) = (op.run)(&cur) else { break };
        if !is_meaningful_decode(op_name, &cur, &next) {
            break;
        }
        cur = next;
    }
    cur
}

/// Returns each auto-decoded step `(encoding_label, decoded_value)` in order (up to 3 steps),
/// matching Gulp's multi-step `Decoded from: [URL encoding / Base64 / HTML / ASCII hex]` chain
/// (`inspector-cookie-decoding.png`).
pub fn decode_chain_steps(val: &str) -> Vec<(String, String)> {
    let mut steps = Vec::new();
    let mut cur = val.to_string();
    for _ in 0..3 {
        let Some(op_name) = crate::logic::magic_decode(&cur) else {
            break;
        };
        let Some(op) = crate::logic::find_op(op_name) else {
            break;
        };
        let Ok(next) = (op.run)(&cur) else { break };
        if !is_meaningful_decode(op_name, &cur, &next) {
            break;
        }
        let label = match op_name {
            "URL decode" => "URL encoding",
            "Base64 decode" | "Base64 URL-safe decode" => "Base64",
            "HTML decode" => "HTML",
            "Hex decode" => "ASCII hex",
            other => other,
        };
        steps.push((label.to_string(), next.clone()));
        cur = next;
    }
    steps
}

/// Re-encodes an edited decoded value back through the inverse of `steps` in reverse order.
pub fn reencode_chain(decoded_edit: &str, steps: &[(String, String)]) -> String {
    let mut cur = decoded_edit.to_string();
    for (label, _) in steps.iter().rev() {
        let inv_op = match label.as_str() {
            "URL encoding" => "URL encode",
            "Base64" => "Base64 encode",
            "HTML" => "HTML encode",
            "ASCII hex" => "Hex encode",
            _ => continue,
        };
        if let Some(op) = crate::logic::find_op(inv_op) {
            if let Ok(next) = (op.run)(&cur) {
                cur = next;
            }
        }
    }
    cur
}

/// Paints Gulp's 16x16 `resources/Media/svg/inspector.svg` icon (spy fedora hat + glasses).
pub fn paint_inspector_icon(ui: &mut Ui, color: eframe::egui::Color32) {
    use eframe::egui::{Pos2, Sense, Shape, Stroke, Vec2, pos2};
    let (rect, _) = ui.allocate_exact_size(Vec2::new(14.0, 14.0), Sense::hover());
    let painter = ui.painter_at(rect);
    let u = rect.width() / 16.0;
    let p = |x: f32, y: f32| -> Pos2 { pos2(rect.min.x + x * u, rect.min.y + y * u) };
    // Hat crown
    painter.add(Shape::convex_polygon(
        vec![p(3.5, 7.2), p(5.5, 2.2), p(8.0, 3.0), p(10.5, 2.2), p(12.5, 7.2)],
        color,
        Stroke::NONE,
    ));
    // Hat brim
    painter.line_segment([p(1.2, 8.0), p(14.8, 8.0)], Stroke::new(1.6 * u, color));
    // Glasses left & right lenses + bridge
    painter.circle_stroke(p(5.2, 11.8), 2.1 * u, Stroke::new(1.3 * u, color));
    painter.circle_stroke(p(10.8, 11.8), 2.1 * u, Stroke::new(1.3 * u, color));
    painter.line_segment([p(7.3, 11.6), p(8.7, 11.6)], Stroke::new(1.3 * u, color));
}

/// Paints Gulp's 16x16 `resources/Media/svg/notes.svg` icon (lined document sheet).
pub fn paint_notes_icon(ui: &mut Ui, color: eframe::egui::Color32) {
    use eframe::egui::{Pos2, Rect, Sense, Stroke, StrokeKind, Vec2, pos2};
    let (rect, _) = ui.allocate_exact_size(Vec2::new(14.0, 14.0), Sense::hover());
    let painter = ui.painter_at(rect);
    let u = rect.width() / 16.0;
    let p = |x: f32, y: f32| -> Pos2 { pos2(rect.min.x + x * u, rect.min.y + y * u) };
    let sheet = Rect::from_min_max(p(2.5, 1.8), p(13.5, 14.2));
    painter.rect_stroke(sheet, 1.2 * u, Stroke::new(1.3 * u, color), StrokeKind::Inside);
    painter.line_segment([p(5.0, 5.5), p(11.0, 5.5)], Stroke::new(1.2 * u, color));
    painter.line_segment([p(5.0, 8.2), p(11.0, 8.2)], Stroke::new(1.2 * u, color));
    painter.line_segment([p(5.0, 10.9), p(9.0, 10.9)], Stroke::new(1.2 * u, color));
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum InspectorCategory {
    #[default]
    QueryParam,
    BodyParam,
    Cookie,
    ReqHeader,
    RespHeader,
}

impl InspectorCategory {
    fn title(self) -> &'static str {
        match self {
            Self::QueryParam => "Request query parameter",
            Self::BodyParam => "Request body parameter",
            Self::Cookie => "Request cookie",
            Self::ReqHeader => "Request header",
            Self::RespHeader => "Response header",
        }
    }
}

#[derive(Clone, Default)]
struct InspectorDrillState {
    open: bool,
    cat: InspectorCategory,
    index: usize,
    name_draft: String,
    value_draft: String,
    decoded_draft: String,
    manual_format: usize,
    expand_all: Option<bool>,
}

fn rebuild_http_request(
    raw_request: &str,
    method: &str,
    path: &str,
    proto: &str,
    query_params: &[(String, String)],
    body_params: Option<&[(String, String)]>,
    req_headers: &[(String, String)],
) -> String {
    let (_, req_body) = crate::analysis::split_message(raw_request);
    let query_part = if query_params.is_empty() {
        String::new()
    } else {
        let joined: Vec<String> = query_params
            .iter()
            .map(|(k, v)| {
                if v.is_empty() {
                    k.clone()
                } else {
                    format!("{k}={v}")
                }
            })
            .collect();
        format!("?{}", joined.join("&"))
    };
    let clean_path = if path.is_empty() { "/" } else { path };
    let mut out = format!("{method} {clean_path}{query_part} {proto}\r\n");
    let body_out = if let Some(bp) = body_params {
        bp.iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&")
    } else {
        req_body.to_string()
    };
    for (k, v) in req_headers {
        if k.eq_ignore_ascii_case("content-length") {
            out.push_str(&format!("{k}: {}\r\n", body_out.len()));
        } else {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str("\r\n");
    out.push_str(&body_out);
    out
}

fn sync_cookies_into_headers(
    req_headers: &mut Vec<(String, String)>,
    cookies: &[(String, String)],
) {
    let cookie_val = cookies
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    if let Some((_, val)) = req_headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
    {
        *val = cookie_val;
    } else if !cookie_val.is_empty() {
        req_headers.push(("Cookie".to_string(), cookie_val));
    }
}

/// Gulpsuite Professional Dockable Right/Left Side Panel (`Inspector` | `Notes`):
/// Matches `inspector.png`, `inspector-cookie-decoding.png`, `inspector-edit-cookie.png`,
/// and `inspector-selector-widget.png`.
pub fn draw_inspector_and_notes_sidebar(
    ui: &mut Ui,
    theme: &Theme,
    id: &str,
    raw_request: &mut String,
    raw_response: &str,
    notes: &mut String,
    active_tab: &mut usize,
    dock_left: &mut bool,
    collapsed: &mut bool,
) {
    draw_inspector_sidebar(
        ui, theme, id, raw_request, raw_response, notes, active_tab, dock_left, collapsed, false,
    );
}

/// The same side panel for a message that is a record rather than a draft (an audit item's base
/// request): every section can still be opened, drilled into and decoded, but nothing edits it.
pub fn draw_inspector_and_notes_sidebar_read_only(
    ui: &mut Ui,
    theme: &Theme,
    id: &str,
    raw_request: &str,
    raw_response: &str,
    notes: &mut String,
    active_tab: &mut usize,
    dock_left: &mut bool,
    collapsed: &mut bool,
) {
    let mut request = raw_request.to_owned();
    draw_inspector_sidebar(
        ui, theme, id, &mut request, raw_response, notes, active_tab, dock_left, collapsed, true,
    );
    debug_assert_eq!(request, raw_request, "read-only Inspector must not rewrite the request");
}

#[allow(clippy::too_many_arguments)]
fn draw_inspector_sidebar(
    ui: &mut Ui,
    theme: &Theme,
    id: &str,
    raw_request: &mut String,
    raw_response: &str,
    notes: &mut String,
    active_tab: &mut usize,
    dock_left: &mut bool,
    collapsed: &mut bool,
    locked: bool,
) {
    use eframe::egui::{Color32, RichText, Sense, Stroke, StrokeKind, Vec2};
    let orange = Color32::from_rgb(0xFF, 0x66, 0x33);
    let border_col = theme.color("ui.border.default");
    let header_bg = theme.color("ui.background.1");
    let body_bg = theme.color("ui.background.0");
    let state_id = ui.make_persistent_id((id, "insp-drill-state"));
    let mut drill = ui
        .ctx()
        .data_mut(|d| d.get_temp::<InspectorDrillState>(state_id))
        .unwrap_or_default();

    // Top tab strip: [ Inspector ] [ Notes ] ................. [ |▤ | ▤| ] [ ⊟ ] [ ⊞ ] [ × ]
    eframe::egui::Frame::new()
        .fill(header_bg)
        .inner_margin(eframe::egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                for (idx, label) in [(0usize, "Inspector"), (1usize, "Notes")] {
                    let selected = *active_tab == idx;
                    let text_col = if selected {
                        orange
                    } else {
                        theme.color("ui.text.body")
                    };
                    let resp = ui
                        .horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if idx == 0 {
                                paint_inspector_icon(ui, text_col);
                            } else {
                                paint_notes_icon(ui, text_col);
                            }
                            ui.add(
                                eframe::egui::Button::new(
                                    RichText::new(label).size(12.0).strong().color(text_col),
                                )
                                .frame(false),
                            )
                        })
                        .inner;
                    if selected {
                        let r = resp.rect;
                        ui.painter().line_segment(
                            [
                                eframe::egui::pos2(r.left() - 16.0, r.bottom() + 3.0),
                                eframe::egui::pos2(r.right() + 2.0, r.bottom() + 3.0),
                            ],
                            Stroke::new(2.5, orange),
                        );
                    }
                    if resp.clicked() {
                        *active_tab = idx;
                    }
                }

                ui.with_layout(
                    eframe::egui::Layout::right_to_left(eframe::egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 3.0;
                        ui.spacing_mut().button_padding = eframe::egui::Vec2::new(6.0, 2.0);
                        if ui
                            .small_button("×")
                            .on_hover_text("Collapse side panel")
                            .clicked()
                        {
                            *collapsed = true;
                        }
                        if *active_tab == 0 && !drill.open {
                            if ui
                                .small_button("⊟")
                                .on_hover_text("Collapse all Inspector sections")
                                .clicked()
                            {
                                drill.expand_all = Some(false);
                            }
                            if ui
                                .small_button("⊞")
                                .on_hover_text("Expand all Inspector sections")
                                .clicked()
                            {
                                drill.expand_all = Some(true);
                            }
                        }
                        let dock_label = if *dock_left { "▤|" } else { "|▤" };
                        if ui
                            .small_button(dock_label)
                            .on_hover_text(if *dock_left {
                                "Move side panel to right"
                            } else {
                                "Move side panel to left"
                            })
                            .clicked()
                        {
                            *dock_left = !*dock_left;
                        }
                    },
                );
            });
        });
    ui.separator();

    if *active_tab == 1 {
        // Notes tab
        eframe::egui::Frame::new()
            .fill(body_bg)
            .inner_margin(eframe::egui::Margin::symmetric(8, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Request & Tab Notes")
                            .size(12.0)
                            .strong()
                            .color(theme.color("ui.text.heading")),
                    );
                    ui.with_layout(
                        eframe::egui::Layout::right_to_left(eframe::egui::Align::Center),
                        |ui| {
                            if !notes.is_empty() && ui.small_button("Clear").clicked() {
                                notes.clear();
                            }
                            muted(ui, theme, &format!("{} chars", notes.len()));
                        },
                    );
                });
                ui.add_space(4.0);
                let avail_h = (ui.available_height() - 12.0).max(120.0);
                eframe::egui::ScrollArea::vertical()
                    .id_salt((id, "notes-scroll"))
                    .max_height(avail_h)
                    .show(ui, |ui| {
                        ui.add_sized(
                            [ui.available_width(), avail_h.max(180.0)],
                            eframe::egui::TextEdit::multiline(notes)
                                .hint_text(
                                    "Add notes to record observations, payloads, or findings for this request…",
                                ),
                        );
                    });
            });
        ui.ctx().data_mut(|d| d.insert_temp(state_id, drill));
        return;
    }

    // Parse HTTP request & response for Inspector
    let (req_head, req_body) = crate::analysis::split_message(raw_request);
    let (resp_head, _) = crate::analysis::split_message(raw_response);
    let mut req_lines = req_head.lines();
    let first_line = req_lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let uri = parts.next().unwrap_or("/");
    let proto = parts.next().unwrap_or("HTTP/1.1").to_string();
    let (path_str, query_str) = uri.split_once('?').unwrap_or((uri, ""));
    let path = path_str.to_string();

    let mut query_params: Vec<(String, String)> = query_str
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (k.to_string(), v.to_string())
        })
        .collect();

    let is_urlencoded_body = (!req_body.trim().is_empty()
        && req_body.contains('=')
        && !req_body.trim_start().starts_with('{')
        && !req_body.trim_start().starts_with('<'))
        || req_head
            .to_ascii_lowercase()
            .contains("application/x-www-form-urlencoded");
    let mut body_params: Vec<(String, String)> = if is_urlencoded_body {
        req_body
            .trim()
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|pair| {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                (k.to_string(), v.to_string())
            })
            .collect()
    } else {
        Vec::new()
    };

    let mut req_headers: Vec<(String, String)> = Vec::new();
    let mut req_cookies: Vec<(String, String)> = Vec::new();
    for line in req_lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_trim = k.trim().to_string();
            let v_trim = v.trim().to_string();
            if k_trim.eq_ignore_ascii_case("cookie") {
                for pair in v_trim.split(';') {
                    let pair = pair.trim();
                    if !pair.is_empty() {
                        let (ck, cv) = pair.split_once('=').unwrap_or((pair, ""));
                        req_cookies.push((ck.trim().to_string(), cv.trim().to_string()));
                    }
                }
            }
            req_headers.push((k_trim, v_trim));
        }
    }

    let resp_headers: Vec<(String, String)> = resp_head
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    let req_body_owned = req_body.to_string();

    eframe::egui::Frame::new()
        .fill(body_bg)
        .inner_margin(eframe::egui::Margin::symmetric(8, 6))
        .show(ui, |ui| {
            let avail_h = (ui.available_height() - 6.0).max(140.0);
            eframe::egui::ScrollArea::vertical()
                .id_salt((id, "inspector-sidebar-scroll"))
                .max_height(avail_h)
                .show(ui, |ui| {
                    // Drill-down editor view (`inspector-edit-cookie.png` / `inspector-cookie-decoding.png`)
                    if drill.open {
                        let items_len = match drill.cat {
                            InspectorCategory::QueryParam => query_params.len(),
                            InspectorCategory::BodyParam => body_params.len(),
                            InspectorCategory::Cookie => req_cookies.len(),
                            InspectorCategory::ReqHeader => req_headers.len(),
                            InspectorCategory::RespHeader => resp_headers.len(),
                        };
                        ui.horizontal(|ui| {
                            if ui.button("‹ Back to all items").clicked() {
                                drill.open = false;
                            }
                            ui.with_layout(
                                eframe::egui::Layout::right_to_left(eframe::egui::Align::Center),
                                |ui| {
                                    if ui
                                        .add_enabled(
                                            drill.index + 1 < items_len,
                                            eframe::egui::Button::new("›").small(),
                                        )
                                        .on_hover_text("Next item")
                                        .clicked()
                                    {
                                        drill.index += 1;
                                        if let Some((n, v)) = get_cat_item(
                                            drill.cat,
                                            drill.index,
                                            &query_params,
                                            &body_params,
                                            &req_cookies,
                                            &req_headers,
                                            &resp_headers,
                                        ) {
                                            drill.name_draft = n;
                                            drill.value_draft = v.clone();
                                            drill.decoded_draft = auto_decode_value(&v);
                                        }
                                    }
                                    if ui
                                        .add_enabled(
                                            drill.index > 0,
                                            eframe::egui::Button::new("‹").small(),
                                        )
                                        .on_hover_text("Previous item")
                                        .clicked()
                                    {
                                        drill.index -= 1;
                                        if let Some((n, v)) = get_cat_item(
                                            drill.cat,
                                            drill.index,
                                            &query_params,
                                            &body_params,
                                            &req_cookies,
                                            &req_headers,
                                            &resp_headers,
                                        ) {
                                            drill.name_draft = n;
                                            drill.value_draft = v.clone();
                                            drill.decoded_draft = auto_decode_value(&v);
                                        }
                                    }
                                },
                            );
                        });
                        ui.separator();
                        ui.label(
                            RichText::new(drill.cat.title())
                                .size(12.5)
                                .strong()
                                .color(theme.color("ui.text.heading")),
                        );
                        ui.add_space(4.0);

                        let read_only = locked || drill.cat == InspectorCategory::RespHeader;
                        ui.label(RichText::new("Name").size(11.0).strong());
                        ui.add_enabled(
                            !read_only,
                            eframe::egui::TextEdit::singleline(&mut drill.name_draft)
                                .font(eframe::egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY),
                        );
                        ui.add_space(6.0);

                        ui.label(RichText::new("Value").size(11.0).strong());
                        let val_changed = ui
                            .add_enabled(
                                !read_only,
                                eframe::egui::TextEdit::multiline(&mut drill.value_draft)
                                    .font(eframe::egui::TextStyle::Monospace)
                                    .desired_rows(3)
                                    .desired_width(f32::INFINITY),
                            )
                            .changed();
                        if val_changed {
                            drill.decoded_draft = auto_decode_value(&drill.value_draft);
                        }

                        let chain = decode_chain_steps(&drill.value_draft);
                        if !chain.is_empty() {
                            for (step_idx, (fmt_name, step_val)) in chain.iter().enumerate() {
                                ui.add_space(6.0);
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new("Decoded from")
                                            .size(11.0)
                                            .strong()
                                            .color(theme.color("ui.text.secondary")),
                                    );
                                    eframe::egui::Frame::new()
                                        .fill(theme.color("ui.background.2"))
                                        .corner_radius(3.0)
                                        .inner_margin(eframe::egui::Margin::symmetric(6, 2))
                                        .show(ui, |ui| {
                                            ui.label(RichText::new(fmt_name).size(11.0).strong());
                                        });
                                });
                                if step_idx + 1 < chain.len() {
                                    let mut preview = step_val.clone();
                                    ui.add_enabled(
                                        false,
                                        eframe::egui::TextEdit::multiline(&mut preview)
                                            .font(eframe::egui::TextStyle::Monospace)
                                            .desired_rows(2)
                                            .desired_width(f32::INFINITY),
                                    );
                                } else {
                                    let dec_changed = ui
                                        .add_enabled(
                                            !read_only,
                                            eframe::egui::TextEdit::multiline(
                                                &mut drill.decoded_draft,
                                            )
                                            .font(eframe::egui::TextStyle::Monospace)
                                            .desired_rows(3)
                                            .desired_width(f32::INFINITY),
                                        )
                                        .changed();
                                    if dec_changed && !read_only {
                                        drill.value_draft =
                                            reencode_chain(&drill.decoded_draft, &chain);
                                    }
                                }
                            }
                        } else {
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Decoded from")
                                        .size(11.0)
                                        .color(theme.color("ui.text.secondary")),
                                );
                                eframe::egui::ComboBox::from_id_salt((id, "insp-manual-fmt"))
                                    .selected_text(
                                        ["Auto", "URL encoding", "Base64", "HTML", "ASCII hex"]
                                            [drill.manual_format.min(4)],
                                    )
                                    .show_ui(ui, |ui| {
                                        for (fi, fl) in [
                                            "Auto",
                                            "URL encoding",
                                            "Base64",
                                            "HTML",
                                            "ASCII hex",
                                        ]
                                        .iter()
                                        .enumerate()
                                        {
                                            ui.selectable_value(&mut drill.manual_format, fi, *fl);
                                        }
                                    });
                            });
                            let dec_changed = ui
                                .add_enabled(
                                    !read_only,
                                    eframe::egui::TextEdit::multiline(&mut drill.decoded_draft)
                                        .font(eframe::egui::TextStyle::Monospace)
                                        .desired_rows(2)
                                        .desired_width(f32::INFINITY),
                                )
                                .changed();
                            if dec_changed && !read_only {
                                let op_id = match drill.manual_format {
                                    1 => Some("URL encode"),
                                    2 => Some("Base64 encode"),
                                    3 => Some("HTML encode"),
                                    4 => Some("Hex encode"),
                                    _ => None,
                                };
                                if let Some(op_id) = op_id.and_then(crate::logic::find_op) {
                                    if let Ok(enc) = (op_id.run)(&drill.decoded_draft) {
                                        drill.value_draft = enc;
                                    }
                                } else {
                                    drill.value_draft = drill.decoded_draft.clone();
                                }
                            }
                        }

                        if !read_only {
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                if crate::ui::app::primary_button(ui, theme, "Apply changes")
                                    .clicked()
                                {
                                    match drill.cat {
                                        InspectorCategory::QueryParam => {
                                            if let Some(slot) = query_params.get_mut(drill.index) {
                                                *slot = (
                                                    drill.name_draft.clone(),
                                                    drill.value_draft.clone(),
                                                );
                                            }
                                            *raw_request = rebuild_http_request(
                                                raw_request,
                                                &method,
                                                &path,
                                                &proto,
                                                &query_params,
                                                if is_urlencoded_body {
                                                    Some(&body_params)
                                                } else {
                                                    None
                                                },
                                                &req_headers,
                                            );
                                        }
                                        InspectorCategory::BodyParam => {
                                            if let Some(slot) = body_params.get_mut(drill.index) {
                                                *slot = (
                                                    drill.name_draft.clone(),
                                                    drill.value_draft.clone(),
                                                );
                                            }
                                            *raw_request = rebuild_http_request(
                                                raw_request,
                                                &method,
                                                &path,
                                                &proto,
                                                &query_params,
                                                Some(&body_params),
                                                &req_headers,
                                            );
                                        }
                                        InspectorCategory::Cookie => {
                                            if let Some(slot) = req_cookies.get_mut(drill.index) {
                                                *slot = (
                                                    drill.name_draft.clone(),
                                                    drill.value_draft.clone(),
                                                );
                                            }
                                            sync_cookies_into_headers(
                                                &mut req_headers,
                                                &req_cookies,
                                            );
                                            *raw_request = rebuild_http_request(
                                                raw_request,
                                                &method,
                                                &path,
                                                &proto,
                                                &query_params,
                                                if is_urlencoded_body {
                                                    Some(&body_params)
                                                } else {
                                                    None
                                                },
                                                &req_headers,
                                            );
                                        }
                                        InspectorCategory::ReqHeader => {
                                            if let Some(slot) = req_headers.get_mut(drill.index) {
                                                *slot = (
                                                    drill.name_draft.clone(),
                                                    drill.value_draft.clone(),
                                                );
                                            }
                                            *raw_request = rebuild_http_request(
                                                raw_request,
                                                &method,
                                                &path,
                                                &proto,
                                                &query_params,
                                                if is_urlencoded_body {
                                                    Some(&body_params)
                                                } else {
                                                    None
                                                },
                                                &req_headers,
                                            );
                                        }
                                        InspectorCategory::RespHeader => {}
                                    }
                                    drill.open = false;
                                }
                                if ui.button("Cancel").clicked() {
                                    drill.open = false;
                                }
                            });
                        }
                        return;
                    }

                    // 1. Selection widget (`inspector-selector-widget.png`)
                    let active_sel = LAST_MESSAGE_SELECTION.with(|cell| {
                        cell.borrow().as_ref().and_then(|(_, range, full)| {
                            let s = full.get(range.clone()).unwrap_or_default().to_string();
                            (!s.is_empty()).then_some(s)
                        })
                    });
                    if let Some(sel_text) = active_sel {
                        draw_inspector_section_header(
                            ui,
                            theme,
                            (id, "sec-selection"),
                            "Selection",
                            Some(sel_text.chars().count()),
                            true,
                            drill.expand_all,
                            |ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "Selected text ({} chars)",
                                        sel_text.len()
                                    ))
                                    .size(11.0)
                                    .color(theme.color("ui.text.secondary")),
                                );
                                let mut sel_preview = sel_text.clone();
                                ui.add(
                                    eframe::egui::TextEdit::multiline(&mut sel_preview)
                                        .font(eframe::egui::TextStyle::Monospace)
                                        .desired_rows(2)
                                        .desired_width(f32::INFINITY),
                                );
                                let steps = decode_chain_steps(&sel_text);
                                for (fmt_label, dec_val) in &steps {
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new("Decoded from")
                                                .size(11.0)
                                                .color(theme.color("ui.text.secondary")),
                                        );
                                        ui.label(RichText::new(fmt_label).size(11.0).strong());
                                    });
                                    let mut dec_copy = dec_val.clone();
                                    ui.add(
                                        eframe::egui::TextEdit::multiline(&mut dec_copy)
                                            .font(eframe::egui::TextStyle::Monospace)
                                            .desired_rows(2)
                                            .desired_width(f32::INFINITY),
                                    );
                                }
                            },
                        );
                    }

                    // 2. Request Attributes section
                    draw_inspector_section_header(
                        ui,
                        theme,
                        (id, "sec-req-attrs"),
                        "Request Attributes",
                        None,
                        true,
                        drill.expand_all,
                        |ui| {
                            if locked {
                                ui.disable();
                            }
                            let mut edit_method = method.clone();
                            let mut edit_path = path.clone();
                            let mut edit_proto = proto.clone();
                            let mut attr_changed = false;
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Protocol").size(11.0).strong());
                                for p_opt in ["HTTP/1.1", "HTTP/2"] {
                                    let active = edit_proto.eq_ignore_ascii_case(p_opt);
                                    if ui.selectable_label(active, p_opt).clicked() && !active {
                                        edit_proto = p_opt.to_string();
                                        attr_changed = true;
                                    }
                                }
                            });
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Method ").size(11.0).strong());
                                eframe::egui::ComboBox::from_id_salt((id, "insp-attr-method"))
                                    .selected_text(&edit_method)
                                    .width(96.0)
                                    .show_ui(ui, |ui| {
                                        for m_opt in
                                            ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"]
                                        {
                                            if ui
                                                .selectable_value(
                                                    &mut edit_method,
                                                    m_opt.to_string(),
                                                    m_opt,
                                                )
                                                .changed()
                                            {
                                                attr_changed = true;
                                            }
                                        }
                                    });
                            });
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Path     ").size(11.0).strong());
                                if ui
                                    .add(
                                        eframe::egui::TextEdit::singleline(&mut edit_path)
                                            .font(eframe::egui::TextStyle::Monospace)
                                            .desired_width(f32::INFINITY),
                                    )
                                    .changed()
                                {
                                    attr_changed = true;
                                }
                            });
                            if edit_proto.eq_ignore_ascii_case("HTTP/2") {
                                let host_val = req_headers
                                    .iter()
                                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                                    .map(|(_, v)| v.clone())
                                    .unwrap_or_default();
                                ui.add_space(2.0);
                                ui.label(
                                    RichText::new(format!(
                                        "HTTP/2 Pseudo-Headers: :method={edit_method}  :scheme=https  :authority={host_val}  :path={edit_path}"
                                    ))
                                    .size(10.5)
                                    .monospace()
                                    .color(theme.color("ui.text.secondary")),
                                );
                            }
                            if attr_changed {
                                *raw_request = rebuild_http_request(
                                    raw_request,
                                    &edit_method,
                                    &edit_path,
                                    &edit_proto,
                                    &query_params,
                                    if is_urlencoded_body {
                                        Some(&body_params)
                                    } else {
                                        None
                                    },
                                    &req_headers,
                                );
                            }
                        },
                    );

                    // 2b. GraphQL Query & Variables Inspector (`working-with-graphql.html`)
                    if req_body_owned.trim_start().starts_with('{')
                        && req_body_owned.contains("\"query\"")
                    {
                        if let Ok(mut gql_json) =
                            serde_json::from_str::<serde_json::Value>(req_body_owned.trim())
                        {
                            let mut gql_query = gql_json
                                .get("query")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let mut gql_op = gql_json
                                .get("operationName")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let mut gql_vars = gql_json
                                .get("variables")
                                .map(|v| {
                                    serde_json::to_string_pretty(v)
                                        .unwrap_or_else(|_| "{}".into())
                                })
                                .unwrap_or_else(|| "{}".into());
                            let mut gql_changed = false;
                            draw_inspector_section_header(
                                ui,
                                theme,
                                (id, "sec-graphql"),
                                "GraphQL",
                                None,
                                true,
                                drill.expand_all,
                                |ui| {
                                    if locked {
                                        ui.disable();
                                    }
                                    ui.label(RichText::new("Operation Name").size(11.0).strong());
                                    if ui
                                        .add(
                                            eframe::egui::TextEdit::singleline(&mut gql_op)
                                                .font(eframe::egui::TextStyle::Monospace)
                                                .desired_width(f32::INFINITY),
                                        )
                                        .changed()
                                    {
                                        gql_changed = true;
                                    }
                                    ui.label(RichText::new("Query").size(11.0).strong());
                                    if ui
                                        .add(
                                            eframe::egui::TextEdit::multiline(&mut gql_query)
                                                .font(eframe::egui::TextStyle::Monospace)
                                                .desired_rows(4)
                                                .desired_width(f32::INFINITY),
                                        )
                                        .changed()
                                    {
                                        gql_changed = true;
                                    }
                                    ui.label(RichText::new("Variables (JSON)").size(11.0).strong());
                                    if ui
                                        .add(
                                            eframe::egui::TextEdit::multiline(&mut gql_vars)
                                                .font(eframe::egui::TextStyle::Monospace)
                                                .desired_rows(3)
                                                .desired_width(f32::INFINITY),
                                        )
                                        .changed()
                                    {
                                        gql_changed = true;
                                    }
                                },
                            );
                            if gql_changed {
                                if let Some(obj) = gql_json.as_object_mut() {
                                    obj.insert(
                                        "query".into(),
                                        serde_json::Value::String(gql_query),
                                    );
                                    if !gql_op.trim().is_empty() {
                                        obj.insert(
                                            "operationName".into(),
                                            serde_json::Value::String(gql_op),
                                        );
                                    }
                                    if let Ok(parsed_vars) =
                                        serde_json::from_str::<serde_json::Value>(&gql_vars)
                                    {
                                        obj.insert("variables".into(), parsed_vars);
                                    }
                                }
                                if let Ok(new_body) = serde_json::to_string(&gql_json) {
                                    let (head, _) = crate::analysis::split_message(raw_request);
                                    let updated_req = format!("{head}\r\n\r\n{new_body}");
                                    *raw_request = rebuild_http_request(
                                        &updated_req,
                                        &method,
                                        &path,
                                        &proto,
                                        &query_params,
                                        None,
                                        &req_headers,
                                    );
                                }
                            }
                        }
                    }

                    // 3. Request Query Parameters
                    let mut delete_query: Option<usize> = None;
                    let mut add_query = false;
                    draw_inspector_section_header(
                        ui,
                        theme,
                        (id, "sec-query-params"),
                        "Request Query Parameters",
                        Some(query_params.len()),
                        !query_params.is_empty(),
                        drill.expand_all,
                        |ui| {
                            draw_inspector_kv_table(
                                ui,
                                theme,
                                (id, "tbl-query"),
                                &query_params,
                                !locked,
                                &mut |idx| {
                                    if let Some((n, v)) = query_params.get(idx) {
                                        drill.open = true;
                                        drill.cat = InspectorCategory::QueryParam;
                                        drill.index = idx;
                                        drill.name_draft = n.clone();
                                        drill.value_draft = v.clone();
                                        drill.decoded_draft = auto_decode_value(v);
                                    }
                                },
                                &mut |idx| delete_query = Some(idx),
                            );
                            if !locked && ui.small_button("+ Add query parameter").clicked() {
                                add_query = true;
                            }
                        },
                    );
                    if let Some(idx) = delete_query {
                        if idx < query_params.len() {
                            query_params.remove(idx);
                            *raw_request = rebuild_http_request(
                                raw_request,
                                &method,
                                &path,
                                &proto,
                                &query_params,
                                if is_urlencoded_body {
                                    Some(&body_params)
                                } else {
                                    None
                                },
                                &req_headers,
                            );
                        }
                    }
                    if add_query {
                        query_params.push(("param".into(), "value".into()));
                        let idx = query_params.len() - 1;
                        *raw_request = rebuild_http_request(
                            raw_request,
                            &method,
                            &path,
                            &proto,
                            &query_params,
                            if is_urlencoded_body {
                                Some(&body_params)
                            } else {
                                None
                            },
                            &req_headers,
                        );
                        drill.open = true;
                        drill.cat = InspectorCategory::QueryParam;
                        drill.index = idx;
                        drill.name_draft = "param".into();
                        drill.value_draft = "value".into();
                        drill.decoded_draft = "value".into();
                    }

                    // 4. Request Body Parameters
                    let mut delete_body: Option<usize> = None;
                    let mut add_body = false;
                    draw_inspector_section_header(
                        ui,
                        theme,
                        (id, "sec-body-params"),
                        "Request Body Parameters",
                        Some(body_params.len()),
                        !body_params.is_empty(),
                        drill.expand_all,
                        |ui| {
                            draw_inspector_kv_table(
                                ui,
                                theme,
                                (id, "tbl-body"),
                                &body_params,
                                !locked,
                                &mut |idx| {
                                    if let Some((n, v)) = body_params.get(idx) {
                                        drill.open = true;
                                        drill.cat = InspectorCategory::BodyParam;
                                        drill.index = idx;
                                        drill.name_draft = n.clone();
                                        drill.value_draft = v.clone();
                                        drill.decoded_draft = auto_decode_value(v);
                                    }
                                },
                                &mut |idx| delete_body = Some(idx),
                            );
                            if !locked && ui.small_button("+ Add body parameter").clicked() {
                                add_body = true;
                            }
                        },
                    );
                    if let Some(idx) = delete_body {
                        if idx < body_params.len() {
                            body_params.remove(idx);
                            *raw_request = rebuild_http_request(
                                raw_request,
                                &method,
                                &path,
                                &proto,
                                &query_params,
                                Some(&body_params),
                                &req_headers,
                            );
                        }
                    }
                    if add_body {
                        body_params.push(("param".into(), "value".into()));
                        let idx = body_params.len() - 1;
                        *raw_request = rebuild_http_request(
                            raw_request,
                            &method,
                            &path,
                            &proto,
                            &query_params,
                            Some(&body_params),
                            &req_headers,
                        );
                        drill.open = true;
                        drill.cat = InspectorCategory::BodyParam;
                        drill.index = idx;
                        drill.name_draft = "param".into();
                        drill.value_draft = "value".into();
                        drill.decoded_draft = "value".into();
                    }

                    // 5. Request Cookies
                    let mut delete_cookie: Option<usize> = None;
                    let mut add_cookie = false;
                    draw_inspector_section_header(
                        ui,
                        theme,
                        (id, "sec-cookies"),
                        "Request Cookies",
                        Some(req_cookies.len()),
                        !req_cookies.is_empty(),
                        drill.expand_all,
                        |ui| {
                            draw_inspector_kv_table(
                                ui,
                                theme,
                                (id, "tbl-cookies"),
                                &req_cookies,
                                !locked,
                                &mut |idx| {
                                    if let Some((n, v)) = req_cookies.get(idx) {
                                        drill.open = true;
                                        drill.cat = InspectorCategory::Cookie;
                                        drill.index = idx;
                                        drill.name_draft = n.clone();
                                        drill.value_draft = v.clone();
                                        drill.decoded_draft = auto_decode_value(v);
                                    }
                                },
                                &mut |idx| delete_cookie = Some(idx),
                            );
                            if !locked && ui.small_button("+ Add cookie").clicked() {
                                add_cookie = true;
                            }
                        },
                    );
                    if let Some(idx) = delete_cookie {
                        if idx < req_cookies.len() {
                            req_cookies.remove(idx);
                            sync_cookies_into_headers(&mut req_headers, &req_cookies);
                            *raw_request = rebuild_http_request(
                                raw_request,
                                &method,
                                &path,
                                &proto,
                                &query_params,
                                if is_urlencoded_body {
                                    Some(&body_params)
                                } else {
                                    None
                                },
                                &req_headers,
                            );
                        }
                    }
                    if add_cookie {
                        req_cookies.push(("session".into(), "value".into()));
                        let idx = req_cookies.len() - 1;
                        sync_cookies_into_headers(&mut req_headers, &req_cookies);
                        *raw_request = rebuild_http_request(
                            raw_request,
                            &method,
                            &path,
                            &proto,
                            &query_params,
                            if is_urlencoded_body {
                                Some(&body_params)
                            } else {
                                None
                            },
                            &req_headers,
                        );
                        drill.open = true;
                        drill.cat = InspectorCategory::Cookie;
                        drill.index = idx;
                        drill.name_draft = "session".into();
                        drill.value_draft = "value".into();
                        drill.decoded_draft = "value".into();
                    }

                    // 6. Request Headers
                    let mut delete_hdr: Option<usize> = None;
                    let mut add_hdr = false;
                    draw_inspector_section_header(
                        ui,
                        theme,
                        (id, "sec-req-headers"),
                        "Request Headers",
                        Some(req_headers.len()),
                        true,
                        drill.expand_all,
                        |ui| {
                            draw_inspector_kv_table(
                                ui,
                                theme,
                                (id, "tbl-req-hdrs"),
                                &req_headers,
                                !locked,
                                &mut |idx| {
                                    if let Some((n, v)) = req_headers.get(idx) {
                                        drill.open = true;
                                        drill.cat = InspectorCategory::ReqHeader;
                                        drill.index = idx;
                                        drill.name_draft = n.clone();
                                        drill.value_draft = v.clone();
                                        drill.decoded_draft = auto_decode_value(v);
                                    }
                                },
                                &mut |idx| delete_hdr = Some(idx),
                            );
                            if !locked && ui.small_button("+ Add request header").clicked() {
                                add_hdr = true;
                            }
                        },
                    );
                    if let Some(idx) = delete_hdr {
                        if idx < req_headers.len() {
                            req_headers.remove(idx);
                            *raw_request = rebuild_http_request(
                                raw_request,
                                &method,
                                &path,
                                &proto,
                                &query_params,
                                if is_urlencoded_body {
                                    Some(&body_params)
                                } else {
                                    None
                                },
                                &req_headers,
                            );
                        }
                    }
                    if add_hdr {
                        req_headers.push(("X-Custom-Header".into(), "value".into()));
                        let idx = req_headers.len() - 1;
                        *raw_request = rebuild_http_request(
                            raw_request,
                            &method,
                            &path,
                            &proto,
                            &query_params,
                            if is_urlencoded_body {
                                Some(&body_params)
                            } else {
                                None
                            },
                            &req_headers,
                        );
                        drill.open = true;
                        drill.cat = InspectorCategory::ReqHeader;
                        drill.index = idx;
                        drill.name_draft = "X-Custom-Header".into();
                        drill.value_draft = "value".into();
                        drill.decoded_draft = "value".into();
                    }

                    // 7. Response Headers
                    draw_inspector_section_header(
                        ui,
                        theme,
                        (id, "sec-resp-headers"),
                        "Response Headers",
                        Some(resp_headers.len()),
                        !resp_headers.is_empty(),
                        drill.expand_all,
                        |ui| {
                            draw_inspector_kv_table(
                                ui,
                                theme,
                                (id, "tbl-resp-hdrs"),
                                &resp_headers,
                                false,
                                &mut |idx| {
                                    if let Some((n, v)) = resp_headers.get(idx) {
                                        drill.open = true;
                                        drill.cat = InspectorCategory::RespHeader;
                                        drill.index = idx;
                                        drill.name_draft = n.clone();
                                        drill.value_draft = v.clone();
                                        drill.decoded_draft = auto_decode_value(v);
                                    }
                                },
                                &mut |_| {},
                            );
                        },
                    );
                    drill.expand_all = None;
                });
        });
    let _ = border_col;
    let _ = Sense::hover();
    let _ = StrokeKind::Inside;
    let _ = Vec2::ZERO;
    ui.ctx().data_mut(|d| d.insert_temp(state_id, drill));
}

fn get_cat_item(
    cat: InspectorCategory,
    index: usize,
    query_params: &[(String, String)],
    body_params: &[(String, String)],
    req_cookies: &[(String, String)],
    req_headers: &[(String, String)],
    resp_headers: &[(String, String)],
) -> Option<(String, String)> {
    match cat {
        InspectorCategory::QueryParam => query_params.get(index).cloned(),
        InspectorCategory::BodyParam => body_params.get(index).cloned(),
        InspectorCategory::Cookie => req_cookies.get(index).cloned(),
        InspectorCategory::ReqHeader => req_headers.get(index).cloned(),
        InspectorCategory::RespHeader => resp_headers.get(index).cloned(),
    }
}

fn draw_inspector_section_header(
    ui: &mut Ui,
    theme: &Theme,
    id_salt: impl std::hash::Hash + Copy,
    title: &str,
    badge_count: Option<usize>,
    default_open: bool,
    expand_override: Option<bool>,
    add_body: impl FnOnce(&mut Ui),
) {
    let header_label = if let Some(c) = badge_count {
        format!("{title}  ({c})")
    } else {
        title.to_string()
    };
    eframe::egui::CollapsingHeader::new(
        eframe::egui::RichText::new(header_label)
            .size(11.5)
            .strong()
            .color(theme.color("ui.text.heading")),
    )
    .id_salt(id_salt)
    .default_open(default_open)
    .open(expand_override)
    .show(ui, add_body);
    ui.separator();
}

fn draw_inspector_kv_table(
    ui: &mut Ui,
    theme: &Theme,
    id_salt: impl std::hash::Hash,
    rows: &[(String, String)],
    allow_delete: bool,
    on_select: &mut dyn FnMut(usize),
    on_delete: &mut dyn FnMut(usize),
) {
    if rows.is_empty() {
        muted(ui, theme, "None");
        return;
    }
    let prev_btn_pad = ui.spacing().button_padding;
    ui.spacing_mut().button_padding = eframe::egui::Vec2::new(5.0, 1.5);
    eframe::egui::Grid::new(id_salt)
        .num_columns(if allow_delete { 4 } else { 3 })
        .striped(true)
        .spacing([5.0, 3.0])
        .show(ui, |ui| {
            ui.label(
                eframe::egui::RichText::new("Name")
                    .size(10.5)
                    .strong()
                    .color(theme.color("ui.text.secondary")),
            );
            ui.label(
                eframe::egui::RichText::new("Value")
                    .size(10.5)
                    .strong()
                    .color(theme.color("ui.text.secondary")),
            );
            ui.label("");
            if allow_delete {
                ui.label("");
            }
            ui.end_row();

            for (idx, (k, v)) in rows.iter().enumerate() {
                let decoded = auto_decode_value(v);
                let display_val = if decoded != *v {
                    format!("{} → {}", truncate_insp(v, 8), truncate_insp(&decoded, 10))
                } else {
                    truncate_insp(v, 16)
                };
                if ui
                    .add(
                        eframe::egui::Button::new(
                            eframe::egui::RichText::new(truncate_insp(k, 18))
                                .monospace()
                                .size(11.0),
                        )
                        .frame(false),
                    )
                    .on_hover_text(format!("{k} = {v}\nClick to inspect & edit"))
                    .clicked()
                {
                    on_select(idx);
                }
                if ui
                    .add(
                        eframe::egui::Button::new(
                            eframe::egui::RichText::new(display_val)
                                .monospace()
                                .size(11.0),
                        )
                        .frame(false),
                    )
                    .on_hover_text(format!("Raw: {v}\nDecoded: {decoded}\nClick to inspect & edit"))
                    .clicked()
                {
                    on_select(idx);
                }
                if ui
                    .small_button("›")
                    .on_hover_text("Inspect & edit item")
                    .clicked()
                {
                    on_select(idx);
                }
                if allow_delete && ui.small_button("×").on_hover_text("Delete item").clicked() {
                    on_delete(idx);
                }
                ui.end_row();
            }
        });
    ui.spacing_mut().button_padding = prev_btn_pad;
}

fn truncate_insp(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

/// Gulp's Inspector accordion: parses and displays Request attributes, Query parameters,
/// Body parameters, Request cookies, Request headers, and Response headers with automatic decoding.
pub fn draw_inspector(
    ui: &mut Ui,
    theme: &Theme,
    id: &str,
    raw_request: &str,
    raw_response: &str,
) {
    let (req_head, req_body) = crate::analysis::split_message(raw_request);
    let (resp_head, _) = crate::analysis::split_message(raw_response);
    let mut req_lines = req_head.lines();
    let first_line = req_lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("-");
    let uri = parts.next().unwrap_or("/");
    let proto = parts.next().unwrap_or("HTTP/1.1");
    let (path, query_str) = uri.split_once('?').unwrap_or((uri, ""));

    let query_params: Vec<(String, String)> = query_str
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (k.to_string(), v.to_string())
        })
        .collect();

    let body_params: Vec<(String, String)> = if req_body.contains('=') && !req_body.trim_start().starts_with('{') {
        req_body
            .trim()
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|pair| {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                (k.to_string(), v.to_string())
            })
            .collect()
    } else {
        Vec::new()
    };

    let mut req_headers = Vec::new();
    let mut req_cookies = Vec::new();
    for line in req_lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_trim = k.trim().to_string();
            let v_trim = v.trim().to_string();
            if k_trim.eq_ignore_ascii_case("cookie") {
                for pair in v_trim.split(';') {
                    let pair = pair.trim();
                    if !pair.is_empty() {
                        let (ck, cv) = pair.split_once('=').unwrap_or((pair, ""));
                        req_cookies.push((ck.trim().to_string(), cv.trim().to_string()));
                    }
                }
            }
            req_headers.push((k_trim, v_trim));
        }
    }

    let resp_headers: Vec<(String, String)> = resp_head
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect();

    eframe::egui::CollapsingHeader::new(
        eframe::egui::RichText::new(format!(
            "Inspector — {} query, {} body, {} cookies, {} req headers, {} resp headers",
            query_params.len(),
            body_params.len(),
            req_cookies.len(),
            req_headers.len(),
            resp_headers.len()
        ))
        .strong()
        .color(theme.color("ui.text.body")),
    )
    .id_salt((id, "inspector-root"))
    .default_open(false)
    .show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(eframe::egui::RichText::new("Request attributes:").strong());
            ui.monospace(format!("Method={method}  Path={path}  Protocol={proto}"));
        });
        if !query_params.is_empty() {
            ui.label(
                eframe::egui::RichText::new(format!("Query parameters ({})", query_params.len()))
                    .strong(),
            );
            eframe::egui::Grid::new((id, "insp-query"))
                .num_columns(3)
                .striped(true)
                .show(ui, |ui| {
                    for h in ["Name", "Value", "Decoded"] {
                        ui.label(eframe::egui::RichText::new(h).strong());
                    }
                    ui.end_row();
                    for (k, v) in &query_params {
                        ui.monospace(k);
                        ui.monospace(v);
                        ui.monospace(auto_decode_value(v));
                        ui.end_row();
                    }
                });
        }
        if !body_params.is_empty() {
            ui.label(
                eframe::egui::RichText::new(format!("Body parameters ({})", body_params.len()))
                    .strong(),
            );
            eframe::egui::Grid::new((id, "insp-body"))
                .num_columns(3)
                .striped(true)
                .show(ui, |ui| {
                    for h in ["Name", "Value", "Decoded"] {
                        ui.label(eframe::egui::RichText::new(h).strong());
                    }
                    ui.end_row();
                    for (k, v) in &body_params {
                        ui.monospace(k);
                        ui.monospace(v);
                        ui.monospace(auto_decode_value(v));
                        ui.end_row();
                    }
                });
        }
        if !req_cookies.is_empty() {
            ui.label(
                eframe::egui::RichText::new(format!("Request cookies ({})", req_cookies.len()))
                    .strong(),
            );
            eframe::egui::Grid::new((id, "insp-cookies"))
                .num_columns(3)
                .striped(true)
                .show(ui, |ui| {
                    for h in ["Name", "Value", "Decoded"] {
                        ui.label(eframe::egui::RichText::new(h).strong());
                    }
                    ui.end_row();
                    for (k, v) in &req_cookies {
                        ui.monospace(k);
                        ui.monospace(v);
                        ui.monospace(auto_decode_value(v));
                        ui.end_row();
                    }
                });
        }
        if !req_headers.is_empty() {
            ui.label(
                eframe::egui::RichText::new(format!("Request headers ({})", req_headers.len()))
                    .strong(),
            );
            eframe::egui::Grid::new((id, "insp-req-hdr"))
                .num_columns(2)
                .striped(true)
                .show(ui, |ui| {
                    for (k, v) in &req_headers {
                        ui.monospace(k);
                        ui.monospace(v);
                        ui.end_row();
                    }
                });
        }
        if !resp_headers.is_empty() {
            ui.label(
                eframe::egui::RichText::new(format!("Response headers ({})", resp_headers.len()))
                    .strong(),
            );
            eframe::egui::Grid::new((id, "insp-resp-hdr"))
                .num_columns(2)
                .striped(true)
                .show(ui, |ui| {
                    for (k, v) in &resp_headers {
                        ui.monospace(k);
                        ui.monospace(v);
                        ui.end_row();
                    }
                });
        }
    });
}

/// Tree node silhouettes must remain distinguishable without color.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SiteMapIcon {
    SecureHost,
    InsecureHost,
    FolderOpen,
    DynPage,
    QueryPage,
    DefaultPage,
}

fn sitemap_ink(dark: bool) -> (eframe::egui::Color32, eframe::egui::Color32) {
    use eframe::egui::Color32 as C;
    if dark {
        (C::from_rgb(179, 203, 214), C::from_rgb(65, 89, 105))
    } else {
        (C::from_rgb(53, 79, 94), C::from_rgb(210, 226, 233))
    }
}

pub fn paint_sitemap_node_icon(
    ui: &mut Ui,
    icon: SiteMapIcon,
    dot: Option<eframe::egui::Color32>,
    dark: bool,
) {
    use eframe::egui::{Rect, Sense, Shape, Stroke, StrokeKind, vec2};
    let (r, _) = ui.allocate_exact_size(vec2(16.0, 16.0), Sense::hover());
    let g = ui.painter_at(r);
    let pt = |x, y| r.min + vec2(x, y);
    let (ink, face) = sitemap_ink(dark);
    let line = Stroke::new(1.25, ink);
    match icon {
        SiteMapIcon::SecureHost | SiteMapIcon::InsecureHost => {
            let end = if icon == SiteMapIcon::SecureHost {
                8.0
            } else {
                4.5
            };
            g.add(Shape::line(
                vec![
                    pt(5., 8.),
                    pt(5., 4.),
                    pt(6.5, 2.5),
                    pt(9.5, 2.5),
                    pt(11., 4.),
                    pt(11., end),
                ],
                line,
            ));
            g.rect(
                Rect::from_min_max(pt(2.5, 7.), pt(13.5, 14.5)),
                2.,
                face,
                line,
                StrokeKind::Inside,
            );
        }
        SiteMapIcon::FolderOpen => {
            g.add(Shape::line(
                vec![
                    pt(2., 12.),
                    pt(2., 3.5),
                    pt(6., 3.5),
                    pt(8., 5.5),
                    pt(13., 5.5),
                ],
                line,
            ));
            g.add(Shape::convex_polygon(
                vec![pt(2., 13.), pt(4., 7.), pt(15., 7.), pt(13., 13.)],
                face,
                line,
            ));
        }
        SiteMapIcon::DynPage => {
            // Two sliders denote a parameterized endpoint, even at 1x scale.
            for (y, x) in [(5., 6.), (11., 10.)] {
                g.line_segment([pt(2., y), pt(14., y)], line);
                g.circle(pt(x, y), 2.2, face, line);
            }
        }
        SiteMapIcon::QueryPage | SiteMapIcon::DefaultPage => {
            g.add(Shape::convex_polygon(
                vec![
                    pt(3., 1.5),
                    pt(9., 1.5),
                    pt(13., 5.5),
                    pt(13., 14.5),
                    pt(3., 14.5),
                ],
                face,
                line,
            ));
            g.add(Shape::line(
                vec![pt(9., 2.), pt(9., 5.5), pt(12.5, 5.5)],
                line,
            ));
            if icon == SiteMapIcon::QueryPage {
                g.line_segment([pt(5.5, 9.), pt(10.5, 9.)], line);
                g.line_segment([pt(5.5, 11.5), pt(10.5, 11.5)], line);
            }
        }
    }
    if let Some(dot) = dot {
        g.circle(
            pt(13., 13.),
            2.5,
            dot,
            Stroke::new(0.8, ui.visuals().panel_fill),
        );
    }
}

fn format_gulp_hex_dump(text: &str) -> String {
    let mut out = String::new();
    for (row, chunk) in text.as_bytes().chunks(16).enumerate() {
        out.push_str(&format!("{:08x}  ", row * 16));
        for i in 0..16 {
            if let Some(b) = chunk.get(i) {
                out.push_str(&format!("{b:02x} "));
            } else {
                out.push_str("   ");
            }
        }
        out.push(' ');
        for &b in chunk {
            out.push(if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            });
        }
        out.push('\n');
    }
    out
}

fn format_non_printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' if chars.peek() == Some(&'\n') => { chars.next(); out.push_str("\\r\\n\n"); }
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n\n"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders Gulpsuite Professional's Message Editor header & formatter tab bar
/// (`Pro-QSG-5-site-map.png`, `quick-start-pro-proxy-history.png`, `quick-start-pro-intercepted-request.png`):
/// Bold `Request` / `Response` title on top, followed by `Pretty | Raw | Hex` (and optional `Render`)
/// tabs with a 3px solid orange (`#FF6633`) underline under the active tab, plus the right-aligned
/// `eye-crossed-out`, `line-wrap` (`#1858A8` blue pill when active), `\n`, and `≡` icons.
pub fn gulp_message_formatter_bar(
    ui: &mut Ui,
    theme: &Theme,
    id_salt: &str,
    heading_text: &str,
    mode: &mut usize,
    show_render: bool,
    wrap: &mut bool,
    show_non_printable: &mut bool,
) {
    use eframe::egui::{Align2, Color32, FontId, Rect, Sense, Shape, Stroke, Vec2, pos2};
    ui.push_id(id_salt, |ui| {
        if !heading_text.is_empty() {
            ui.label(
                eframe::egui::RichText::new(heading_text)
                    .size(14.5)
                    .strong()
                    .color(theme.color("ui.text.header")),
            );
        }
        let bar_w = ui.available_width().max(160.0);
        let bar_h = 26.0;
        let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, bar_h), Sense::hover());
        let painter = ui.painter_at(bar_rect);
        painter.rect_filled(bar_rect, 0.0, theme.color("ui.background.0"));
        painter.line_segment(
            [bar_rect.left_bottom(), bar_rect.right_bottom()],
            Stroke::new(1.0, theme.color("ui.border.1")),
        );

        let tabs: &[&str] = if show_render {
            &["Pretty", "Raw", "Hex", "Render"]
        } else {
            &["Pretty", "Raw", "Hex"]
        };
        let accent = theme.color("ui.icon.accent"); // `#FF6633`
        let mut x = bar_rect.min.x + 4.0;
        for (idx, &tab_name) in tabs.iter().enumerate() {
            let tab_w = 52.0;
            let tab_rect = Rect::from_min_size(pos2(x, bar_rect.min.y), Vec2::new(tab_w, bar_h));
            let resp = ui.interact(tab_rect, ui.id().with(("fmt-tab", idx)), Sense::click());
            resp.widget_info(|| {
                eframe::egui::WidgetInfo::labeled(eframe::egui::WidgetType::Button, true, tab_name)
            });
            if resp.clicked() {
                *mode = idx;
            }
            let active = *mode == idx;
            let text_col = if active {
                theme.color("ui.text.header")
            } else {
                theme.color("ui.icon.default")
            };
            painter.text(
                tab_rect.center(),
                Align2::CENTER_CENTER,
                tab_name,
                FontId::proportional(12.0),
                text_col,
            );
            if active {
                let underline = Rect::from_min_max(
                    pos2(tab_rect.min.x + 4.0, tab_rect.max.y - 3.0),
                    pos2(tab_rect.max.x - 4.0, tab_rect.max.y),
                );
                painter.rect_filled(underline, 0.0, accent);
            }
            x += tab_w + 4.0;
        }

        // Right-aligned icons: `eye-crossed-out`, `line-wrap` (blue pill), `\n`, `≡`
        let mut rx = bar_rect.max.x - 24.0;
        // 1. `≡` menu icon
        let menu_rect = Rect::from_min_size(pos2(rx, bar_rect.min.y + 4.0), Vec2::new(18.0, 18.0));
        let ic_col = theme.color("ui.icon.default");
        for dy in [5.0, 9.0, 13.0] {
            painter.line_segment(
                [
                    pos2(menu_rect.min.x + 3.0, menu_rect.min.y + dy),
                    pos2(menu_rect.max.x - 3.0, menu_rect.min.y + dy),
                ],
                Stroke::new(1.4, ic_col),
            );
        }
        rx -= 24.0;

        // 2. `\n` non-printable characters toggle (`non-printable-characters.svg`)
        let np_rect = Rect::from_min_size(pos2(rx, bar_rect.min.y + 4.0), Vec2::new(20.0, 18.0));
        let np_resp = ui.interact(np_rect, ui.id().with("fmt-np"), Sense::click());
        if np_resp.on_hover_text("Show non-printable characters (\\r\\n)").clicked() {
            *show_non_printable = !*show_non_printable;
        }
        if *show_non_printable {
            painter.rect_filled(np_rect, 3.0, Color32::from_rgb(0x18, 0x58, 0xA8));
        }
        painter.text(
            np_rect.center(),
            Align2::CENTER_CENTER,
            "\\n",
            FontId::monospace(10.5),
            if *show_non_printable { Color32::WHITE } else { ic_col },
        );
        rx -= 24.0;

        // 3. `line-wrap.svg` toggle (solid blue `#1858A8` rounded square when active, matching `Pro-QSG-5-site-map.png`)
        let wrap_rect = Rect::from_min_size(pos2(rx, bar_rect.min.y + 4.0), Vec2::new(18.0, 18.0));
        let wrap_resp = ui.interact(wrap_rect, ui.id().with("fmt-wrap"), Sense::click());
        if wrap_resp.on_hover_text("Toggle line wrapping").clicked() {
            *wrap = !*wrap;
        }
        if *wrap {
            painter.rect_filled(wrap_rect, 3.0, Color32::from_rgb(0x18, 0x58, 0xA8));
        }
        let w_col = if *wrap { Color32::WHITE } else { ic_col };
        painter.line_segment(
            [pos2(wrap_rect.min.x + 3.0, wrap_rect.min.y + 5.0), pos2(wrap_rect.max.x - 3.0, wrap_rect.min.y + 5.0)],
            Stroke::new(1.4, w_col),
        );
        painter.add(Shape::line(
            vec![
                pos2(wrap_rect.min.x + 3.0, wrap_rect.min.y + 9.5),
                pos2(wrap_rect.max.x - 3.5, wrap_rect.min.y + 9.5),
                pos2(wrap_rect.max.x - 3.5, wrap_rect.min.y + 13.5),
                pos2(wrap_rect.min.x + 8.5, wrap_rect.min.y + 13.5),
            ],
            Stroke::new(1.4, w_col),
        ));
        painter.line_segment(
            [pos2(wrap_rect.min.x + 3.0, wrap_rect.min.y + 13.5), pos2(wrap_rect.min.x + 6.0, wrap_rect.min.y + 13.5)],
            Stroke::new(1.4, w_col),
        );
        rx -= 24.0;

        // 4. `eye-crossed-out.svg` icon (shown on Request formatter bar in `quick-start-pro-proxy-history.png`)
        if !show_render {
            let eye_rect = Rect::from_min_size(pos2(rx, bar_rect.min.y + 4.0), Vec2::new(18.0, 18.0));
            painter.circle_stroke(eye_rect.center(), 4.5, Stroke::new(1.3, ic_col));
            painter.line_segment(
                [pos2(eye_rect.min.x + 3.0, eye_rect.min.y + 3.0), pos2(eye_rect.max.x - 3.0, eye_rect.max.y - 3.0)],
                Stroke::new(1.3, ic_col),
            );
        }
    });
}

/// Read-only message view with wrapping enabled by default.
pub fn gulp_numbered_message_view(
    ui: &mut Ui,
    theme: &Theme,
    id_salt: &str,
    height: f32,
    raw_message: &str,
    mode: usize,
    show_non_printable: bool,
) -> eframe::egui::Response {
    gulp_numbered_message_view_wrapped(
        ui,
        theme,
        id_salt,
        height,
        raw_message,
        mode,
        show_non_printable,
        true,
    )
}

/// A single scroll viewport keeps wrapped message lines and their gutter aligned.
/// Disables `ScrollArea` drag-to-scroll (`drag: false`) so mouse dragging selects ("blocks") text.
pub fn gulp_numbered_message_view_wrapped(
    ui: &mut Ui,
    theme: &Theme,
    id_salt: &str,
    height: f32,
    raw_message: &str,
    mode: usize,
    show_non_printable: bool,
    wrap: bool,
) -> eframe::egui::Response {
    use eframe::egui::{self, FontId, Label, Sense, TextWrapMode, Vec2};
    let no_drag_scroll = egui::containers::scroll_area::ScrollSource {
        scroll_bar: true,
        drag: false,
        mouse_wheel: true,
    };
    if mode == 3 {
        return crate::ui::html_preview::draw(ui, id_salt, height, raw_message);
    }
    let display_text = message_display_text(raw_message, mode, show_non_printable);
    let width = (ui.available_width() - 48.0).max(40.0);
    let mut job = if mode == 0 {
        crate::ui::highlight::layout(&display_text, theme)
    } else {
        egui::text::LayoutJob::simple(
            display_text,
            FontId::monospace(12.0),
            theme.color("ui.text.body"),
            f32::INFINITY,
        )
    };
    job.wrap.max_width = if wrap && mode != 2 {
        width
    } else {
        f32::INFINITY
    };
    let galley = ui.fonts_mut(|fonts| fonts.layout_job(job));
    let outer = egui::Frame::new()
        .fill(theme.color("ui.editor.message.background"))
        .stroke(egui::Stroke::new(1.0_f32, theme.color("ui.border.1")))
        .show(ui, |ui| {
            let content = egui::ScrollArea::both()
                .id_salt((id_salt, "numbered-view-scroll"))
                .scroll_source(no_drag_scroll)
                .max_height(height.max(60.0))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        let (gutter, _) = ui.allocate_exact_size(
                            Vec2::new(38.0, galley.size().y.max(height.max(60.0))),
                            Sense::hover(),
                        );
                        ui.painter()
                            .rect_filled(gutter, 0.0, theme.color("ui.background.2"));
                        let clip_y = ui.clip_rect().y_range();
                        let gutter_top = gutter.top();
                        let mut line = 1;
                        let mut new_line = true;
                        for row in &galley.rows {
                            if new_line {
                                let y = gutter_top + row.pos.y;
                                if y + 18.0 >= clip_y.min && y - 4.0 <= clip_y.max {
                                    ui.painter().text(
                                        egui::pos2(gutter.left() + 30.0, y),
                                        egui::Align2::RIGHT_TOP,
                                        line.to_string(),
                                        FontId::monospace(12.0),
                                        theme.color("ui.icon.default"),
                                    );
                                }
                                line += 1;
                            }
                            new_line = row.ends_with_newline;
                        }
                        ui.add(
                            Label::new(galley)
                                .wrap_mode(TextWrapMode::Extend)
                                .selectable(true)
                                .sense(Sense::click()),
                        )
                    })
                })
                .inner;
            let mut response = content.inner;
            response.rect = content.response.rect;
            response
        });
    let mut response = outer.inner;
    response.rect = outer.response.rect;
    response
}

fn message_display_text(raw: &str, mode: usize, non_printable: bool) -> String {
    if mode == 1 && !non_printable {
        return raw.to_string();
    }
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    mode.hash(&mut hasher);
    non_printable.hash(&mut hasher);
    raw.hash(&mut hasher);
    let key = hasher.finish();

    thread_local! {
        static DISPLAY_CACHE: std::cell::RefCell<std::collections::VecDeque<(u64, String)>> =
            std::cell::RefCell::new(std::collections::VecDeque::with_capacity(16));
    }

    if let Some(cached) = DISPLAY_CACHE.with(|cache| {
        cache
            .borrow()
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, s)| s.clone())
    }) {
        return cached;
    }

    let display = if mode == 2 {
        format_gulp_hex_dump(raw)
    } else if mode == 0 {
        // Formatting is display-only; never rewrite a captured or editable message.
        let boundary = raw
            .find("\r\n\r\n")
            .map(|i| (i, 4))
            .or_else(|| raw.find("\n\n").map(|i| (i, 2)));
        if let Some((at, separator)) = boundary {
            let (head, body) = (&raw[..at], &raw[at + separator..]);
            let trimmed = body.trim_start();
            if trimmed.len() <= 8 * 1024
                && (trimmed.starts_with('{') || trimmed.starts_with('['))
            {
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
                    format!(
                        "{head}\n\n{}",
                        serde_json::to_string_pretty(&value).unwrap_or_else(|_| body.to_string())
                    )
                } else {
                    raw.to_string()
                }
            } else {
                raw.to_string()
            }
        } else {
            raw.to_string()
        }
    } else {
        raw.to_string()
    };
    let out = if non_printable && mode != 2 {
        format_non_printable(&display)
    } else {
        display
    };
    DISPLAY_CACHE.with(|cache| {
        let mut guard = cache.borrow_mut();
        if guard.len() >= 16 {
            guard.pop_front();
        }
        guard.push_back((key, out.clone()));
    });
    out
}

// Reserve display-only width after lone CRs (which egui otherwise renders at zero width).
// Byte ranges and job.text stay unchanged, so editor cursor/selection indices remain valid.
fn reserve_control_marker_space(job: &mut eframe::egui::text::LayoutJob) {
    use std::collections::BTreeSet;
    let cuts: BTreeSet<usize> = job.text.char_indices()
        .filter(|(i,ch)| *ch == '\r' && job.text.as_bytes().get(i+1) != Some(&b'\n'))
        .map(|(i,_)|i+1).collect();
    if cuts.is_empty() { return; }
    let mut sections = Vec::new();
    for section in &job.sections {
        if section.byte_range.is_empty() { sections.push(section.clone()); continue; }
        let mut start = section.byte_range.start;
        for end in cuts.range((std::ops::Bound::Excluded(start),std::ops::Bound::Excluded(section.byte_range.end))).copied().chain(std::iter::once(section.byte_range.end)) {
            let mut part=section.clone();
            part.byte_range=start..end;
            part.leading_space=if start==section.byte_range.start {section.leading_space} else {0.0};
            if cuts.contains(&start) { part.leading_space+=18.0; }
            sections.push(part);start=end;
        }
    }
    job.sections=sections;
}

/// Editable message; only the layout changes when wrapping is toggled.
pub fn gulp_numbered_message_editor(
    ui: &mut Ui,
    theme: &Theme,
    id_salt: &str,
    height: f32,
    text: &mut String,
    mode: usize,
) -> (eframe::egui::Response, bool) {
    gulp_numbered_message_editor_wrapped(ui, theme, id_salt, height, text, mode, true)
}

pub fn gulp_numbered_message_editor_wrapped(
    ui: &mut Ui,
    theme: &Theme,
    id_salt: &str,
    height: f32,
    text: &mut String,
    mode: usize,
    wrap: bool,
) -> (eframe::egui::Response, bool) {
    gulp_numbered_message_editor_wrapped_non_printable(ui, theme, id_salt, height, text, mode, wrap, false)
}

/// Paint control-character markers over the editor, without changing its text or cursor indices.
pub fn gulp_numbered_message_editor_wrapped_non_printable(
    ui: &mut Ui, theme: &Theme, id_salt: &str, height: f32,
    text: &mut String, mode: usize, wrap: bool, non_printable: bool,
) -> (eframe::egui::Response, bool) {
    use eframe::egui::{self, FontId};
    if mode >= 2 {
        return (
            gulp_numbered_message_view_wrapped(ui, theme, id_salt, height, text, mode, false, wrap),
            false,
        );
    }
    let no_drag_scroll = egui::containers::scroll_area::ScrollSource {
        scroll_bar: true,
        drag: false,
        mouse_wheel: true,
    };
    let rows = ((height / 15.0) as usize).clamp(6, 55);
    let edit_id = ui.make_persistent_id((id_salt, "numbered-edit-body"));
    let prev_range = egui::text_edit::TextEditState::load(ui.ctx(), edit_id)
        .and_then(|s| s.cursor.char_range())
        .filter(|r| r.primary != r.secondary);
    let right_mouse_event = ui.input(|i| {
        i.pointer.button_pressed(egui::PointerButton::Secondary)
            || i.pointer.button_down(egui::PointerButton::Secondary)
            || i.pointer.button_released(egui::PointerButton::Secondary)
    });

    let mut changed = false;
    let outer = egui::Frame::new()
        .fill(theme.color("ui.editor.message.background"))
        .stroke(egui::Stroke::new(1.0_f32, theme.color("ui.border.1")))
        .show(ui, |ui| {
            egui::ScrollArea::both()
                .id_salt((id_salt, "numbered-edit-scroll"))
                .scroll_source(no_drag_scroll)
                .max_height(height.max(80.0))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        let (mut gutter, _) = ui.allocate_exact_size(
                            egui::vec2(38.0, height.max(80.0)),
                            egui::Sense::hover(),
                        );
                        let mut layouter = |ui: &Ui, buf: &dyn egui::TextBuffer, width: f32| {
                            let mut job = if mode == 0 {
                                crate::ui::highlight::layout(buf.as_str(), theme)
                            } else {
                                egui::text::LayoutJob::simple(
                                    buf.as_str().into(),
                                    FontId::monospace(12.0),
                                    theme.color("ui.text.body"),
                                    width,
                                )
                            };
                            if non_printable { reserve_control_marker_space(&mut job); }
                            job.wrap.max_width = if wrap { (width - if non_printable { 28.0 } else { 0.0 }).max(40.0) } else { f32::INFINITY };
                            ui.fonts_mut(|fonts| fonts.layout_job(job))
                        };
                        let mut output = egui::TextEdit::multiline(text)
                            .id(edit_id)
                            .font(FontId::monospace(12.0))
                            .desired_width(f32::INFINITY)
                            .desired_rows(rows)
                            .frame(false)
                            .layouter(&mut layouter)
                            .show(ui);

                        if non_printable {
                            let painter = ui.painter_at(output.response.rect);
                            let mut chars = text.chars().enumerate().peekable();
                            while let Some((index, ch)) = chars.next() {
                                let marker = match ch {
                                    '\r' if chars.peek().is_some_and(|(_, c)| *c == '\n') => { chars.next(); "\\r\\n" }
                                    '\r' => "\\r",
                                    '\n' => "\\n",
                                    '\t' => "\\t",
                                    _ => continue,
                                };
                                let caret = output.galley.pos_from_cursor(egui::text::CCursor::new(index));
                                painter.text(output.galley_pos + caret.min.to_vec2(), egui::Align2::LEFT_TOP,
                                    marker, FontId::monospace(9.0), theme.color("ui.icon.link"));
                            }
                        }

                        let max_chars = text.chars().count();
                        if let Some(pending) = take_pending_editor_cursor(id_salt) {
                            let ccr = egui::text::CCursorRange::two(
                                egui::text::CCursor::new(pending.start.min(max_chars)),
                                egui::text::CCursor::new(pending.end.min(max_chars)),
                            );
                            output.state.cursor.set_char_range(Some(ccr));
                            output.state.store(ui.ctx(), edit_id);
                            output.cursor_range = Some(ccr);
                        } else if right_mouse_event {
                            if let Some(saved) = prev_range {
                                let clamped = egui::text::CCursorRange::two(
                                    egui::text::CCursor::new(saved.primary.index.min(max_chars)),
                                    egui::text::CCursor::new(saved.secondary.index.min(max_chars)),
                                );
                                output.state.cursor.set_char_range(Some(clamped));
                                output.state.store(ui.ctx(), edit_id);
                                output.cursor_range = Some(clamped);
                            }
                        }
                        if let Some(cr) = output.cursor_range {
                            let sorted = cr.as_sorted_char_range();
                            if sorted.start < sorted.end {
                                record_message_selection(id_salt, sorted, text);
                            }
                        }

                        gutter.max.y = gutter.top() + output.galley.size().y.max(height.max(80.0));
                        ui.painter()
                            .rect_filled(gutter, 0.0, theme.color("ui.background.2"));
                        let clip_y = ui.clip_rect().y_range();
                        let mut line = 1;
                        let mut new_line = true;
                        for row in &output.galley.rows {
                            if new_line {
                                let y = output.galley_pos.y + row.pos.y;
                                if y + 18.0 >= clip_y.min && y - 4.0 <= clip_y.max {
                                    ui.painter().text(
                                        egui::pos2(gutter.right() - 8.0, y),
                                        egui::Align2::RIGHT_TOP,
                                        line.to_string(),
                                        FontId::monospace(12.0),
                                        theme.color("ui.icon.default"),
                                    );
                                }
                                line += 1;
                            }
                            new_line = row.ends_with_newline;
                        }
                        changed = output.response.changed();
                        output.response
                    })
                    .inner
                })
                .inner
        });
    let mut response = outer.inner;
    response.rect = outer.response.rect;
    (response, changed)
}

/// Move a table selection through its displayed (filtered and sorted) row IDs.
pub(super) fn keyboard_history_step<T: Copy + PartialEq>(
    ui: &mut eframe::egui::Ui,
    focus_id: eframe::egui::Id,
    ids: &[T],
    selected: &mut Option<T>,
) -> Option<usize> {
    use eframe::egui::Key;
    ui.interact(
        eframe::egui::Rect::NOTHING,
        focus_id,
        eframe::egui::Sense::focusable_noninteractive(),
    );
    if ids.is_empty() || !ui.memory(|m| m.has_focus(focus_id)) {
        return None;
    }
    let direction = ui.input_mut(|i| {
        for (key, step) in [
            (Key::ArrowDown, 1), (Key::ArrowUp, -1),
            (Key::PageDown, 10), (Key::PageUp, -10),
            (Key::Home, isize::MIN), (Key::End, isize::MAX),
        ] {
            if i.consume_key(eframe::egui::Modifiers::NONE, key) {
                return step;
            }
        }
        0
    });
    if direction == 0 { return None; }
    let current = selected.and_then(|id| ids.iter().position(|x| *x == id)).unwrap_or(0);
    let next = if direction == isize::MIN { 0 } else if direction == isize::MAX { ids.len() - 1 }
        else { current.saturating_add_signed(direction).min(ids.len() - 1) };
    *selected = Some(ids[next]);
    Some(next)
}
