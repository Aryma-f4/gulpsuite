use eframe::egui::{Key, Vec2};
use egui_kittest::{kittest::Queryable, Harness};
use gulpsuite::{ui::app::App, workspace::TaskKind};

#[test]
fn dashboard_task_cards_follow_arrow_keys_after_click() {
    let mut h = Harness::builder().with_size(Vec2::new(1440.0, 790.0)).build_eframe(|cc| {
        let mut app = App::with_context(&cc.egui_ctx);
        app.workspace.tasks.create(TaskKind::Other, "Keyboard first", "", 1);
        app.workspace.tasks.create(TaskKind::Other, "Keyboard second", "", 2);
        app
    });
    h.run();
    h.get_by_label("Keyboard second").click();
    h.run();
    let first = h.state().workspace.tasks.selected().expect("second task selected");
    h.key_press(Key::ArrowDown);
    h.run();
    assert_ne!(h.state().workspace.tasks.selected(), Some(first), "Down selects the next visible task");
    h.key_press(Key::ArrowUp);
    h.run();
    assert_eq!(h.state().workspace.tasks.selected(), Some(first), "Up selects the previous visible task");
}
