use eframe::egui::{self, Color32, RichText, Stroke, Ui};

pub const BG: Color32 = Color32::from_rgb(244, 248, 255);
pub const PANEL: Color32 = Color32::from_rgb(227, 238, 250);
pub const CARD: Color32 = Color32::from_rgb(250, 252, 255);
pub const NAVY: Color32 = Color32::from_rgb(11, 37, 69);
pub const NAVY_DARK: Color32 = Color32::from_rgb(7, 25, 48);
pub const COBALT: Color32 = Color32::from_rgb(29, 78, 216);
pub const COBALT_DARK: Color32 = Color32::from_rgb(30, 64, 175);
pub const STEEL_BLUE: Color32 = Color32::from_rgb(42, 96, 153);
pub const SKY: Color32 = Color32::from_rgb(59, 130, 246);
pub const BORDER: Color32 = Color32::from_rgb(166, 198, 233);
pub const LIGHT_BLUE: Color32 = Color32::from_rgb(214, 230, 248);
pub const INFO_BG: Color32 = Color32::from_rgb(225, 239, 255);
pub const SUCCESS_BG: Color32 = Color32::from_rgb(214, 234, 255);
pub const ERROR_BG: Color32 = Color32::from_rgb(224, 231, 255);
pub const WHITE: Color32 = Color32::WHITE;

pub fn apply_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::light();
    visuals.override_text_color = Some(NAVY);
    visuals.panel_fill = BG;
    visuals.window_fill = CARD;
    visuals.faint_bg_color = CARD;
    visuals.extreme_bg_color = Color32::from_rgb(255, 255, 255);
    visuals.selection.bg_fill = COBALT;
    visuals.selection.stroke = Stroke::new(1.0, NAVY_DARK);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, NAVY);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(236, 244, 253);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, NAVY);
    visuals.widgets.hovered.bg_fill = LIGHT_BLUE;
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, COBALT_DARK);
    visuals.widgets.active.bg_fill = COBALT;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, WHITE);
    ctx.set_theme(egui::ThemePreference::Light);
    ctx.set_visuals(visuals);
    ctx.global_style_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
    });
}

pub fn heading(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(22.0).strong().color(NAVY));
}

pub fn section(ui: &mut Ui, text: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(text).size(16.0).strong().color(STEEL_BLUE));
}

pub fn card<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(8.0)
        .inner_margin(12.0)
        .show(ui, add_contents)
        .inner
}

pub fn primary_button(ui: &mut Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).color(WHITE).strong())
            .fill(COBALT)
            .stroke(Stroke::new(1.0, COBALT_DARK)),
    )
}

pub fn secondary_button(ui: &mut Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).color(NAVY))
            .fill(LIGHT_BLUE)
            .stroke(Stroke::new(1.0, BORDER)),
    )
}

pub fn path_field(ui: &mut Ui, label: &str, value: &mut String, pick_folder: bool) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).color(NAVY));
        ui.add(egui::TextEdit::singleline(value).desired_width(430.0));
        if secondary_button(ui, "Browse…").clicked() {
            let dialog = rfd::FileDialog::new();
            let picked = if pick_folder {
                dialog.pick_folder()
            } else {
                dialog.pick_file()
            };
            if let Some(path) = picked {
                *value = path.to_string_lossy().to_string();
            }
        }
    });
}

pub fn password_field(ui: &mut Ui, label: &str, value: &mut String) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).color(NAVY));
        ui.add(
            egui::TextEdit::singleline(value)
                .password(true)
                .desired_width(300.0),
        );
    });
}

pub fn text_field(ui: &mut Ui, label: &str, value: &mut String) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).color(NAVY));
        ui.add(egui::TextEdit::singleline(value).desired_width(430.0));
    });
}

pub fn multiline_field(ui: &mut Ui, label: &str, value: &mut String, rows: usize) {
    ui.label(RichText::new(label).color(NAVY));
    ui.add(
        egui::TextEdit::multiline(value)
            .desired_rows(rows)
            .desired_width(f32::INFINITY),
    );
}

pub fn combo_field(
    ui: &mut Ui,
    label: &str,
    current: &mut String,
    options: &[&str],
) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).color(NAVY));
        egui::ComboBox::from_id_salt(format!("combo-{label}-{}", options.join("|")))
            .selected_text(if current.is_empty() {
                "(empty)".to_string()
            } else {
                current.clone()
            })
            .width(230.0)
            .show_ui(ui, |ui| {
                for option in options {
                    ui.selectable_value(current, (*option).to_string(), *option);
                }
            });
    });
}

pub fn checkbox_list_fields(
    ui: &mut Ui,
    label: &str,
    selected: &mut Vec<String>,
    options: &[&str],
) {
    ui.label(RichText::new(label).color(NAVY));
    ui.horizontal_wrapped(|ui| {
        for option in options {
            let mut checked = selected.iter().any(|value| value == option);
            if ui.checkbox(&mut checked, *option).changed() {
                if checked {
                    selected.push((*option).to_string());
                } else {
                    selected.retain(|value| value != option);
                }
            }
        }
    });
}

pub fn info_label(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).color(STEEL_BLUE));
}
