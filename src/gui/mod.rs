pub mod screens;
pub mod state;
pub mod tasks;
pub mod theme;

use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui::{self, RichText, Stroke};
use eframe::App;

use crate::error::{Error, Result};
use crate::gui::state::*;
use crate::gui::theme::*;
use crate::gui::tasks::{TaskResult};

pub const APP_NAME: &str = "TeMS Crypt";
pub const APP_VERSION: &str = "2.0";
pub const APP_TITLE: &str = "TeMS Crypt v2.0";
pub const APP_YEAR: &str = "2026";
pub const APP_AUTHOR: &str = "Philippe TEMESI";
pub const APP_WEBSITE: &str = "https://www.tems.be";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Encrypt,
    Decrypt,
    Hash,
    Keys,
    Info,
    Verify,
    Signature,
    Certificates,
    Benchmark,
    About,
}

impl Screen {
    const ALL: &'static [Screen] = &[
        Screen::Encrypt,
        Screen::Decrypt,
        Screen::Hash,
        Screen::Keys,
        Screen::Info,
        Screen::Verify,
        Screen::Signature,
        Screen::Certificates,
        Screen::Benchmark,
        Screen::About,
    ];

    fn label(self) -> &'static str {
        match self {
            Screen::Encrypt => "🔒  Encrypt",
            Screen::Decrypt => "🔓  Decrypt",
            Screen::Hash => "#  Hash",
            Screen::Keys => "🗝  Keys",
            Screen::Info => "ℹ  Inspect .tcrypt",
            Screen::Verify => "✔  Verify integrity",
            Screen::Signature => "✍  Sign / verify",
            Screen::Certificates => "📜  SSL/TLS certificates",
            Screen::Benchmark => "⚡  Benchmark",
            Screen::About => "ℹ  About",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    Info,
    Success,
    Error,
}

pub struct LogEntry {
    pub kind: LogKind,
    pub time: String,
    pub text: String,
}

struct TaskOutcome {
    success: bool,
    label: String,
    text: String,
    benchmark: Option<Vec<crate::crypto::BenchmarkResult>>,
}

pub struct GuiApp {
    pub(crate) screen: Screen,
    pub(crate) encrypt: EncryptState,
    pub(crate) decrypt: DecryptState,
    pub(crate) hash: HashState,
    pub(crate) keys: KeyState,
    pub(crate) info: InfoState,
    pub(crate) verify: VerifyState,
    pub(crate) signature: SignatureState,
    pub(crate) cert: CertState,
    pub(crate) benchmark: BenchmarkState,
    pub(crate) log: Vec<LogEntry>,
    pub(crate) running: bool,
    pub(crate) status: String,
    task_tx: Sender<TaskOutcome>,
    task_rx: Receiver<TaskOutcome>,
}

impl GuiApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_theme(&cc.egui_ctx);
        let (task_tx, task_rx) = mpsc::channel();
        Self {
            screen: Screen::Encrypt,
            encrypt: EncryptState::default(),
            decrypt: DecryptState::default(),
            hash: HashState::default(),
            keys: KeyState::new(),
            info: InfoState::default(),
            verify: VerifyState::default(),
            signature: SignatureState::default(),
            cert: CertState::default(),
            benchmark: BenchmarkState::default(),
            log: vec![LogEntry {
                kind: LogKind::Info,
                time: current_time(),
                text: "Interface ready. All heavy operations run in the background."
                    .to_string(),
            }],
            running: false,
            status: String::new(),
            task_tx,
            task_rx,
        }
    }

    fn push_log(&mut self, kind: LogKind, text: impl Into<String>) {
        self.log.push(LogEntry {
            kind,
            time: current_time(),
            text: text.into(),
        });
        if self.log.len() > 300 {
            self.log.remove(0);
        }
    }

    pub(crate) fn spawn_task<F>(&mut self, ctx: &egui::Context, label: &str, task: F)
    where
        F: FnOnce() -> Result<TaskResult> + Send + 'static,
    {
        if self.running {
            return;
        }
        self.running = true;
        self.status = label.to_string();
        let tx = self.task_tx.clone();
        let ctx = ctx.clone();
        let label = label.to_string();
        std::thread::spawn(move || {
            let outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(task)) {
                Ok(Ok(result)) => TaskOutcome {
                    success: true,
                    label,
                    text: result.text,
                    benchmark: result.benchmark,
                },
                Ok(Err(error)) => TaskOutcome {
                    success: false,
                    label,
                    text: format!("Error: {error}"),
                    benchmark: None,
                },
                Err(_) => TaskOutcome {
                    success: false,
                    label,
                    text: "Internal error during operation".to_string(),
                    benchmark: None,
                },
            };
            let _ = tx.send(outcome);
            ctx.request_repaint();
        });
    }

    pub(crate) fn action_button<F>(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        label: &str,
        task_name: &str,
        task: F,
    ) where
        F: FnOnce() -> Result<TaskResult> + Send + 'static,
    {
        let enabled = !self.running;
        let fill = if enabled { COBALT } else { LIGHT_BLUE };
        let text_color = if enabled { WHITE } else { STEEL_BLUE };
        let stroke = if enabled {
            Stroke::new(1.0, COBALT_DARK)
        } else {
            Stroke::new(1.0, BORDER)
        };
        let clicked = ui
            .add(
                egui::Button::new(RichText::new(label).color(text_color).strong())
                    .fill(fill)
                    .stroke(stroke),
            )
            .clicked();
        if clicked && enabled {
            self.spawn_task(ctx, task_name, task);
        }
    }

    fn poll_tasks(&mut self) {
        while let Ok(outcome) = self.task_rx.try_recv() {
            self.running = false;
            self.status.clear();
            if let Some(results) = outcome.benchmark {
                self.benchmark.results = Some(results);
            }
            let kind = if outcome.success {
                LogKind::Success
            } else {
                LogKind::Error
            };
            self.push_log(kind, format!("[{}]\n{}", outcome.label, outcome.text));
        }
    }

    fn show_sidebar(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add_space(12.0);
                ui.label(
                    RichText::new("Navigation")
                        .size(15.0)
                        .strong()
                        .color(STEEL_BLUE),
                );
                ui.add_space(6.0);
                ui.spacing_mut().item_spacing.y = 4.0;
                for screen in Screen::ALL {
                    let active = self.screen == *screen;
                    let fill = if active { COBALT } else { CARD };
                    let text_color = if active { WHITE } else { NAVY };
                    let stroke = if active {
                        Stroke::new(1.0, COBALT_DARK)
                    } else {
                        Stroke::new(1.0, BORDER)
                    };
                    let response = ui.add_sized(
                        [ui.available_width(), 28.0],
                        egui::Button::new(
                            RichText::new(screen.label())
                                .size(13.0)
                                .color(text_color)
                                .strong(),
                        )
                        .fill(fill)
                        .stroke(stroke),
                    );
                    if response.clicked() {
                        self.screen = *screen;
                    }
                }
                ui.add_space(12.0);
                ui.separator();
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Light theme — cobalt blue / navy palette")
                        .size(11.0)
                        .color(STEEL_BLUE),
                );
            });
    }

    fn show_header(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(APP_TITLE).size(20.0).strong().color(NAVY));
            ui.label(
                RichText::new("Encryption, keys, certificates, signatures & benchmarks")
                    .size(13.0)
                    .color(COBALT_DARK),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.running {
                    ui.spinner();
                    ui.label(
                        RichText::new(if self.status.is_empty() {
                            "Processing…"
                        } else {
                            self.status.as_str()
                        })
                        .color(STEEL_BLUE),
                    );
                } else {
                    ui.label(RichText::new("Ready").color(COBALT_DARK));
                }
            });
        });
    }

    fn show_log_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Log / results")
                    .size(16.0)
                    .strong()
                    .color(STEEL_BLUE),
            );
            if secondary_button(ui, "Clear").clicked() {
                self.log.clear();
            }
        });
        ui.separator();
        egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for entry in &self.log {
                    let (bg, fg, tag) = match entry.kind {
                        LogKind::Info => (INFO_BG, NAVY, "INFO"),
                        LogKind::Success => (SUCCESS_BG, COBALT_DARK, "OK"),
                        LogKind::Error => (ERROR_BG, NAVY_DARK, "ERROR"),
                    };
                    egui::Frame::new()
                        .fill(bg)
                        .stroke(Stroke::new(1.0, BORDER))
                        .corner_radius(6.0)
                        .inner_margin(8)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("[{}] {} — {}", entry.time, tag, entry.text))
                                    .color(fg)
                                    .monospace(),
                            );
                        });
                }
            });
    }
}

impl App for GuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_tasks();
        let ctx = ui.ctx().clone();

        egui::Panel::top("top-header")
            .frame(
                egui::Frame::new()
                    .fill(PANEL)
                    .inner_margin(10)
                    .stroke(Stroke::new(1.0, BORDER)),
            )
            .show(ui, |ui| self.show_header(ui));

        egui::Panel::bottom("log-panel")
            .resizable(true)
            .default_size(190.0)
            .min_size(110.0)
            .frame(
                egui::Frame::new()
                    .fill(BG)
                    .inner_margin(10)
                    .stroke(Stroke::new(1.0, BORDER)),
            )
            .show(ui, |ui| self.show_log_panel(ui));

        egui::Panel::left("navigation")
            .resizable(false)
            .exact_size(235.0)
            .frame(
                egui::Frame::new()
                    .fill(PANEL)
                    .inner_margin(10)
                    .stroke(Stroke::new(1.0, BORDER)),
            )
            .show(ui, |ui| self.show_sidebar(ui));

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG).inner_margin(14))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.screen {
                        Screen::Encrypt => self.ui_encrypt(ui, &ctx),
                        Screen::Decrypt => self.ui_decrypt(ui, &ctx),
                        Screen::Hash => self.ui_hash(ui, &ctx),
                        Screen::Keys => self.ui_keys(ui, &ctx),
                        Screen::Info => self.ui_info(ui, &ctx),
                        Screen::Verify => self.ui_verify(ui, &ctx),
                        Screen::Signature => self.ui_signature(ui, &ctx),
                        Screen::Certificates => self.ui_certificates(ui, &ctx),
                        Screen::Benchmark => self.ui_benchmark(ui, &ctx),
                        Screen::About => self.ui_about(ui, &ctx),
                    });
            });
    }
}

fn current_time() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

pub fn run() -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1240.0, 860.0])
            .with_min_inner_size([960.0, 640.0])
            .with_title(APP_TITLE),
        ..Default::default()
    };
    eframe::run_native(
        APP_TITLE,
        options,
        Box::new(|cc| Ok(Box::new(GuiApp::new(cc)))),
    )
    .map_err(|e| Error::GuiUnavailable(format!("unable to start the graphical interface: {e}")))
}
