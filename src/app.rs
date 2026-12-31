//! Main egui application for OpenROS Desk.

use std::sync::mpsc::{self, Receiver};
use std::thread;

use eframe::egui::{self, Align, CornerRadius, Layout, RichText, Stroke, Ui};
use egui_extras::{Column, TableBuilder};
use serde_json::{Value, json};

use crate::client::{RequestError, RouterClient, TlsError, format_fingerprint};
use crate::mndp::{MndpListener, format_uptime};
use crate::store::{DeskStore, SavedRouter};
use crate::theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LauncherTab {
    Saved,
    Neighbors,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavSection {
    Dashboard,
    Interfaces,
    IpAddresses,
    Firewall,
    Log,
    Terminal,
    Security,
    License,
}

enum BgEvent {
    Overview(Result<Value, RequestError>),
    License(Result<Value, RequestError>),
    IpAddresses(Result<Value, RequestError>),
    Firewall(Result<Value, RequestError>),
    Log(Result<Value, RequestError>),
    Security(Result<Value, RequestError>),
    Exec {
        cmd: String,
        res: Result<Value, RequestError>,
    },
    Action {
        ok_msg: String,
        refresh: NavSection,
        res: Result<Value, RequestError>,
    },
}

#[derive(Debug, Clone)]
enum PendingPin {
    FirstUse {
        endpoint: String,
        fingerprint: String,
    },
    Mismatch {
        endpoint: String,
        expected: String,
        actual: String,
    },
}

pub struct OpenRosDeskApp {
    store: DeskStore,
    mndp: MndpListener,
    rx: mpsc::Receiver<BgEvent>,
    tx: mpsc::Sender<BgEvent>,

    // Launcher state
    launcher_tab: LauncherTab,
    form_name: String,
    form_host: String,
    form_port: String,
    form_tls: bool,
    form_user: String,
    form_password: String,
    form_group: String,
    form_note: String,
    search_saved: String,
    launcher_error: Option<String>,
    pending_pin: Option<PendingPin>,
    connecting: bool,

    // Active session
    client: Option<RouterClient>,
    active_nav: NavSection,
    status_msg: Option<(String, bool)>,
    busy: bool,

    // Cached router data
    overview: Option<Value>,
    license: Option<Value>,
    ip_addresses: Vec<Value>,
    firewall_rules: Vec<Value>,
    logs: Vec<Value>,
    log_filter: String,
    security: Option<Value>,

    // Add IP form
    new_ip_addr: String,
    new_ip_iface: String,
    new_ip_comment: String,

    // Terminal state
    term_input: String,
    term_history: Vec<(String, String, bool)>,

    // Used for initial connect handshake
    connect_rx: Option<Receiver<Result<(RouterClient, Value), RequestError>>>,
}

impl OpenRosDeskApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply_theme(&cc.egui_ctx);
        let (tx, rx) = mpsc::channel();
        Self {
            store: DeskStore::load(),
            mndp: MndpListener::start(),
            rx,
            tx,
            launcher_tab: LauncherTab::Saved,
            form_name: String::new(),
            form_host: "192.168.88.1".into(),
            form_port: "443".into(),
            form_tls: true,
            form_user: "admin".into(),
            form_password: String::new(),
            form_group: String::new(),
            form_note: String::new(),
            search_saved: String::new(),
            launcher_error: None,
            pending_pin: None,
            connecting: false,
            client: None,
            active_nav: NavSection::Dashboard,
            status_msg: None,
            busy: false,
            overview: None,
            license: None,
            ip_addresses: Vec::new(),
            firewall_rules: Vec::new(),
            logs: Vec::new(),
            log_filter: String::new(),
            security: None,
            new_ip_addr: String::new(),
            new_ip_iface: "ether1".into(),
            new_ip_comment: String::new(),
            term_input: String::new(),
            term_history: Vec::new(),
            connect_rx: None,
        }
    }

    fn build_saved_router(&self) -> Result<SavedRouter, String> {
        let host = self.form_host.trim().to_string();
        if host.is_empty() {
            return Err("Host / IP tidak boleh kosong.".into());
        }
        let port: u16 = self
            .form_port
            .trim()
            .parse()
            .map_err(|_| "Port harus berupa angka 1-65535.".to_string())?;
        if port == 0 {
            return Err("Port harus 1-65535.".into());
        }
        let username = self.form_user.trim().to_string();
        if username.is_empty() {
            return Err("Username tidak boleh kosong.".into());
        }
        let name = if self.form_name.trim().is_empty() {
            host.clone()
        } else {
            self.form_name.trim().to_string()
        };
        Ok(SavedRouter {
            name,
            host,
            port,
            use_tls: self.form_tls,
            username,
            group: self.form_group.trim().to_string(),
            note: self.form_note.trim().to_string(),
        })
    }

    fn start_connect(&mut self, override_pin: Option<String>) {
        let router = match self.build_saved_router() {
            Ok(r) => r,
            Err(msg) => {
                self.launcher_error = Some(msg);
                return;
            }
        };
        let ep = router.endpoint_key();
        let pin = override_pin.or_else(|| self.store.pinned_fingerprint(&ep).map(String::from));
        let client = RouterClient {
            host: router.host,
            port: router.port,
            use_tls: router.use_tls,
            username: router.username,
            password: self.form_password.clone(),
            pinned_sha256: pin,
        };
        self.launcher_error = None;
        self.connecting = true;
        let (tx, rx) = mpsc::channel();
        self.connect_rx = Some(rx);
        thread::spawn(move || {
            let res = client
                .get_json("/rest/webfig/overview")
                .map(|v| (client, v));
            let _ = tx.send(res);
        });
    }

    fn poll_background(&mut self) {
        if let Some(rx) = &self.connect_rx
            && let Ok(res) = rx.try_recv()
        {
            self.connect_rx = None;
            self.connecting = false;
            match res {
                Ok((client, overview)) => {
                    let ep = client.endpoint_key();
                    if let Some(fp) = &client.pinned_sha256 {
                        self.store.pin_fingerprint(&ep, fp);
                        let _ = self.store.save();
                    }
                    self.overview = Some(overview);
                    self.client = Some(client);
                    self.active_nav = NavSection::Dashboard;
                    self.status_msg = Some(("Terhubung ke router.".into(), false));
                    self.pending_pin = None;
                    self.refresh_section(NavSection::License);
                }
                Err(RequestError::Tls(TlsError::UntrustedFirstUse { fingerprint })) => {
                    let ep = format!("{}:{}", self.form_host.trim(), self.form_port.trim());
                    self.pending_pin = Some(PendingPin::FirstUse {
                        endpoint: ep,
                        fingerprint,
                    });
                }
                Err(RequestError::Tls(TlsError::FingerprintMismatch { expected, actual })) => {
                    let ep = format!("{}:{}", self.form_host.trim(), self.form_port.trim());
                    self.pending_pin = Some(PendingPin::Mismatch {
                        endpoint: ep,
                        expected,
                        actual,
                    });
                }
                Err(err) => {
                    self.launcher_error = Some(err.to_string());
                }
            }
        }

        while let Ok(ev) = self.rx.try_recv() {
            self.busy = false;
            match ev {
                BgEvent::Overview(Ok(v)) => {
                    self.overview = Some(v);
                }
                BgEvent::License(Ok(v)) => {
                    self.license = Some(v);
                }
                BgEvent::IpAddresses(Ok(v)) => {
                    self.ip_addresses = v.as_array().cloned().unwrap_or_default();
                }
                BgEvent::Firewall(Ok(v)) => {
                    self.firewall_rules = v.as_array().cloned().unwrap_or_default();
                }
                BgEvent::Log(Ok(v)) => {
                    self.logs = v.as_array().cloned().unwrap_or_default();
                }
                BgEvent::Security(Ok(v)) => {
                    self.security = Some(v);
                }
                BgEvent::Exec { cmd, res } => match res {
                    Ok(v) => {
                        let out = v
                            .get("text")
                            .and_then(|t| t.as_str())
                            .map(String::from)
                            .unwrap_or_else(|| {
                                serde_json::to_string_pretty(&v).unwrap_or_default()
                            });
                        self.term_history.push((cmd, out, false));
                    }
                    Err(e) => {
                        self.term_history.push((cmd, e.to_string(), true));
                    }
                },
                BgEvent::Action {
                    ok_msg,
                    refresh,
                    res,
                } => match res {
                    Ok(_) => {
                        self.status_msg = Some((ok_msg, false));
                        self.refresh_section(refresh);
                    }
                    Err(e) => {
                        self.status_msg = Some((e.to_string(), true));
                    }
                },
                BgEvent::Overview(Err(e))
                | BgEvent::License(Err(e))
                | BgEvent::IpAddresses(Err(e))
                | BgEvent::Firewall(Err(e))
                | BgEvent::Log(Err(e))
                | BgEvent::Security(Err(e)) => {
                    self.status_msg = Some((e.to_string(), true));
                }
            }
        }
    }

    fn refresh_section(&mut self, section: NavSection) {
        let Some(client) = self.client.clone() else {
            return;
        };
        let tx = self.tx.clone();
        self.busy = true;
        thread::spawn(move || {
            let ev = match section {
                NavSection::Dashboard | NavSection::Interfaces => {
                    BgEvent::Overview(client.get_json("/rest/webfig/overview"))
                }
                NavSection::License => BgEvent::License(client.get_json("/rest/system/license")),
                NavSection::IpAddresses => {
                    BgEvent::IpAddresses(client.get_json("/rest/ip/address"))
                }
                NavSection::Firewall => {
                    BgEvent::Firewall(client.get_json("/rest/ip/firewall/filter"))
                }
                NavSection::Log => BgEvent::Log(client.get_json("/rest/log")),
                NavSection::Security => {
                    BgEvent::Security(client.get_json("/rest/system/security/cve-kev"))
                }
                NavSection::Terminal => return,
            };
            let _ = tx.send(ev);
        });
    }

    fn run_terminal_cmd(&mut self) {
        let cmd = self.term_input.trim().to_string();
        if cmd.is_empty() {
            return;
        }
        let Some(client) = self.client.clone() else {
            return;
        };
        self.term_input.clear();
        self.busy = true;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = client.post_json("/rest/exec", &json!({ "command": cmd }));
            let _ = tx.send(BgEvent::Exec { cmd, res });
        });
    }

    fn disconnect(&mut self) {
        self.client = None;
        self.overview = None;
        self.license = None;
        self.ip_addresses.clear();
        self.firewall_rules.clear();
        self.logs.clear();
        self.security = None;
        self.term_history.clear();
        self.status_msg = None;
        self.busy = false;
    }

    fn render_launcher(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("launcher_header")
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(16.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("OpenROS")
                            .color(theme::CREAM)
                            .strong()
                            .size(22.0),
                    );
                    ui.label(
                        RichText::new("Desk")
                            .color(theme::ORANGE)
                            .strong()
                            .size(22.0),
                    );
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(concat!("v", env!("CARGO_PKG_VERSION")))
                            .color(theme::ORANGE)
                            .monospace()
                            .size(12.5),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new("Pure Rust GUI · HTTPS/REST · MNDP UDP 5678")
                                .color(theme::MUTED)
                                .size(12.5),
                        );
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::BG).inner_margin(20.0))
            .show(ctx, |ui| {
                ui.columns(2, |cols| {
                    // Left: Connection Form
                    egui::Frame::new()
                        .fill(theme::PANEL)
                        .stroke(Stroke::new(1.0_f32, theme::BORDER))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(18.0)
                        .show(&mut cols[0], |ui| {
                            ui.label(
                                RichText::new("Koneksi Router")
                                    .color(theme::CREAM)
                                    .strong()
                                    .size(17.0),
                            );
                            ui.label(
                                RichText::new(
                                    "Password hanya disimpan di memori sesi (tidak ditulis ke disk).",
                                )
                                .color(theme::MUTED)
                                .size(12.0),
                            );
                            ui.add_space(10.0);

                            egui::Grid::new("conn_form")
                                .num_columns(2)
                                .spacing([12.0, 8.0])
                                .show(ui, |ui| {
                                    ui.label("Nama:");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.form_name)
                                            .hint_text("Opsional, mis. Core-POP1")
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.end_row();

                                    ui.label("Host / IP:");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.form_host)
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.end_row();

                                    ui.label("Port:");
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut self.form_port)
                                                .desired_width(80.0),
                                        );
                                        if ui
                                            .checkbox(&mut self.form_tls, "HTTPS (TLS Pinning)")
                                            .changed()
                                        {
                                            if self.form_tls && self.form_port == "80" {
                                                self.form_port = "443".into();
                                            } else if !self.form_tls && self.form_port == "443" {
                                                self.form_port = "80".into();
                                            }
                                        }
                                    });
                                    ui.end_row();

                                    ui.label("Username:");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.form_user)
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.end_row();

                                    ui.label("Password:");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.form_password)
                                            .password(true)
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.end_row();

                                    ui.label("Grup:");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.form_group)
                                            .hint_text("Opsional, mis. Core / Edge")
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.end_row();

                                    ui.label("Catatan:");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.form_note)
                                            .hint_text("Opsional")
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.end_row();
                                });

                            if let Some(err) = &self.launcher_error {
                                ui.add_space(8.0);
                                ui.colored_label(theme::ERR_RED, err);
                            }

                            ui.add_space(14.0);
                            ui.horizontal(|ui| {
                                let connect_btn = egui::Button::new(
                                    RichText::new(if self.connecting {
                                        "Menghubungkan..."
                                    } else {
                                        "Connect"
                                    })
                                    .color(theme::BG)
                                    .strong(),
                                )
                                .fill(theme::ORANGE)
                                .min_size(egui::vec2(120.0, 34.0));

                                if ui
                                    .add_enabled(!self.connecting, connect_btn)
                                    .clicked()
                                {
                                    self.start_connect(None);
                                }

                                if ui.button("Simpan Router").clicked() {
                                    match self.build_saved_router() {
                                        Ok(r) => {
                                            self.store.upsert_router(r);
                                            if let Err(e) = self.store.save() {
                                                self.launcher_error = Some(e);
                                            } else {
                                                self.launcher_error = None;
                                            }
                                        }
                                        Err(e) => self.launcher_error = Some(e),
                                    }
                                }
                            });
                        });

                    // Right: Saved Routers / Neighbors Tabs
                    egui::Frame::new()
                        .fill(theme::PANEL)
                        .stroke(Stroke::new(1.0_f32, theme::BORDER))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(18.0)
                        .show(&mut cols[1], |ui| {
                            ui.horizontal(|ui| {
                                ui.selectable_value(
                                    &mut self.launcher_tab,
                                    LauncherTab::Saved,
                                    format!("Saved Routers ({})", self.store.routers.len()),
                                );
                                let neighbors = self.mndp.snapshot();
                                ui.selectable_value(
                                    &mut self.launcher_tab,
                                    LauncherTab::Neighbors,
                                    format!("Neighbors MNDP ({})", neighbors.len()),
                                );
                            });
                            ui.separator();

                            match self.launcher_tab {
                                LauncherTab::Saved => self.render_saved_routers(ui),
                                LauncherTab::Neighbors => self.render_neighbors(ui),
                            }
                        });
                });
            });

        // TLS TOFU Pin Confirmation Modal
        if let Some(pin) = self.pending_pin.clone() {
            egui::Window::new(match &pin {
                PendingPin::FirstUse { .. } => "Verifikasi Sertifikat TLS (First Use)",
                PendingPin::Mismatch { .. } => "PERINGATAN: Fingerprint TLS Berubah!",
            })
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width(480.0);
                match pin {
                    PendingPin::FirstUse {
                        endpoint,
                        fingerprint,
                    } => {
                        ui.label(format!(
                            "Koneksi HTTPS pertama ke {endpoint}. Percayai dan pin fingerprint SHA-256 ini?"
                        ));
                        ui.add_space(6.0);
                        ui.monospace(format_fingerprint(&fingerprint));
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui
                                .button(
                                    RichText::new("Trust & Pin")
                                        .color(theme::OK_GREEN)
                                        .strong(),
                                )
                                .clicked()
                            {
                                self.pending_pin = None;
                                self.start_connect(Some(fingerprint));
                            }
                            if ui.button("Batal").clicked() {
                                self.pending_pin = None;
                            }
                        });
                    }
                    PendingPin::Mismatch {
                        endpoint,
                        expected,
                        actual,
                    } => {
                        ui.colored_label(
                            theme::ERR_RED,
                            format!(
                                "Sertifikat server {endpoint} BERBEDA dari pin tersimpan! Bisa jadi rotasi sertifikat atau serangan MITM."
                            ),
                        );
                        ui.add_space(6.0);
                        ui.label("Pin lama:");
                        ui.monospace(format_fingerprint(&expected));
                        ui.label("Sertifikat baru:");
                        ui.monospace(format_fingerprint(&actual));
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui
                                .button(
                                    RichText::new("Perbarui Pin & Connect")
                                        .color(theme::WARN_AMBER)
                                        .strong(),
                                )
                                .clicked()
                            {
                                self.pending_pin = None;
                                self.start_connect(Some(actual));
                            }
                            if ui.button("Batal").clicked() {
                                self.pending_pin = None;
                            }
                        });
                    }
                }
            });
        }
    }

    fn render_saved_routers(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.add(
                egui::TextEdit::singleline(&mut self.search_saved)
                    .hint_text("Cari nama / host / grup...")
                    .desired_width(f32::INFINITY),
            );
        });
        ui.add_space(6.0);

        let filter = self.search_saved.to_ascii_lowercase();
        let mut load_item: Option<SavedRouter> = None;
        let mut delete_key: Option<String> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            let matching: Vec<_> = self
                .store
                .routers
                .iter()
                .filter(|r| {
                    filter.is_empty()
                        || r.name.to_ascii_lowercase().contains(&filter)
                        || r.host.to_ascii_lowercase().contains(&filter)
                        || r.group.to_ascii_lowercase().contains(&filter)
                })
                .cloned()
                .collect();

            if matching.is_empty() {
                ui.colored_label(
                    theme::MUTED,
                    "Belum ada router tersimpan. Isi form di kiri lalu klik 'Simpan Router'.",
                );
                return;
            }

            for r in matching {
                let key = r.endpoint_key();
                let pinned = self.store.pinned_fingerprint(&key).is_some();
                egui::Frame::new()
                    .fill(theme::BG)
                    .stroke(Stroke::new(1.0_f32, theme::BORDER))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(10.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&r.name).strong().color(theme::CREAM));
                                    if !r.group.is_empty() {
                                        ui.label(
                                            RichText::new(format!("[{}]", r.group))
                                                .color(theme::ORANGE)
                                                .size(12.0),
                                        );
                                    }
                                    if pinned {
                                        ui.label(
                                            RichText::new("TLS PIN")
                                                .color(theme::OK_GREEN)
                                                .size(11.0),
                                        );
                                    }
                                });
                                ui.label(
                                    RichText::new(format!(
                                        "{} · user: {}",
                                        r.base_url(),
                                        r.username
                                    ))
                                    .color(theme::MUTED)
                                    .monospace()
                                    .size(12.0),
                                );
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.button("Hapus").clicked() {
                                    delete_key = Some(key.clone());
                                }
                                if ui.button("Pakai").clicked() {
                                    load_item = Some(r.clone());
                                }
                            });
                        });
                    });
                ui.add_space(4.0);
            }
        });

        if let Some(r) = load_item {
            self.form_name = r.name;
            self.form_host = r.host;
            self.form_port = r.port.to_string();
            self.form_tls = r.use_tls;
            self.form_user = r.username;
            self.form_group = r.group;
            self.form_note = r.note;
            self.launcher_error = None;
        }
        if let Some(k) = delete_key {
            self.store.remove_router(&k);
            let _ = self.store.save();
        }
    }

    fn render_neighbors(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if ui.button("Scan Probe").clicked() {
                self.mndp.send_probe();
            }
            if ui.button("Clear").clicked() {
                self.mndp.clear();
            }
            ui.label(
                RichText::new(self.mndp.status())
                    .color(theme::MUTED)
                    .size(12.0),
            );
        });
        ui.add_space(6.0);

        let items = self.mndp.snapshot();
        if items.is_empty() {
            ui.colored_label(
                theme::MUTED,
                "Belum ada perangkat terdeteksi via MNDP (UDP 5678). Pastikan berada di segmen LAN yang sama.",
            );
            return;
        }

        let mut picked = None;
        TableBuilder::new(ui)
            .striped(true)
            .column(Column::auto().at_least(110.0))
            .column(Column::auto().at_least(120.0))
            .column(Column::auto().at_least(110.0))
            .column(Column::auto().at_least(70.0))
            .column(Column::remainder())
            .header(24.0, |mut h| {
                h.col(|ui| {
                    ui.strong("Identity");
                });
                h.col(|ui| {
                    ui.strong("IP Address");
                });
                h.col(|ui| {
                    ui.strong("MAC");
                });
                h.col(|ui| {
                    ui.strong("Version");
                });
                h.col(|ui| {
                    ui.strong("Aksi");
                });
            })
            .body(|mut b| {
                for n in items {
                    b.row(24.0, |mut row| {
                        row.col(|ui| {
                            ui.label(&n.identity);
                        });
                        row.col(|ui| {
                            ui.monospace(&n.ipv4);
                        });
                        row.col(|ui| {
                            ui.monospace(&n.mac);
                        });
                        row.col(|ui| {
                            ui.label(&n.version);
                        });
                        row.col(|ui| {
                            if ui.button("Pilih").clicked() {
                                picked = Some(n.clone());
                            }
                        });
                    });
                }
            });

        if let Some(n) = picked {
            self.form_name = n.identity;
            self.form_host = n.ipv4;
            self.form_port = "443".into();
            self.form_tls = true;
            self.form_note = format!(
                "{} {} ({})",
                n.platform,
                n.board,
                format_uptime(n.uptime_secs)
            );
        }
    }

    fn render_workspace(&mut self, ctx: &egui::Context) {
        let identity = self
            .overview
            .as_ref()
            .and_then(|v| v.get("identity"))
            .and_then(|v| v.as_str())
            .unwrap_or("OpenROS")
            .to_string();
        let version = self
            .overview
            .as_ref()
            .and_then(|v| v.get("version"))
            .and_then(|v| v.as_str())
            .unwrap_or("-")
            .to_string();
        let safe_mode = self
            .overview
            .as_ref()
            .and_then(|v| v.get("safe_mode"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let endpoint = self
            .client
            .as_ref()
            .map(RouterClient::endpoint_key)
            .unwrap_or_default();

        egui::TopBottomPanel::top("ws_top")
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(12.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("OpenROS")
                            .color(theme::CREAM)
                            .strong()
                            .size(18.0),
                    );
                    ui.label(
                        RichText::new("Desk")
                            .color(theme::ORANGE)
                            .strong()
                            .size(18.0),
                    );
                    ui.separator();
                    ui.label(RichText::new(&identity).strong().color(theme::CREAM));
                    ui.label(
                        RichText::new(format!("({endpoint}) · v{version}"))
                            .color(theme::MUTED)
                            .monospace()
                            .size(12.5),
                    );
                    if safe_mode {
                        ui.label(
                            RichText::new(" SAFE MODE ")
                                .background_color(theme::WARN_AMBER)
                                .color(theme::BG)
                                .strong(),
                        );
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Disconnect").clicked() {
                            self.disconnect();
                        }
                        if ui
                            .add_enabled(!self.busy, egui::Button::new("Refresh"))
                            .clicked()
                        {
                            self.refresh_section(self.active_nav);
                        }
                        if self.busy {
                            ui.spinner();
                        }
                    });
                });
            });

        egui::SidePanel::left("ws_nav")
            .resizable(false)
            .default_width(196.0)
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(12.0))
            .show(ctx, |ui| {
                let items = [
                    (NavSection::Dashboard, "Dashboard"),
                    (NavSection::Interfaces, "Interfaces"),
                    (NavSection::IpAddresses, "IP Addresses"),
                    (NavSection::Firewall, "Firewall Filter"),
                    (NavSection::Log, "Log"),
                    (NavSection::Terminal, "Terminal"),
                    (NavSection::Security, "Security CVE/KEV"),
                    (NavSection::License, "License (MIT)"),
                ];
                for (sec, label) in items {
                    let selected = self.active_nav == sec;
                    let text = if selected {
                        RichText::new(label).color(theme::BG).strong()
                    } else {
                        RichText::new(label).color(theme::CREAM)
                    };
                    let btn = egui::Button::new(text)
                        .fill(if selected {
                            theme::ORANGE
                        } else {
                            theme::PANEL
                        })
                        .min_size(egui::vec2(ui.available_width(), 32.0));
                    if ui.add(btn).clicked() {
                        self.active_nav = sec;
                        self.refresh_section(sec);
                    }
                }
            });

        if let Some((msg, is_err)) = &self.status_msg {
            egui::TopBottomPanel::bottom("ws_status")
                .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(8.0))
                .show(ctx, |ui| {
                    ui.colored_label(
                        if *is_err {
                            theme::ERR_RED
                        } else {
                            theme::OK_GREEN
                        },
                        msg,
                    );
                });
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::BG).inner_margin(18.0))
            .show(ctx, |ui| match self.active_nav {
                NavSection::Dashboard => self.render_dashboard(ui),
                NavSection::Interfaces => self.render_interfaces(ui),
                NavSection::IpAddresses => self.render_ip_addresses(ui),
                NavSection::Firewall => self.render_firewall(ui),
                NavSection::Log => self.render_log(ui),
                NavSection::Terminal => self.render_terminal(ui),
                NavSection::Security => self.render_security(ui),
                NavSection::License => self.render_license(ui),
            });
    }

    fn render_dashboard(&self, ui: &mut Ui) {
        ui.heading(RichText::new("Dashboard & System Resources").color(theme::CREAM));
        ui.add_space(10.0);
        let Some(ov) = &self.overview else {
            ui.label("Memuat data...");
            return;
        };
        let res = ov.get("resources");
        let uptime = res
            .and_then(|r| r.get("uptime_secs"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let total_kib = res
            .and_then(|r| r.get("total_memory_kib"))
            .and_then(|v| v.as_u64())
            .unwrap_or(1);
        let free_kib = res
            .and_then(|r| r.get("free_memory_kib"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let used_ratio = (total_kib.saturating_sub(free_kib)) as f32 / total_kib.max(1) as f32;
        let cpu_count = res
            .and_then(|r| r.get("cpu_count"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let kernel = res
            .and_then(|r| r.get("kernel"))
            .and_then(|v| v.as_str())
            .unwrap_or("-");
        let arch = res
            .and_then(|r| r.get("architecture"))
            .and_then(|v| v.as_str())
            .unwrap_or("-");
        let if_count = ov
            .get("interfaces")
            .and_then(|v| v.as_array())
            .map(Vec::len)
            .unwrap_or(0);

        ui.columns(3, |cols| {
            metric_card(&mut cols[0], "Uptime", &format_uptime(uptime as u32));
            metric_card(&mut cols[1], "CPU Cores", &format!("{cpu_count} ({arch})"));
            metric_card(
                &mut cols[2],
                "Interfaces",
                &format!("{if_count} aktif/terdaftar"),
            );
        });
        ui.add_space(12.0);
        egui::Frame::new()
            .fill(theme::PANEL)
            .stroke(Stroke::new(1.0_f32, theme::BORDER))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(16.0)
            .show(ui, |ui| {
                ui.label(RichText::new("Memory Usage").color(theme::ORANGE).strong());
                ui.add(
                    egui::ProgressBar::new(used_ratio)
                        .text(format!(
                            "Terpakai {:.1} MiB / {:.1} MiB (bebas {:.1} MiB)",
                            total_kib.saturating_sub(free_kib) as f64 / 1024.0,
                            total_kib as f64 / 1024.0,
                            free_kib as f64 / 1024.0
                        ))
                        .fill(if used_ratio > 0.85 {
                            theme::ERR_RED
                        } else {
                            theme::ORANGE
                        }),
                );
                ui.add_space(8.0);
                ui.label(format!("Kernel: {kernel}"));
                if let Some(lic) = &self.license {
                    let sw = lic
                        .get("software-id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("-");
                    ui.label(format!("Software ID: {sw} · Lisensi: MIT License"));
                }
            });
    }

    fn render_interfaces(&self, ui: &mut Ui) {
        ui.heading(RichText::new("Interfaces").color(theme::CREAM));
        ui.add_space(8.0);
        let ifaces = self
            .overview
            .as_ref()
            .and_then(|v| v.get("interfaces"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        TableBuilder::new(ui)
            .striped(true)
            .column(Column::auto().at_least(110.0))
            .column(Column::auto().at_least(80.0))
            .column(Column::auto().at_least(65.0))
            .column(Column::auto().at_least(130.0))
            .column(Column::auto().at_least(85.0))
            .column(Column::auto().at_least(100.0))
            .column(Column::remainder())
            .header(26.0, |mut h| {
                for title in [
                    "Name", "Type", "MTU", "MAC", "Status", "RX Bytes", "TX Bytes",
                ] {
                    h.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|mut b| {
                for i in ifaces {
                    b.row(24.0, |mut row| {
                        let running = i.get("running").and_then(|v| v.as_bool()).unwrap_or(false);
                        let disabled = i.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false);
                        row.col(|ui| {
                            ui.label(json_str(&i, "name"));
                        });
                        row.col(|ui| {
                            ui.label(json_str(&i, "type"));
                        });
                        row.col(|ui| {
                            ui.monospace(json_str(&i, "mtu"));
                        });
                        row.col(|ui| {
                            ui.monospace(json_str(&i, "mac"));
                        });
                        row.col(|ui| {
                            if disabled {
                                ui.colored_label(theme::MUTED, "disabled");
                            } else if running {
                                ui.colored_label(theme::OK_GREEN, "running");
                            } else {
                                ui.colored_label(theme::WARN_AMBER, "down");
                            }
                        });
                        row.col(|ui| {
                            ui.monospace(json_str(&i, "rx_bytes"));
                        });
                        row.col(|ui| {
                            ui.monospace(json_str(&i, "tx_bytes"));
                        });
                    });
                }
            });
    }

    fn render_ip_addresses(&mut self, ui: &mut Ui) {
        ui.heading(RichText::new("IP Addresses").color(theme::CREAM));
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("Address:");
            ui.add(
                egui::TextEdit::singleline(&mut self.new_ip_addr)
                    .hint_text("10.0.0.1/24")
                    .desired_width(140.0),
            );
            ui.label("Interface:");
            ui.add(egui::TextEdit::singleline(&mut self.new_ip_iface).desired_width(100.0));
            ui.label("Comment:");
            ui.add(egui::TextEdit::singleline(&mut self.new_ip_comment).desired_width(140.0));
            if ui.button("Tambah").clicked()
                && !self.new_ip_addr.trim().is_empty()
                && let Some(client) = self.client.clone()
            {
                let body = json!({
                    "address": self.new_ip_addr.trim(),
                    "interface": self.new_ip_iface.trim(),
                    "comment": self.new_ip_comment.trim(),
                });
                let tx = self.tx.clone();
                self.busy = true;
                self.new_ip_addr.clear();
                self.new_ip_comment.clear();
                thread::spawn(move || {
                    let res = client.post_json("/rest/ip/address", &body);
                    let _ = tx.send(BgEvent::Action {
                        ok_msg: "IP address ditambahkan.".into(),
                        refresh: NavSection::IpAddresses,
                        res,
                    });
                });
            }
        });
        ui.add_space(8.0);

        let mut del_id: Option<String> = None;
        TableBuilder::new(ui)
            .striped(true)
            .column(Column::auto().at_least(60.0))
            .column(Column::auto().at_least(150.0))
            .column(Column::auto().at_least(100.0))
            .column(Column::auto().at_least(150.0))
            .column(Column::remainder())
            .header(26.0, |mut h| {
                for t in ["ID", "Address", "Interface", "Comment", "Aksi"] {
                    h.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|mut b| {
                for row_data in &self.ip_addresses {
                    let id = json_str(row_data, ".id");
                    b.row(24.0, |mut row| {
                        row.col(|ui| {
                            ui.monospace(&id);
                        });
                        row.col(|ui| {
                            ui.monospace(json_str(row_data, "address"));
                        });
                        row.col(|ui| {
                            ui.label(json_str(row_data, "interface"));
                        });
                        row.col(|ui| {
                            ui.label(json_str(row_data, "comment"));
                        });
                        row.col(|ui| {
                            if !id.is_empty() && ui.button("Hapus").clicked() {
                                del_id = Some(id.clone());
                            }
                        });
                    });
                }
            });

        if let Some(id) = del_id
            && let Some(client) = self.client.clone()
        {
            let tx = self.tx.clone();
            self.busy = true;
            thread::spawn(move || {
                let res = client.delete(&format!("/rest/ip/address/{id}"));
                let _ = tx.send(BgEvent::Action {
                    ok_msg: format!("IP address {id} dihapus."),
                    refresh: NavSection::IpAddresses,
                    res,
                });
            });
        }
    }

    fn render_firewall(&self, ui: &mut Ui) {
        ui.heading(RichText::new("Firewall Filter Rules").color(theme::CREAM));
        ui.add_space(8.0);
        TableBuilder::new(ui)
            .striped(true)
            .column(Column::auto().at_least(55.0))
            .column(Column::auto().at_least(85.0))
            .column(Column::auto().at_least(85.0))
            .column(Column::auto().at_least(80.0))
            .column(Column::auto().at_least(110.0))
            .column(Column::remainder())
            .header(26.0, |mut h| {
                for t in ["ID", "Chain", "Action", "Proto", "Dst Port", "Comment"] {
                    h.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|mut b| {
                for r in &self.firewall_rules {
                    b.row(24.0, |mut row| {
                        row.col(|ui| {
                            ui.monospace(json_str(r, ".id"));
                        });
                        row.col(|ui| {
                            ui.label(json_str(r, "chain"));
                        });
                        row.col(|ui| {
                            ui.label(json_str(r, "action"));
                        });
                        row.col(|ui| {
                            ui.label(json_str(r, "protocol"));
                        });
                        row.col(|ui| {
                            ui.monospace(json_str(r, "dst-port"));
                        });
                        row.col(|ui| {
                            ui.label(json_str(r, "comment"));
                        });
                    });
                }
            });
    }

    fn render_log(&mut self, ui: &mut Ui) {
        ui.heading(RichText::new("Log Viewer").color(theme::CREAM));
        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.add(
                egui::TextEdit::singleline(&mut self.log_filter)
                    .hint_text("topik / pesan...")
                    .desired_width(240.0),
            );
        });
        ui.add_space(8.0);
        let q = self.log_filter.to_ascii_lowercase();
        let filtered: Vec<_> = self
            .logs
            .iter()
            .filter(|l| {
                if q.is_empty() {
                    return true;
                }
                let t = json_str(l, "topics").to_ascii_lowercase();
                let m = json_str(l, "message").to_ascii_lowercase();
                t.contains(&q) || m.contains(&q)
            })
            .collect();

        TableBuilder::new(ui)
            .striped(true)
            .column(Column::auto().at_least(90.0))
            .column(Column::auto().at_least(130.0))
            .column(Column::remainder())
            .header(24.0, |mut h| {
                for t in ["Time", "Topics", "Message"] {
                    h.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|mut b| {
                for l in filtered {
                    b.row(22.0, |mut row| {
                        row.col(|ui| {
                            ui.monospace(json_str(l, "time"));
                        });
                        row.col(|ui| {
                            ui.monospace(json_str(l, "topics"));
                        });
                        row.col(|ui| {
                            ui.label(json_str(l, "message"));
                        });
                    });
                }
            });
    }

    fn render_terminal(&mut self, ui: &mut Ui) {
        ui.heading(RichText::new("Terminal (REST /rest/exec)").color(theme::CREAM));
        ui.add_space(8.0);
        egui::ScrollArea::vertical()
            .max_height((ui.available_height() - 50.0).max(200.0))
            .stick_to_bottom(true)
            .show(ui, |ui| {
                if self.term_history.is_empty() {
                    ui.colored_label(
                        theme::MUTED,
                        "Contoh perintah: /system resource print, /interface print, /system license print",
                    );
                }
                for (cmd, out, is_err) in &self.term_history {
                    ui.label(RichText::new(format!("> {cmd}")).color(theme::ORANGE).monospace());
                    ui.label(
                        RichText::new(out)
                            .color(if *is_err { theme::ERR_RED } else { theme::CREAM })
                            .monospace(),
                    );
                    ui.add_space(6.0);
                }
            });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.term_input)
                    .hint_text("Ketik perintah RouterOS lalu Enter...")
                    .font(egui::TextStyle::Monospace)
                    .desired_width(ui.available_width() - 90.0),
            );
            let run_clicked = ui.button("Run").clicked();
            if run_clicked || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) {
                self.run_terminal_cmd();
                resp.request_focus();
            }
        });
    }

    fn render_security(&self, ui: &mut Ui) {
        ui.heading(RichText::new("Security Audit — SBOM / CVE / CISA KEV").color(theme::CREAM));
        ui.add_space(10.0);
        let Some(sec) = &self.security else {
            ui.colored_label(theme::MUTED, "Belum ada data audit. Klik Refresh.");
            return;
        };
        let pretty = serde_json::to_string_pretty(sec).unwrap_or_default();
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.monospace(pretty);
        });
    }

    fn render_license(&self, ui: &mut Ui) {
        ui.heading(RichText::new("License & Attribution (MIT)").color(theme::CREAM));
        ui.add_space(10.0);
        let Some(lic) = &self.license else {
            ui.colored_label(theme::MUTED, "Memuat informasi lisensi...");
            return;
        };
        egui::Frame::new()
            .fill(theme::PANEL)
            .stroke(Stroke::new(1.0_f32, theme::BORDER))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(18.0)
            .show(ui, |ui| {
                for (label, key) in [
                    ("Product", "product"),
                    ("Version", "version"),
                    ("Software ID", "software-id"),
                    ("License", "license"),
                    ("Copyright", "copyright"),
                    ("Upstream Ref", "upstream-reference"),
                    ("License File", "license-file"),
                    ("Third-Party Notices", "third-party-notices"),
                    ("Notice", "notice"),
                ] {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("{label}:"))
                                .color(theme::ORANGE)
                                .strong(),
                        );
                        ui.monospace(json_str(lic, key));
                    });
                }
            });
    }
}

impl eframe::App for OpenRosDeskApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_background();
        if self.client.is_some() {
            self.render_workspace(ctx);
        } else {
            self.render_launcher(ctx);
        }
        // Keep MNDP & background responses responsive without burning CPU.
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
    }
}

fn metric_card(ui: &mut Ui, label: &str, value: &str) {
    egui::Frame::new()
        .fill(theme::PANEL)
        .stroke(Stroke::new(1.0_f32, theme::BORDER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(14.0)
        .show(ui, |ui| {
            ui.label(RichText::new(label).color(theme::MUTED).size(12.5));
            ui.label(RichText::new(value).color(theme::CREAM).strong().size(20.0));
        });
}

fn json_str(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}
