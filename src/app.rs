//! Main egui MDI multi-window application for OpenROS Desk.

use std::collections::BTreeMap;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, CornerRadius, Layout, RichText, Stroke, Ui};
use egui_extras::{Column, TableBuilder};
use serde_json::{Value, json};

use crate::client::{RequestError, RouterClient, TlsError, format_fingerprint};
use crate::mndp::{MndpListener, format_uptime};
use crate::store::{DeskStore, SavedRouter};
use crate::telemetry::{TelemetryHistory, parse_sfp_monitor};
use crate::theme;
use crate::windows::{
    CrudModal, CveFilter, RouterData, UiScratch, WinAction, WinKind, modal_to_request,
    render_crud_modal, render_window_body,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LauncherTab {
    Saved,
    Neighbors,
}

enum BgEvent {
    Overview(Result<Value, RequestError>),
    License(Result<Value, RequestError>),
    Table {
        kind: WinKind,
        res: Result<Value, RequestError>,
    },
    Security(Result<Value, RequestError>),
    SfpMonitor {
        iface: String,
        res: Result<Value, RequestError>,
    },
    Exec {
        cmd: String,
        res: Result<Value, RequestError>,
    },
    Ping(Result<Value, RequestError>),
    Action {
        ok_msg: String,
        refresh: WinKind,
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

struct OpenWindow {
    kind: WinKind,
    pos: Option<[f32; 2]>,
    force_pos: Option<[f32; 2]>,
    force_size: Option<[f32; 2]>,
    collapsed: bool,
}

pub struct OpenRosDeskApp {
    store: DeskStore,
    mndp: MndpListener,
    rx: mpsc::Receiver<BgEvent>,
    tx: mpsc::Sender<BgEvent>,
    started_at: Instant,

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

    // Active session & MDI windows
    client: Option<RouterClient>,
    open_windows: Vec<OpenWindow>,
    active_modal: Option<CrudModal>,
    status_msg: Option<(String, bool)>,
    busy: bool,
    auto_poll: bool,
    last_poll: Instant,

    // Telemetry & cached router data
    telemetry: TelemetryHistory,
    chart_iface: String,
    data: RouterData,
    table_filters: BTreeMap<String, String>,

    // Security & tools state
    cve_filter: CveFilter,
    cve_layer: String,
    term_input: String,
    term_history: Vec<(String, String, bool)>,
    ping_target: String,
    ping_output: String,

    connect_rx: Option<Receiver<Result<(RouterClient, Value), RequestError>>>,
}

impl OpenRosDeskApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply_theme(&cc.egui_ctx);
        let (tx, rx) = mpsc::channel();
        let now = Instant::now();
        Self {
            store: DeskStore::load(),
            mndp: MndpListener::start(),
            rx,
            tx,
            started_at: now,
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
            open_windows: Vec::new(),
            active_modal: None,
            status_msg: None,
            busy: false,
            auto_poll: true,
            last_poll: now,
            telemetry: TelemetryHistory::default(),
            chart_iface: String::new(),
            data: RouterData::default(),
            table_filters: BTreeMap::new(),
            cve_filter: CveFilter::All,
            cve_layer: "all".into(),
            term_input: String::new(),
            term_history: Vec::new(),
            ping_target: "1.1.1.1".into(),
            ping_output: String::new(),
            connect_rx: None,
        }
    }

    fn elapsed_secs(&self) -> f64 {
        self.started_at.elapsed().as_secs_f64()
    }

    fn open_or_focus(&mut self, kind: WinKind) {
        if let Some(w) = self.open_windows.iter_mut().find(|w| w.kind == kind) {
            w.collapsed = false;
            return;
        }
        let n = self.open_windows.len() as f32;
        let offset = (n % 8.0) * 28.0;
        let default_pos = [216.0 + offset, 58.0 + offset];
        self.open_windows.push(OpenWindow {
            kind: kind.clone(),
            pos: Some(default_pos),
            force_pos: Some(default_pos),
            force_size: None,
            collapsed: false,
        });
        self.refresh_window(&kind);
    }

    fn tile_windows(&mut self, avail: egui::Rect) {
        let count = self.open_windows.len();
        if count == 0 {
            return;
        }
        let cols = if count <= 1 {
            1
        } else if count <= 4 {
            2
        } else {
            3
        };
        let rows = count.div_ceil(cols);
        let pad = 8.0;
        let cell_w = ((avail.width() - pad * (cols as f32 + 1.0)) / cols as f32).max(260.0);
        let cell_h = ((avail.height() - pad * (rows as f32 + 1.0)) / rows as f32).max(200.0);

        for (i, w) in self.open_windows.iter_mut().enumerate() {
            let c = (i % cols) as f32;
            let r = (i / cols) as f32;
            let x = avail.min.x + pad + c * (cell_w + pad);
            let y = avail.min.y + pad + r * (cell_h + pad);
            w.collapsed = false;
            w.force_pos = Some([x, y]);
            w.force_size = Some([cell_w, cell_h]);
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

    fn record_overview(&mut self, v: Value) {
        self.telemetry.record_overview(self.elapsed_secs(), &v);
        if self.chart_iface.is_empty()
            && let Some(first) = v
                .get("interfaces")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|i| i.get("name"))
                .and_then(Value::as_str)
        {
            self.chart_iface = first.to_string();
        }
        self.data.overview = Some(v);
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
                    self.data.clear();
                    self.telemetry.clear();
                    self.chart_iface.clear();
                    self.record_overview(overview);
                    self.client = Some(client);
                    self.open_windows.clear();
                    // Open Dashboard + Interfaces side-by-side by default (MDI feel).
                    self.open_windows.push(OpenWindow {
                        kind: WinKind::Dashboard,
                        pos: Some([212.0, 56.0]),
                        force_pos: Some([212.0, 56.0]),
                        force_size: Some([560.0, 490.0]),
                        collapsed: false,
                    });
                    self.open_windows.push(OpenWindow {
                        kind: WinKind::Interfaces,
                        pos: Some([784.0, 56.0]),
                        force_pos: Some([784.0, 56.0]),
                        force_size: Some([560.0, 320.0]),
                        collapsed: false,
                    });
                    self.last_poll = Instant::now();
                    self.status_msg = Some((
                        "Terhubung. Klik menu kiri untuk membuka multi-window.".into(),
                        false,
                    ));
                    self.pending_pin = None;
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
                BgEvent::Overview(Ok(v)) => self.record_overview(v),
                BgEvent::License(Ok(v)) => self.data.license = Some(v),
                BgEvent::Security(Ok(v)) => self.data.security = Some(v),
                BgEvent::Table { kind, res: Ok(v) } => {
                    let arr = v.as_array().cloned().unwrap_or_default();
                    match kind {
                        WinKind::IpAddresses => self.data.ip_addresses = arr,
                        WinKind::IpRoutes => self.data.routes = arr,
                        WinKind::IpArp => self.data.arp = arr,
                        WinKind::IpDhcpLeases => self.data.dhcp_leases = arr,
                        WinKind::IpDnsStatic => self.data.dns_static = arr,
                        WinKind::FirewallFilter => self.data.firewall_rules = arr,
                        WinKind::SystemUsers => self.data.users = arr,
                        WinKind::Log => self.data.logs = arr,
                        _ => {}
                    }
                }
                BgEvent::SfpMonitor { iface, res: Ok(v) } => {
                    let parsed = parse_sfp_monitor(&v);
                    let raw = v
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    self.data.sfp_map.insert(iface.clone(), (parsed, raw));
                    self.status_msg = Some((format!("SFP DDM {iface} diperbarui."), false));
                }
                BgEvent::Exec { cmd, res } => match res {
                    Ok(v) => {
                        let out = v
                            .get("text")
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| {
                                serde_json::to_string_pretty(&v).unwrap_or_default()
                            });
                        self.term_history.push((cmd, out, false));
                    }
                    Err(e) => self.term_history.push((cmd, e.to_string(), true)),
                },
                BgEvent::Ping(res) => match res {
                    Ok(v) => {
                        self.ping_output = v
                            .get("text")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                    }
                    Err(e) => self.ping_output = format!("Error: {e}"),
                },
                BgEvent::Action {
                    ok_msg,
                    refresh,
                    res,
                } => match res {
                    Ok(_) => {
                        self.status_msg = Some((ok_msg, false));
                        self.refresh_window(&refresh);
                    }
                    Err(e) => self.status_msg = Some((e.to_string(), true)),
                },
                BgEvent::Overview(Err(e))
                | BgEvent::License(Err(e))
                | BgEvent::Security(Err(e))
                | BgEvent::Table { res: Err(e), .. }
                | BgEvent::SfpMonitor { res: Err(e), .. } => {
                    self.status_msg = Some((e.to_string(), true));
                }
            }
        }

        if self.client.is_some()
            && self.auto_poll
            && !self.busy
            && self
                .open_windows
                .iter()
                .any(|w| matches!(w.kind, WinKind::Dashboard | WinKind::Interfaces))
            && self.last_poll.elapsed() >= Duration::from_secs(2)
        {
            self.last_poll = Instant::now();
            self.refresh_window(&WinKind::Dashboard);
        }
    }

    fn refresh_window(&mut self, kind: &WinKind) {
        let Some(client) = self.client.clone() else {
            return;
        };
        let tx = self.tx.clone();
        let kind_owned = kind.clone();
        self.busy = true;
        self.last_poll = Instant::now();
        thread::spawn(move || {
            let ev = match &kind_owned {
                WinKind::Dashboard | WinKind::Interfaces => {
                    BgEvent::Overview(client.get_json("/rest/webfig/overview"))
                }
                WinKind::Sfp(iface) => {
                    let cmd = format!("/interface ethernet monitor {iface}");
                    let res = client.post_json("/rest/exec", &json!({ "command": cmd }));
                    BgEvent::SfpMonitor {
                        iface: iface.clone(),
                        res,
                    }
                }
                WinKind::SystemLicense => BgEvent::License(client.get_json("/rest/system/license")),
                WinKind::Security => {
                    BgEvent::Security(client.get_json("/rest/system/security/cve-kev"))
                }
                WinKind::IpAddresses => BgEvent::Table {
                    kind: kind_owned,
                    res: client.get_json("/rest/ip/address"),
                },
                WinKind::IpRoutes => BgEvent::Table {
                    kind: kind_owned,
                    res: client.get_json("/rest/ip/route"),
                },
                WinKind::IpArp => BgEvent::Table {
                    kind: kind_owned,
                    res: client.get_json("/rest/ip/arp"),
                },
                WinKind::IpDhcpLeases => BgEvent::Table {
                    kind: kind_owned,
                    res: client.get_json("/rest/ip/dhcp-server/lease"),
                },
                WinKind::IpDnsStatic => BgEvent::Table {
                    kind: kind_owned,
                    res: client.get_json("/rest/ip/dns/static"),
                },
                WinKind::FirewallFilter => BgEvent::Table {
                    kind: kind_owned,
                    res: client.get_json("/rest/ip/firewall/filter"),
                },
                WinKind::SystemUsers => BgEvent::Table {
                    kind: kind_owned,
                    res: client.get_json("/rest/user"),
                },
                WinKind::Log => BgEvent::Table {
                    kind: kind_owned,
                    res: client.get_json("/rest/log"),
                },
                WinKind::Terminal | WinKind::Ping => return,
            };
            let _ = tx.send(ev);
        });
    }

    fn handle_actions(&mut self, actions: Vec<WinAction>) {
        for act in actions {
            match act {
                WinAction::Refresh(k) => self.refresh_window(&k),
                WinAction::OpenSfp(iface) => {
                    let kind = WinKind::Sfp(iface);
                    self.open_or_focus(kind.clone());
                    self.refresh_window(&kind);
                }
                WinAction::OpenModal(m) => self.active_modal = Some(m),
                WinAction::CloseModal => self.active_modal = None,
                WinAction::SubmitModal(m) => {
                    self.active_modal = None;
                    if let Some(client) = self.client.clone() {
                        let (path, body, refresh, ok_msg) = modal_to_request(&m);
                        let tx = self.tx.clone();
                        self.busy = true;
                        thread::spawn(move || {
                            let res = client.post_json(path, &body);
                            let _ = tx.send(BgEvent::Action {
                                ok_msg: ok_msg.into(),
                                refresh,
                                res,
                            });
                        });
                    }
                }
                WinAction::DeleteItem {
                    endpoint,
                    ok_msg,
                    refresh,
                } => {
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.busy = true;
                        thread::spawn(move || {
                            let res = client.delete(&endpoint);
                            let _ = tx.send(BgEvent::Action {
                                ok_msg,
                                refresh,
                                res,
                            });
                        });
                    }
                }
                WinAction::RunTerminal(cmd) => {
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.busy = true;
                        thread::spawn(move || {
                            let res = client.post_json("/rest/exec", &json!({ "command": cmd }));
                            let _ = tx.send(BgEvent::Exec { cmd, res });
                        });
                    }
                }
                WinAction::RunPing(target) => {
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.busy = true;
                        self.ping_output = format!("Running ping to {target}...");
                        let cmd = format!("/tool ping count=4 address={target}");
                        thread::spawn(move || {
                            let res = client.post_json("/rest/exec", &json!({ "command": cmd }));
                            let _ = tx.send(BgEvent::Ping(res));
                        });
                    }
                }
                WinAction::RunCveScan => {
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.busy = true;
                        self.status_msg =
                            Some(("Menjalankan scan live OSV / CISA KEV...".into(), false));
                        thread::spawn(move || {
                            let res =
                                client.post_json("/rest/system/security/cve-kev/scan", &json!({}));
                            let _ = tx.send(BgEvent::Security(res));
                        });
                    }
                }
            }
        }
    }

    fn disconnect(&mut self) {
        self.client = None;
        self.open_windows.clear();
        self.active_modal = None;
        self.data.clear();
        self.telemetry.clear();
        self.chart_iface.clear();
        self.term_history.clear();
        self.ping_output.clear();
        self.status_msg = None;
        self.busy = false;
    }

    fn render_launcher(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("launcher_header")
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(16.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    theme::draw_brand_logo(ui, 30.0);
                    ui.add_space(6.0);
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
                        RichText::new(concat!("v", env!("CARGO_PKG_VERSION"), "-dev"))
                            .color(theme::ORANGE)
                            .monospace()
                            .size(12.5),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new("MDI Multi-Window · Pure Rust · MNDP UDP 5678")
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
                                            .hint_text("Opsional")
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
                                let btn = egui::Button::new(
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
                                if ui.add_enabled(!self.connecting, btn).clicked() {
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
                        ui.monospace(format_fingerprint(&fingerprint));
                        ui.add_space(10.0);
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
                            format!("Sertifikat {endpoint} BERBEDA dari pin tersimpan!"),
                        );
                        ui.monospace(format!("Lama: {}", format_fingerprint(&expected)));
                        ui.monospace(format!("Baru: {}", format_fingerprint(&actual)));
                        ui.add_space(10.0);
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
        ui.add(
            egui::TextEdit::singleline(&mut self.search_saved)
                .hint_text("Cari nama / host / grup...")
                .desired_width(f32::INFINITY),
        );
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
                ui.colored_label(theme::MUTED, "Belum ada router tersimpan.");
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
                                            RichText::new("PIN").color(theme::OK_GREEN).size(11.0),
                                        );
                                    }
                                });
                                ui.label(
                                    RichText::new(format!("{} · {}", r.base_url(), r.username))
                                        .color(theme::MUTED)
                                        .monospace()
                                        .size(11.5),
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
                    .size(11.5),
            );
        });
        ui.add_space(6.0);
        let items = self.mndp.snapshot();
        if items.is_empty() {
            ui.colored_label(
                theme::MUTED,
                "Belum ada perangkat terdeteksi via MNDP (UDP 5678).",
            );
            return;
        }
        let mut picked = None;
        TableBuilder::new(ui)
            .striped(true)
            .column(Column::auto().at_least(105.0))
            .column(Column::auto().at_least(115.0))
            .column(Column::auto().at_least(110.0))
            .column(Column::auto().at_least(65.0))
            .column(Column::remainder())
            .header(22.0, |mut h| {
                for t in ["Identity", "IP", "MAC", "Ver", ""] {
                    h.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|mut b| {
                for n in items {
                    b.row(22.0, |mut row| {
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
                            if ui.small_button("Pilih").clicked() {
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
            .data
            .overview
            .as_ref()
            .and_then(|v| v.get("identity"))
            .and_then(Value::as_str)
            .unwrap_or("OpenROS")
            .to_string();
        let version = self
            .data
            .overview
            .as_ref()
            .and_then(|v| v.get("version"))
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_string();
        let safe_mode = self
            .data
            .overview
            .as_ref()
            .and_then(|v| v.get("safe_mode"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let endpoint = self
            .client
            .as_ref()
            .map(RouterClient::endpoint_key)
            .unwrap_or_default();

        let mut want_tile = false;
        let mut want_close_all = false;

        // Top Bar
        egui::TopBottomPanel::top("ws_top")
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(8.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    theme::draw_brand_logo(ui, 22.0);
                    ui.label(
                        RichText::new("OpenROS")
                            .color(theme::CREAM)
                            .strong()
                            .size(16.0),
                    );
                    ui.label(
                        RichText::new("Desk")
                            .color(theme::ORANGE)
                            .strong()
                            .size(16.0),
                    );
                    ui.separator();
                    ui.label(RichText::new(&identity).strong().color(theme::CREAM));
                    ui.label(
                        RichText::new(format!("{endpoint} · v{version}"))
                            .color(theme::MUTED)
                            .monospace()
                            .size(12.0),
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
                        if ui.button("Close All").clicked() {
                            want_close_all = true;
                        }
                        if ui.button("Tile").clicked() {
                            want_tile = true;
                        }
                        ui.checkbox(&mut self.auto_poll, "Auto 2s");
                        if self.busy {
                            ui.spinner();
                        }
                    });
                });
            });

        // Bottom MDI Taskbar (list of open windows + status)
        let mut focus_idx: Option<usize> = None;
        egui::TopBottomPanel::bottom("ws_taskbar")
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(6.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    for (i, w) in self.open_windows.iter().enumerate() {
                        let label = if w.collapsed {
                            format!("▸ {}", w.kind.title())
                        } else {
                            w.kind.title()
                        };
                        let btn = egui::Button::new(RichText::new(label).size(12.0).color(
                            if w.collapsed {
                                theme::MUTED
                            } else {
                                theme::CREAM
                            },
                        ))
                        .fill(if w.collapsed {
                            theme::BG
                        } else {
                            theme::PANEL_HOVER
                        })
                        .stroke(Stroke::new(
                            1.0_f32,
                            if w.collapsed {
                                theme::BORDER
                            } else {
                                theme::ORANGE
                            },
                        ));
                        if ui.add(btn).clicked() {
                            focus_idx = Some(i);
                        }
                    }
                    if let Some((msg, is_err)) = &self.status_msg {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.colored_label(
                                if *is_err {
                                    theme::ERR_RED
                                } else {
                                    theme::OK_GREEN
                                },
                                RichText::new(msg).size(12.0),
                            );
                        });
                    }
                });
            });

        if let Some(i) = focus_idx {
            self.open_windows[i].collapsed = false;
            let k = self.open_windows[i].kind.id_str();
            ctx.move_to_top(egui::LayerId::new(egui::Order::Middle, egui::Id::new(k)));
        }
        if want_close_all {
            self.open_windows.clear();
        }

        // Left WinBox-style grouped sidebar menu tree
        let mut to_open: Option<WinKind> = None;
        egui::SidePanel::left("ws_menu")
            .resizable(false)
            .default_width(188.0)
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(8.0))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    let mut nav_btn = |ui: &mut Ui, label: &str, kind: WinKind| {
                        let is_open = self.open_windows.iter().any(|w| w.kind == kind);
                        let btn = egui::Button::new(
                            RichText::new(label)
                                .color(if is_open { theme::ORANGE } else { theme::CREAM })
                                .size(13.0),
                        )
                        .fill(theme::PANEL)
                        .min_size(egui::vec2(ui.available_width(), 24.0));
                        if ui.add(btn).clicked() {
                            to_open = Some(kind);
                        }
                    };

                    nav_btn(ui, "Resources & Graphs", WinKind::Dashboard);
                    nav_btn(ui, "Interfaces", WinKind::Interfaces);
                    ui.separator();

                    egui::CollapsingHeader::new(RichText::new("IP").strong().color(theme::CREAM))
                        .default_open(true)
                        .show(ui, |ui| {
                            nav_btn(ui, "Addresses", WinKind::IpAddresses);
                            nav_btn(ui, "Routes", WinKind::IpRoutes);
                            nav_btn(ui, "ARP", WinKind::IpArp);
                            nav_btn(ui, "DHCP Leases", WinKind::IpDhcpLeases);
                            nav_btn(ui, "DNS Static", WinKind::IpDnsStatic);
                            nav_btn(ui, "Firewall Filter", WinKind::FirewallFilter);
                        });

                    egui::CollapsingHeader::new(
                        RichText::new("System").strong().color(theme::CREAM),
                    )
                    .default_open(true)
                    .show(ui, |ui| {
                        nav_btn(ui, "Users", WinKind::SystemUsers);
                        nav_btn(ui, "License (MIT)", WinKind::SystemLicense);
                    });

                    egui::CollapsingHeader::new(
                        RichText::new("Tools").strong().color(theme::CREAM),
                    )
                    .default_open(true)
                    .show(ui, |ui| {
                        nav_btn(ui, "Log", WinKind::Log);
                        nav_btn(ui, "New Terminal", WinKind::Terminal);
                        nav_btn(ui, "Ping", WinKind::Ping);
                    });

                    ui.separator();
                    nav_btn(ui, "Security CVE/KEV", WinKind::Security);
                });
            });

        if let Some(k) = to_open {
            self.open_or_focus(k);
        }

        // MDI Desktop Background Canvas
        let mut desk_rect = ctx.screen_rect();
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::BG).inner_margin(0.0))
            .show(ctx, |ui| {
                desk_rect = ui.max_rect();
                if self.open_windows.is_empty() {
                    ui.centered_and_justified(|ui| {
                        ui.colored_label(
                            theme::MUTED,
                            "Klik menu di sidebar kiri untuk membuka jendela (MDI multi-window).",
                        );
                    });
                }
            });

        if want_tile {
            self.tile_windows(desk_rect);
        }

        // Render every open floating egui::Window
        let mut pending_actions = Vec::new();
        let mut close_indices = Vec::new();

        for (idx, w) in self.open_windows.iter_mut().enumerate() {
            let mut keep_open = true;
            let mut win = egui::Window::new(w.kind.title())
                .id(egui::Id::new(w.kind.id_str()))
                .open(&mut keep_open)
                .collapsible(true)
                .resizable(true)
                .constrain_to(desk_rect)
                .default_size(w.kind.default_size());

            if let Some(p) = w.force_pos.take() {
                win = win.current_pos(p);
            } else if let Some(p) = w.pos {
                win = win.default_pos(p);
            }
            if let Some(sz) = w.force_size.take() {
                win = win.fixed_size(sz);
            }

            let resp = win.show(ctx, |ui| {
                let mut scratch = UiScratch {
                    telemetry: &self.telemetry,
                    chart_iface: &mut self.chart_iface,
                    table_filters: &mut self.table_filters,
                    term_input: &mut self.term_input,
                    term_history: &self.term_history,
                    ping_target: &mut self.ping_target,
                    ping_output: &self.ping_output,
                    cve_filter: &mut self.cve_filter,
                    cve_layer: &mut self.cve_layer,
                    busy: self.busy,
                };
                render_window_body(ui, &w.kind, &self.data, &mut scratch, &mut pending_actions);
            });

            if let Some(inner) = resp {
                w.pos = Some([inner.response.rect.min.x, inner.response.rect.min.y]);
                w.collapsed = inner.inner.is_none();
            }
            if !keep_open {
                close_indices.push(idx);
            }
        }

        for idx in close_indices.into_iter().rev() {
            self.open_windows.remove(idx);
        }

        // Render active CRUD modal window above everything
        if let Some(modal) = &mut self.active_modal {
            render_crud_modal(ctx, modal, &mut pending_actions);
        }

        if !pending_actions.is_empty() {
            self.handle_actions(pending_actions);
        }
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
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}
