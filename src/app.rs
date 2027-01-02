//! Main WinBox 4-style MDI application for OpenROS Desk (with floating flyout menus).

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
    BackupOp, BackupState, CrudModal, CveFilter, MenuGroup, ModalMethod, PendingDisableItem,
    RouterData, UiScratch, WinAction, WinKind, backup_command, generic_toggle_request,
    interface_toggle_request, modal_to_request, ping_command, render_crud_modal,
    render_disable_interface_confirm, render_disable_item_confirm, render_window_body,
    traceroute_command,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LauncherTab {
    Saved,
    Neighbors,
}

/// Safe Mode operation sent to the router through `POST /rest/exec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SafeModeAction {
    Take,
    Release,
    Rollback,
}

impl SafeModeAction {
    fn command(self) -> &'static str {
        match self {
            Self::Take => "safe-mode take",
            Self::Release => "safe-mode release",
            Self::Rollback => "safe-mode rollback",
        }
    }

    fn ok_msg(self) -> &'static str {
        match self {
            Self::Take => "Safe Mode is active.",
            Self::Release => "Safe Mode released; changes saved.",
            Self::Rollback => "Safe Mode rolled back; changes discarded.",
        }
    }
}

/// Confirmation dialog shown from the Safe Mode top-bar button.
///
/// Rollback always passes through `ConfirmRollback` as a second step;
/// the `Active` dialog itself never runs a rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SafeModeDialog {
    Take,
    Active,
    ConfirmRollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SafeModeChoice {
    ConfirmTake,
    Release,
    AskRollback,
    ConfirmRollback,
    Cancel,
}

/// Apply a dialog choice, returning the next dialog (if any) and the
/// action to run (if any). Choices that do not belong to the current
/// dialog are ignored and leave the dialog open.
fn safe_mode_transition(
    dialog: SafeModeDialog,
    choice: SafeModeChoice,
) -> (Option<SafeModeDialog>, Option<SafeModeAction>) {
    match (dialog, choice) {
        (_, SafeModeChoice::Cancel) => (None, None),
        (SafeModeDialog::Take, SafeModeChoice::ConfirmTake) => (None, Some(SafeModeAction::Take)),
        (SafeModeDialog::Active, SafeModeChoice::Release) => (None, Some(SafeModeAction::Release)),
        (SafeModeDialog::Active, SafeModeChoice::AskRollback) => {
            (Some(SafeModeDialog::ConfirmRollback), None)
        }
        (SafeModeDialog::ConfirmRollback, SafeModeChoice::ConfirmRollback) => {
            (None, Some(SafeModeAction::Rollback))
        }
        _ => (Some(dialog), None),
    }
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
    Traceroute(Result<Value, RequestError>),
    Torch(Result<Value, RequestError>),
    // Carries only the operation and file name: the command itself holds
    // the backup password and is never stored or shown.
    Backup {
        op: BackupOp,
        name: String,
        res: Result<Value, RequestError>,
    },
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

    // Active session & WinBox 4-style MDI state
    client: Option<RouterClient>,
    open_windows: Vec<OpenWindow>,
    active_flyout: Option<(MenuGroup, f32)>,
    active_modal: Option<CrudModal>,
    safe_mode_dialog: Option<SafeModeDialog>,
    pending_disable_interface: Option<String>,
    pending_disable_item: Option<PendingDisableItem>,
    status_msg: Option<(String, bool)>,
    busy: bool,
    auto_poll: bool,
    last_poll: Instant,

    // Telemetry & cached router data
    telemetry: TelemetryHistory,
    chart_iface: String,
    data: RouterData,
    table_filters: BTreeMap<String, String>,
    selected_ids: BTreeMap<String, String>,

    // Security & tools state
    cve_filter: CveFilter,
    cve_layer: String,
    term_input: String,
    term_history: Vec<(String, String, bool)>,
    ping_target: String,
    ping_count: u32,
    ping_size: u32,
    ping_interface: String,
    ping_output: String,
    traceroute_target: String,
    traceroute_max_hops: u32,
    traceroute_interface: String,
    traceroute_output: String,
    torch_interface: String,
    torch_duration: u32,
    torch_protocol: String,
    torch_port: String,
    torch_src: String,
    torch_dst: String,
    torch_rows: Vec<Value>,
    torch_status: String,
    backup: BackupState,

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
            active_flyout: None,
            active_modal: None,
            safe_mode_dialog: None,
            pending_disable_interface: None,
            pending_disable_item: None,
            status_msg: None,
            busy: false,
            auto_poll: true,
            last_poll: now,
            telemetry: TelemetryHistory::default(),
            chart_iface: String::new(),
            data: RouterData::default(),
            table_filters: BTreeMap::new(),
            selected_ids: BTreeMap::new(),
            cve_filter: CveFilter::All,
            cve_layer: "all".into(),
            term_input: String::new(),
            term_history: Vec::new(),
            ping_target: "1.1.1.1".into(),
            ping_count: 4,
            ping_size: 56,
            ping_interface: String::new(),
            ping_output: String::new(),
            traceroute_target: "1.1.1.1".into(),
            traceroute_max_hops: 15,
            traceroute_interface: String::new(),
            traceroute_output: String::new(),
            torch_interface: String::new(),
            torch_duration: 3,
            torch_protocol: "any".into(),
            torch_port: String::new(),
            torch_src: String::new(),
            torch_dst: String::new(),
            torch_rows: Vec::new(),
            torch_status: String::new(),
            backup: BackupState::default(),
            connect_rx: None,
        }
    }

    fn elapsed_secs(&self) -> f64 {
        self.started_at.elapsed().as_secs_f64()
    }

    fn open_or_focus(&mut self, kind: WinKind) {
        self.active_flyout = None;
        if let Some(w) = self.open_windows.iter_mut().find(|w| w.kind == kind) {
            w.collapsed = false;
            return;
        }
        let n = self.open_windows.len() as f32;
        let offset = (n % 8.0) * 26.0;
        let pos = [176.0 + offset, 52.0 + offset];
        self.open_windows.push(OpenWindow {
            kind: kind.clone(),
            pos: Some(pos),
            force_pos: Some(pos),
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
            w.collapsed = false;
            w.force_pos = Some([
                avail.min.x + pad + c * (cell_w + pad),
                avail.min.y + pad + r * (cell_h + pad),
            ]);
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
                    self.active_flyout = None;
                    // Match WinBox 4 default layout: Address List + Terminal side-by-side at bottom!
                    self.open_windows.push(OpenWindow {
                        kind: WinKind::IpAddresses,
                        pos: Some([176.0, 410.0]),
                        force_pos: Some([176.0, 410.0]),
                        force_size: Some([590.0, 320.0]),
                        collapsed: false,
                    });
                    self.open_windows.push(OpenWindow {
                        kind: WinKind::Terminal,
                        pos: Some([780.0, 410.0]),
                        force_pos: Some([780.0, 410.0]),
                        force_size: Some([580.0, 320.0]),
                        collapsed: false,
                    });
                    self.refresh_window(&WinKind::IpAddresses);
                    self.last_poll = Instant::now();
                    self.status_msg = None;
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
                Err(err) => self.launcher_error = Some(err.to_string()),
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
                        WinKind::FirewallFilter => self.data.firewall_rules = arr,
                        WinKind::SystemUsers => self.data.users = arr,
                        WinKind::Log => self.data.logs = arr,
                        WinKind::Backup => self.data.backup_files = arr,
                        WinKind::Generic { endpoint, .. } => {
                            self.data.generic_tables.insert(endpoint, arr);
                        }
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
                BgEvent::Traceroute(res) => match res {
                    Ok(v) => {
                        self.traceroute_output = v
                            .get("text")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                    }
                    Err(e) => self.traceroute_output = format!("Error: {e}"),
                },
                BgEvent::Torch(res) => match res {
                    Ok(v) => {
                        self.torch_rows = v
                            .get("rows")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let text = v.get("text").and_then(Value::as_str).unwrap_or("");
                        let total = text
                            .lines()
                            .find(|l| l.starts_with("Total:"))
                            .unwrap_or("")
                            .to_string();
                        self.torch_status = if self.torch_rows.is_empty() {
                            "Tidak ada flow pada sampling ini; interface mungkin \
                             tidak ada atau sedang tidak ada traffic."
                                .into()
                        } else if total.is_empty() {
                            format!("{} flow", self.torch_rows.len())
                        } else {
                            total
                        };
                    }
                    Err(e) => {
                        self.torch_rows.clear();
                        self.torch_status = format!("Error: {e}");
                    }
                },
                BgEvent::Backup { op, name, res } => match res {
                    Ok(v) => {
                        self.backup.output = v
                            .get("text")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        self.status_msg = Some((
                            match op {
                                BackupOp::Save => format!("Saved backup {name}."),
                                BackupOp::Verify => format!("Backup {name} verified."),
                                BackupOp::Load => format!("Backup {name} restored."),
                            },
                            false,
                        ));
                        self.refresh_window(&WinKind::Backup);
                        self.refresh_window(&WinKind::generic(
                            "File List",
                            "/rest/file",
                            &[".id", "name", "type", "size"],
                            &["ID", "Name", "Type", "Size"],
                        ));
                        if op == BackupOp::Load {
                            self.refresh_window(&WinKind::Dashboard);
                        }
                    }
                    Err(e) => {
                        self.backup.output = format!("Error: {e}");
                        self.status_msg = Some((e.to_string(), true));
                    }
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
                WinKind::Dashboard
                | WinKind::Interfaces
                | WinKind::Ping
                | WinKind::Traceroute
                | WinKind::Torch => {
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
                WinKind::Generic { endpoint, .. } => {
                    let url = endpoint.clone();
                    BgEvent::Table {
                        kind: kind_owned,
                        res: client.get_json(&url),
                    }
                }
                WinKind::Backup => BgEvent::Table {
                    kind: kind_owned,
                    res: client.get_json("/rest/file"),
                },
                WinKind::Terminal => return,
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
                WinAction::RequestDisableInterface(name) => {
                    self.pending_disable_interface = Some(name);
                }
                WinAction::CancelDisableInterface => self.pending_disable_interface = None,
                WinAction::SetInterfaceDisabled { name, disabled } => {
                    self.pending_disable_interface = None;
                    if let Some(client) = self.client.clone() {
                        let (path, body, ok_msg) = interface_toggle_request(&name, disabled);
                        let tx = self.tx.clone();
                        self.busy = true;
                        thread::spawn(move || {
                            let res = client.post_json(path, &body);
                            let _ = tx.send(BgEvent::Action {
                                ok_msg,
                                refresh: WinKind::Interfaces,
                                res,
                            });
                        });
                    }
                }
                WinAction::RequestDisableItem(pending) => {
                    self.pending_disable_item = Some(pending);
                }
                WinAction::CancelDisableItem => self.pending_disable_item = None,
                WinAction::SetItemDisabled {
                    endpoint,
                    id,
                    disabled,
                    refresh,
                } => {
                    self.pending_disable_item = None;
                    if let Some(client) = self.client.clone() {
                        let (path, body, ok_msg) = generic_toggle_request(&endpoint, &id, disabled);
                        let tx = self.tx.clone();
                        self.busy = true;
                        thread::spawn(move || {
                            let res = client.post_json(&path, &body);
                            let _ = tx.send(BgEvent::Action {
                                ok_msg,
                                refresh,
                                res,
                            });
                        });
                    }
                }
                WinAction::SubmitModal(m) => {
                    self.active_modal = None;
                    if let Some(client) = self.client.clone() {
                        let (method, path, body, refresh, ok_msg) = modal_to_request(&m);
                        let tx = self.tx.clone();
                        self.busy = true;
                        thread::spawn(move || {
                            let res = match method {
                                ModalMethod::Put => client.put_json(path, &body),
                                ModalMethod::Post => client.post_json(path, &body),
                            };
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
                WinAction::RunPing {
                    target,
                    count,
                    size,
                    interface,
                } => {
                    let Some(cmd) = ping_command(&target, count, size, &interface) else {
                        self.ping_output = "Target/interface tidak valid.".into();
                        continue;
                    };
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.busy = true;
                        self.ping_output = format!("Running ping to {target}...");
                        thread::spawn(move || {
                            let res = client.post_json("/rest/exec", &json!({ "command": cmd }));
                            let _ = tx.send(BgEvent::Ping(res));
                        });
                    }
                }
                WinAction::RunTraceroute {
                    target,
                    max_hops,
                    interface,
                } => {
                    let Some(cmd) = traceroute_command(&target, max_hops, &interface) else {
                        self.traceroute_output = "Target/interface tidak valid.".into();
                        continue;
                    };
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.busy = true;
                        self.traceroute_output = format!("Running traceroute to {target}...");
                        thread::spawn(move || {
                            let res = client.post_json("/rest/exec", &json!({ "command": cmd }));
                            let _ = tx.send(BgEvent::Traceroute(res));
                        });
                    }
                }
                WinAction::RunTorch {
                    command,
                    interface,
                    duration,
                } => {
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.busy = true;
                        self.torch_status =
                            format!("Sampling {interface} selama {duration} detik...");
                        thread::spawn(move || {
                            let res =
                                client.post_json("/rest/exec", &json!({ "command": command }));
                            let _ = tx.send(BgEvent::Torch(res));
                        });
                    }
                }
                WinAction::RunBackup(req) => {
                    // The password field is cleared as soon as the request
                    // is taken over, whatever happens next.
                    self.backup.password.clear();
                    let Some(cmd) = backup_command(req.op, &req.name, &req.password) else {
                        self.status_msg = Some(("Invalid backup name or password.".into(), true));
                        continue;
                    };
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.busy = true;
                        self.backup.output = match req.op {
                            BackupOp::Save => format!("Saving {}...", req.name),
                            BackupOp::Verify => format!("Verifying {}...", req.name),
                            BackupOp::Load => format!("Loading {}...", req.name),
                        };
                        thread::spawn(move || {
                            let res = client.post_json("/rest/exec", &json!({ "command": cmd }));
                            let _ = tx.send(BgEvent::Backup {
                                op: req.op,
                                name: req.name,
                                res,
                            });
                        });
                    }
                }
                WinAction::RunCveScan => {
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.busy = true;
                        self.status_msg = Some(("Scanning OSV / CISA KEV...".into(), false));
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

    fn run_safe_mode(&mut self, action: SafeModeAction) {
        if let Some(client) = self.client.clone() {
            let tx = self.tx.clone();
            self.busy = true;
            thread::spawn(move || {
                let res = client.post_json("/rest/exec", &json!({ "command": action.command() }));
                let _ = tx.send(BgEvent::Action {
                    ok_msg: action.ok_msg().into(),
                    // Refresh the overview so the top-bar state comes
                    // from the router, not from a local guess.
                    refresh: WinKind::Dashboard,
                    res,
                });
            });
        }
    }

    fn render_safe_mode_dialog(&mut self, ctx: &egui::Context) {
        let Some(dialog) = self.safe_mode_dialog else {
            return;
        };
        let mut choice: Option<SafeModeChoice> = None;
        let busy = self.busy;
        egui::Window::new("Safe Mode")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width(460.0);
                match dialog {
                    SafeModeDialog::Take => {
                        ui.label(
                            "Turning on Safe Mode takes a snapshot of the \
                             current configuration. While Safe Mode is active, \
                             changes are not saved permanently: Release commits \
                             and saves them, Rollback restores the snapshot and \
                             discards every change made since Safe Mode was taken.",
                        );
                        ui.add_space(6.0);
                        ui.colored_label(
                            theme::WARN_AMBER,
                            "Safe Mode is global on the router, not per user. \
                             Anyone else who can run commands can also release \
                             or roll back this Safe Mode.",
                        );
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(
                                    !busy,
                                    egui::Button::new(
                                        RichText::new("Turn On Safe Mode")
                                            .color(theme::OK_GREEN)
                                            .strong(),
                                    ),
                                )
                                .clicked()
                            {
                                choice = Some(SafeModeChoice::ConfirmTake);
                            }
                            if ui.button("Cancel").clicked() {
                                choice = Some(SafeModeChoice::Cancel);
                            }
                        });
                    }
                    SafeModeDialog::Active => {
                        ui.label(
                            "Safe Mode is active. Changes made since it was \
                             taken have not been saved permanently.",
                        );
                        ui.add_space(6.0);
                        ui.label(
                            "Release: commit and save all changes, then turn \
                             Safe Mode off.",
                        );
                        ui.label(
                            "Rollback: discard all changes made since Safe Mode \
                             was taken and restore the snapshot. You will be \
                             asked to confirm once more.",
                        );
                        ui.add_space(6.0);
                        ui.colored_label(
                            theme::WARN_AMBER,
                            "Safe Mode is global on the router, not per user, \
                             so changes made by other users since the snapshot \
                             are saved or discarded as well.",
                        );
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(
                                    !busy,
                                    egui::Button::new(
                                        RichText::new("Release").color(theme::OK_GREEN).strong(),
                                    ),
                                )
                                .clicked()
                            {
                                choice = Some(SafeModeChoice::Release);
                            }
                            if ui.button("Rollback...").clicked() {
                                choice = Some(SafeModeChoice::AskRollback);
                            }
                            if ui.button("Cancel").clicked() {
                                choice = Some(SafeModeChoice::Cancel);
                            }
                        });
                    }
                    SafeModeDialog::ConfirmRollback => {
                        ui.colored_label(
                            theme::ERR_RED,
                            RichText::new(
                                "Rollback will discard ALL configuration changes \
                                 made since Safe Mode was taken and restore the \
                                 snapshot from that moment. This cannot be undone.",
                            )
                            .strong(),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            "Including changes made by other users while Safe \
                             Mode was active.",
                        );
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            let btn = egui::Button::new(
                                RichText::new("Yes, Roll Back Now")
                                    .color(theme::CREAM)
                                    .strong(),
                            )
                            .fill(theme::ERR_RED);
                            if ui.add_enabled(!busy, btn).clicked() {
                                choice = Some(SafeModeChoice::ConfirmRollback);
                            }
                            if ui.button("Cancel").clicked() {
                                choice = Some(SafeModeChoice::Cancel);
                            }
                        });
                    }
                }
            });
        if let Some(choice) = choice {
            let (next, action) = safe_mode_transition(dialog, choice);
            self.safe_mode_dialog = next;
            if let Some(action) = action {
                self.run_safe_mode(action);
            }
        }
    }

    fn disconnect(&mut self) {
        self.client = None;
        self.open_windows.clear();
        self.active_flyout = None;
        self.active_modal = None;
        self.safe_mode_dialog = None;
        self.pending_disable_interface = None;
        self.pending_disable_item = None;
        self.data.clear();
        self.telemetry.clear();
        self.chart_iface.clear();
        self.term_history.clear();
        self.ping_output.clear();
        self.traceroute_output.clear();
        self.torch_rows.clear();
        self.torch_status.clear();
        self.backup = BackupState::default();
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
                            RichText::new("WinBox-Style MDI · Metal/wgpu · MNDP UDP 5678")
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
                                RichText::new("Connect To Router")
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
                                    ui.label("Note / Name:");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.form_name)
                                            .hint_text("Opsional, mis. Core-POP1")
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.end_row();
                                    ui.label("Connect To:");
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
                                    ui.label("Login:");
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
                                    ui.label("Group:");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.form_group)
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
                                        "Connecting..."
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
                                if ui.button("Add/Update").clicked() {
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
                                    format!("Saved ({})", self.store.routers.len()),
                                );
                                let neighbors = self.mndp.snapshot();
                                ui.selectable_value(
                                    &mut self.launcher_tab,
                                    LauncherTab::Neighbors,
                                    format!("Neighbors ({})", neighbors.len()),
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
                            if ui.button("Cancel").clicked() {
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
                        ui.monospace(format!("Old: {}", format_fingerprint(&expected)));
                        ui.monospace(format!("New: {}", format_fingerprint(&actual)));
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui
                                .button(
                                    RichText::new("Update Pin & Connect")
                                        .color(theme::WARN_AMBER)
                                        .strong(),
                                )
                                .clicked()
                            {
                                self.pending_pin = None;
                                self.start_connect(Some(actual));
                            }
                            if ui.button("Cancel").clicked() {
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
                .hint_text("Filter name / host / group...")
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
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(9.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&r.name).strong().color(theme::CREAM));
                                    if !r.group.is_empty() {
                                        ui.label(
                                            RichText::new(format!("[{}]", r.group))
                                                .color(theme::ORANGE)
                                                .size(11.5),
                                        );
                                    }
                                    if pinned {
                                        ui.label(
                                            RichText::new("PIN").color(theme::OK_GREEN).size(10.5),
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
                                if ui.button("×").clicked() {
                                    delete_key = Some(key.clone());
                                }
                                if ui.button("Use").clicked() {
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
            if ui.button("Refresh").clicked() {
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
                            if ui.small_button("Use").clicked() {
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
        let ov = self.data.overview.as_ref();
        let identity = ov
            .and_then(|v| v.get("identity"))
            .and_then(Value::as_str)
            .unwrap_or("openros")
            .to_string();
        let version = ov
            .and_then(|v| v.get("version"))
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_string();
        let safe_mode = ov
            .and_then(|v| v.get("safe_mode"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let res = ov.and_then(|v| v.get("resources"));
        let arch = res
            .and_then(|r| r.get("architecture"))
            .and_then(Value::as_str)
            .unwrap_or("x86_64")
            .to_string();
        let cpu_count = res
            .and_then(|r| r.get("cpu_count"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total_mib = res
            .and_then(|r| r.get("total_memory_kib"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as f64
            / 1024.0;
        let free_mib = res
            .and_then(|r| r.get("free_memory_kib"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as f64
            / 1024.0;
        let used_mib = (total_mib - free_mib).max(0.0);
        let uptime_s = res
            .and_then(|r| r.get("uptime_secs"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        let endpoint = self
            .client
            .as_ref()
            .map(RouterClient::endpoint_key)
            .unwrap_or_default();

        let mut want_tile = false;
        let mut want_close_all = false;

        // ── WinBox 4-style Top Bar ──
        egui::TopBottomPanel::top("wb_top")
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(6.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.add_space(4.0);
                    theme::draw_brand_logo(ui, 20.0);
                    ui.label(
                        RichText::new("OpenROS")
                            .color(theme::CREAM)
                            .strong()
                            .size(15.0),
                    );
                    ui.label(
                        RichText::new("Desk")
                            .color(theme::ORANGE)
                            .strong()
                            .size(15.0),
                    );
                    ui.separator();
                    ui.label(RichText::new("Workspace:").color(theme::MUTED).size(12.0));
                    ui.label(RichText::new("<own>").color(theme::CREAM).size(12.0));
                    ui.separator();
                    ui.label(
                        RichText::new(format!("🗖 {}", self.open_windows.len()))
                            .color(theme::MUTED)
                            .size(12.0),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Disconnect").clicked() {
                            self.disconnect();
                        }
                        let safe_btn = egui::Button::new(
                            RichText::new("Safe Mode")
                                .color(if safe_mode { theme::BG } else { theme::MUTED })
                                .strong()
                                .size(12.0),
                        )
                        .fill(if safe_mode {
                            theme::WARN_AMBER
                        } else {
                            theme::PANEL_HOVER
                        })
                        .stroke(Stroke::new(
                            1.0_f32,
                            if safe_mode {
                                theme::WARN_AMBER
                            } else {
                                theme::BORDER
                            },
                        ));
                        if ui
                            .add_enabled(!self.busy, safe_btn)
                            .on_hover_text(if safe_mode {
                                "Safe Mode is active \u{2014} click to Release or Rollback"
                            } else {
                                "Click to turn on Safe Mode"
                            })
                            .clicked()
                        {
                            self.safe_mode_dialog = Some(if safe_mode {
                                SafeModeDialog::Active
                            } else {
                                SafeModeDialog::Take
                            });
                        }
                        ui.separator();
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

        // ── WinBox 4-style Bottom Status Bar ──
        let mut focus_idx: Option<usize> = None;
        egui::TopBottomPanel::bottom("wb_status")
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(5.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&identity).strong().color(theme::CREAM).size(11.5));
                    ui.label(
                        RichText::new(format!(
                            "{endpoint} / {arch} / OpenROS-Rust {version}"
                        ))
                        .color(theme::MUTED)
                        .monospace()
                        .size(11.0),
                    );
                    ui.separator();
                    ui.label(
                        RichText::new(format!(
                            "CPU {cpu_count}c  |  RAM {free_mib:.1} / {used_mib:.1} / {total_mib:.1} MiB  |  {}",
                            format_uptime(uptime_s)
                        ))
                        .color(theme::CREAM)
                        .monospace()
                        .size(11.0),
                    );
                    if !self.open_windows.is_empty() {
                        ui.separator();
                        for (i, w) in self.open_windows.iter().enumerate() {
                            let lbl = w.kind.title();
                            let b = egui::Button::new(
                                RichText::new(lbl)
                                    .size(11.0)
                                    .color(if w.collapsed {
                                        theme::MUTED
                                    } else {
                                        theme::CREAM
                                    }),
                            )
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
                            if ui.add(b).clicked() {
                                focus_idx = Some(i);
                            }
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
                                RichText::new(msg).size(11.0),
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

        // ── WinBox 4-style Left Sidebar (with floating flyout submenus!) ──
        let mut to_open: Option<WinKind> = None;
        let mut toggle_flyout: Option<(MenuGroup, f32)> = None;

        let side_resp = egui::SidePanel::left("wb_menu")
            .resizable(false)
            .exact_width(156.0)
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(6.0))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    let mut leaf = |ui: &mut Ui, label: &str, kind: WinKind| {
                        let is_open = self.open_windows.iter().any(|w| w.kind == kind);
                        let resp = ui.add_sized(
                            [ui.available_width(), 24.0],
                            egui::Button::new(
                                RichText::new(label)
                                    .color(if is_open { theme::ORANGE } else { theme::CREAM })
                                    .size(12.5),
                            )
                            .fill(if is_open {
                                theme::PANEL_HOVER
                            } else {
                                theme::PANEL
                            })
                            .stroke(Stroke::NONE),
                        );
                        if resp.clicked() {
                            to_open = Some(kind);
                        }
                    };

                    let mut group = |ui: &mut Ui, g: MenuGroup| {
                        let active = self.active_flyout.is_some_and(|(cur, _)| cur == g);
                        let resp = ui.add_sized(
                            [ui.available_width(), 24.0],
                            egui::Button::new(
                                RichText::new(format!("{:<13}›", g.label()))
                                    .color(if active { theme::ORANGE } else { theme::CREAM })
                                    .size(12.5),
                            )
                            .fill(if active {
                                theme::PANEL_HOVER
                            } else {
                                theme::PANEL
                            })
                            .stroke(Stroke::NONE),
                        );
                        if resp.clicked() {
                            toggle_flyout = Some((g, resp.rect.min.y));
                        }
                    };

                    leaf(ui, "Quick Set", WinKind::Dashboard);
                    leaf(
                        ui,
                        "User Manager",
                        WinKind::generic(
                            "User Manager",
                            "/rest/generic/user-manager/user",
                            &[".id", "name", "profile", "shared-users"],
                            &["ID", "Username", "Profile", "Shared Users"],
                        ),
                    );
                    leaf(ui, "Interfaces", WinKind::Interfaces);
                    leaf(
                        ui,
                        "Interface List",
                        WinKind::generic(
                            "Interface Lists",
                            "/rest/interface/list",
                            &[".id", "name", "include", "exclude"],
                            &["ID", "Name", "Include", "Exclude"],
                        ),
                    );
                    leaf(
                        ui,
                        "Interface List Member",
                        WinKind::generic(
                            "Interface List Members",
                            "/rest/interface/list/member",
                            &[".id", "list", "interface"],
                            &["ID", "List", "Interface"],
                        ),
                    );
                    leaf(
                        ui,
                        "WireGuard",
                        WinKind::generic(
                            "WireGuard",
                            "/rest/generic/interface/wireguard",
                            &[".id", "name", "listen-port", "mtu", "public-key"],
                            &["ID", "Name", "Port", "MTU", "Public Key"],
                        ),
                    );
                    leaf(
                        ui,
                        "WireGuard Peers",
                        WinKind::generic(
                            "WireGuard Peers",
                            "/rest/interface/wireguard/peers",
                            &[
                                ".id",
                                "name",
                                "interface",
                                "allowed-address",
                                "endpoint-address",
                                "endpoint-port",
                                "current-endpoint-address",
                                "last-handshake",
                                "rx",
                                "tx",
                                "disabled",
                                "comment",
                                "public-key",
                            ],
                            &[
                                "ID",
                                "Name",
                                "Interface",
                                "Allowed Address",
                                "Endpoint",
                                "Endpoint Port",
                                "Current Endpoint",
                                "Last Handshake",
                                "RX",
                                "TX",
                                "Disabled",
                                "Comment",
                                "Public Key",
                            ],
                        ),
                    );
                    leaf(
                        ui,
                        "Bridge",
                        WinKind::generic(
                            "Bridge",
                            "/rest/interface/bridge",
                            &[".id", "name", "mtu", "vlan-filtering", "disabled"],
                            &["ID", "Name", "MTU", "VLAN Filter", "Disabled"],
                        ),
                    );
                    leaf(
                        ui,
                        "VLAN",
                        WinKind::generic(
                            "VLAN Interfaces",
                            "/rest/interface/vlan",
                            &[
                                ".id",
                                "name",
                                "interface",
                                "vlan-id",
                                "mtu",
                                "disabled",
                                "comment",
                            ],
                            &[
                                "ID",
                                "Name",
                                "Interface",
                                "VLAN ID",
                                "MTU",
                                "Disabled",
                                "Comment",
                            ],
                        ),
                    );
                    leaf(
                        ui,
                        "Bonding",
                        WinKind::generic(
                            "Bonding",
                            "/rest/interface/bonding",
                            &[
                                ".id", "name", "slaves", "mode", "mtu", "disabled", "comment",
                            ],
                            &["ID", "Name", "Slaves", "Mode", "MTU", "Disabled", "Comment"],
                        ),
                    );
                    leaf(
                        ui,
                        "Bridge Port",
                        WinKind::generic(
                            "Bridge Ports",
                            "/rest/interface/bridge/port",
                            &[
                                ".id",
                                "interface",
                                "bridge",
                                "pvid",
                                "frame-types",
                                "ingress-filtering",
                                "disabled",
                                "comment",
                            ],
                            &[
                                "ID",
                                "Interface",
                                "Bridge",
                                "PVID",
                                "Frame Types",
                                "Ingress Filtering",
                                "Disabled",
                                "Comment",
                            ],
                        ),
                    );
                    leaf(
                        ui,
                        "Bridge VLAN",
                        WinKind::generic(
                            "Bridge VLANs",
                            "/rest/interface/bridge/vlan",
                            &[
                                ".id", "bridge", "vlan-ids", "tagged", "untagged", "disabled",
                                "comment",
                            ],
                            &[
                                "ID", "Bridge", "VLAN IDs", "Tagged", "Untagged", "Disabled",
                                "Comment",
                            ],
                        ),
                    );
                    leaf(
                        ui,
                        "Bridge Host",
                        WinKind::generic_read_only(
                            "Bridge Hosts",
                            "/rest/interface/bridge/host",
                            &[
                                ".id",
                                "mac-address",
                                "on-interface",
                                "bridge",
                                "vid",
                                "local",
                            ],
                            &[
                                "ID",
                                "MAC Address",
                                "On Interface",
                                "Bridge",
                                "VID",
                                "Local",
                            ],
                        ),
                    );
                    leaf(
                        ui,
                        "PPP",
                        WinKind::generic(
                            "PPP Secrets",
                            "/rest/ppp/secret",
                            &[".id", "name", "service", "profile", "disabled"],
                            &["ID", "Name", "Service", "Profile", "Disabled"],
                        ),
                    );
                    leaf(
                        ui,
                        "PPP Profile",
                        WinKind::generic(
                            "PPP Profiles",
                            "/rest/ppp/profile",
                            &[
                                ".id",
                                "name",
                                "local-address",
                                "remote-address",
                                "dns-server",
                                "rate-limit",
                            ],
                            &[
                                "ID",
                                "Name",
                                "Local Address",
                                "Remote Address",
                                "DNS Server",
                                "Rate Limit",
                            ],
                        ),
                    );
                    leaf(
                        ui,
                        "PPP Active",
                        WinKind::generic(
                            "PPP Active Sessions",
                            "/rest/ppp/active",
                            &["name", "service", "caller-id", "address", "uptime"],
                            &["Name", "Service", "Caller ID", "Address", "Uptime"],
                        ),
                    );
                    ui.separator();
                    group(ui, MenuGroup::Ip);
                    group(ui, MenuGroup::Ipv6);
                    group(ui, MenuGroup::Mpls);
                    group(ui, MenuGroup::Routing);
                    group(ui, MenuGroup::System);
                    ui.separator();
                    leaf(
                        ui,
                        "Queues",
                        WinKind::generic(
                            "Simple Queues",
                            "/rest/queue/simple",
                            &[".id", "name", "target", "max-limit", "disabled"],
                            &["ID", "Name", "Target", "Max Limit", "Disabled"],
                        ),
                    );
                    leaf(
                        ui,
                        "Queue Tree",
                        WinKind::generic(
                            "Queue Tree",
                            "/rest/queue/tree",
                            &[
                                ".id",
                                "name",
                                "parent",
                                "packet-mark",
                                "max-limit",
                                "priority",
                            ],
                            &[
                                "ID",
                                "Name",
                                "Parent",
                                "Packet Mark",
                                "Max Limit",
                                "Priority",
                            ],
                        ),
                    );
                    leaf(
                        ui,
                        "Queue Type",
                        WinKind::generic(
                            "Queue Types",
                            "/rest/queue/type",
                            &[".id", "name", "kind"],
                            &["ID", "Name", "Kind"],
                        ),
                    );
                    leaf(
                        ui,
                        "Files",
                        WinKind::generic(
                            "File List",
                            "/rest/file",
                            &[".id", "name", "type", "size", "mtime"],
                            &["ID", "Name", "Type", "Size", "Mtime"],
                        ),
                    );
                    leaf(ui, "Log", WinKind::Log);
                    leaf(ui, "New Terminal", WinKind::Terminal);
                    leaf(
                        ui,
                        "RADIUS",
                        WinKind::generic(
                            "RADIUS",
                            "/rest/radius",
                            &[".id", "service", "address", "disabled"],
                            &["ID", "Service", "Address", "Disabled"],
                        ),
                    );
                    group(ui, MenuGroup::Tools);
                    leaf(
                        ui,
                        "Container",
                        WinKind::generic(
                            "Containers",
                            "/rest/container",
                            &[".id", "name", "tag", "interface", "status"],
                            &["ID", "Name", "Tag", "Interface", "Status"],
                        ),
                    );
                });
            });
        let sidebar_right = side_resp.response.rect.max.x;

        if let Some((g, y)) = toggle_flyout {
            if self.active_flyout.is_some_and(|(cur, _)| cur == g) {
                self.active_flyout = None;
            } else {
                self.active_flyout = Some((g, y));
            }
        }
        if let Some(k) = to_open {
            self.open_or_focus(k);
        }

        // ── MDI Desktop Canvas ──
        let mut desk_rect = ctx.screen_rect();
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::BG).inner_margin(0.0))
            .show(ctx, |ui| {
                desk_rect = ui.max_rect();
                if self.open_windows.is_empty() {
                    ui.centered_and_justified(|ui| {
                        ui.colored_label(
                            theme::MUTED,
                            "Klik menu di sidebar kiri (IP ›, Routing ›, System ›, Tools ›) untuk membuka jendela.",
                        );
                    });
                }
            });

        if want_tile {
            self.tile_windows(desk_rect);
        }

        // ── Floating MDI Windows ──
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
                    selected_ids: &mut self.selected_ids,
                    term_input: &mut self.term_input,
                    term_history: &self.term_history,
                    ping_target: &mut self.ping_target,
                    ping_count: &mut self.ping_count,
                    ping_size: &mut self.ping_size,
                    ping_interface: &mut self.ping_interface,
                    ping_output: &self.ping_output,
                    traceroute_target: &mut self.traceroute_target,
                    traceroute_max_hops: &mut self.traceroute_max_hops,
                    traceroute_interface: &mut self.traceroute_interface,
                    traceroute_output: &self.traceroute_output,
                    torch_interface: &mut self.torch_interface,
                    torch_duration: &mut self.torch_duration,
                    torch_protocol: &mut self.torch_protocol,
                    torch_port: &mut self.torch_port,
                    torch_src: &mut self.torch_src,
                    torch_dst: &mut self.torch_dst,
                    torch_rows: &self.torch_rows,
                    torch_status: &self.torch_status,
                    backup: &mut self.backup,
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

        // ── WinBox 4-style Floating Flyout Submenu (rendered on top!) ──
        if let Some((grp, top_y)) = self.active_flyout {
            let max_y = (ctx.screen_rect().max.y - 340.0).max(40.0);
            let fly_y = top_y.min(max_y);
            let mut picked: Option<WinKind> = None;
            let area_resp = egui::Area::new(egui::Id::new("wb_flyout"))
                .order(egui::Order::Foreground)
                .fixed_pos([sidebar_right + 2.0, fly_y])
                .show(ctx, |ui| {
                    egui::Frame::new()
                        .fill(theme::PANEL)
                        .stroke(Stroke::new(1.0_f32, theme::BORDER_STRONG))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(6.0)
                        .show(ui, |ui| {
                            ui.set_min_width(156.0);
                            for (lbl, kind) in grp.items() {
                                let b = egui::Button::new(
                                    RichText::new(lbl).color(theme::CREAM).size(12.5),
                                )
                                .fill(theme::PANEL)
                                .stroke(Stroke::NONE)
                                .min_size(egui::vec2(150.0, 22.0));
                                if ui.add(b).clicked() {
                                    picked = Some(kind);
                                }
                            }
                        });
                });
            if let Some(k) = picked {
                self.open_or_focus(k);
            } else if ctx.input(|i| i.pointer.any_click())
                && let Some(pos) = ctx.input(|i| i.pointer.interact_pos())
                && !area_resp.response.rect.contains(pos)
                && pos.x > sidebar_right
            {
                self.active_flyout = None;
            }
        }

        if let Some(modal) = &mut self.active_modal {
            render_crud_modal(ctx, modal, &mut pending_actions);
        }

        self.render_safe_mode_dialog(ctx);

        if let Some(name) = self.pending_disable_interface.clone() {
            render_disable_interface_confirm(ctx, &name, &mut pending_actions);
        }

        if let Some(pending) = self.pending_disable_item.clone() {
            render_disable_item_confirm(ctx, &pending, &mut pending_actions);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_mode_commands_match_engine_verbs() {
        assert_eq!(SafeModeAction::Take.command(), "safe-mode take");
        assert_eq!(SafeModeAction::Release.command(), "safe-mode release");
        assert_eq!(SafeModeAction::Rollback.command(), "safe-mode rollback");
    }

    #[test]
    fn take_and_release_run_after_one_confirmation() {
        assert_eq!(
            safe_mode_transition(SafeModeDialog::Take, SafeModeChoice::ConfirmTake),
            (None, Some(SafeModeAction::Take))
        );
        assert_eq!(
            safe_mode_transition(SafeModeDialog::Active, SafeModeChoice::Release),
            (None, Some(SafeModeAction::Release))
        );
    }

    #[test]
    fn rollback_requires_a_second_confirmation() {
        // Choosing Rollback in the active dialog only opens the hard
        // confirmation; it must not run anything yet.
        let (next, action) =
            safe_mode_transition(SafeModeDialog::Active, SafeModeChoice::AskRollback);
        assert_eq!(next, Some(SafeModeDialog::ConfirmRollback));
        assert_eq!(action, None);

        assert_eq!(
            safe_mode_transition(
                SafeModeDialog::ConfirmRollback,
                SafeModeChoice::ConfirmRollback
            ),
            (None, Some(SafeModeAction::Rollback))
        );
    }

    #[test]
    fn cancel_and_mismatched_choices_run_nothing() {
        for dialog in [
            SafeModeDialog::Take,
            SafeModeDialog::Active,
            SafeModeDialog::ConfirmRollback,
        ] {
            assert_eq!(
                safe_mode_transition(dialog, SafeModeChoice::Cancel),
                (None, None)
            );
        }
        // A rollback confirmation cannot be triggered from the take
        // dialog, and the dialog stays open.
        assert_eq!(
            safe_mode_transition(SafeModeDialog::Take, SafeModeChoice::ConfirmRollback),
            (Some(SafeModeDialog::Take), None)
        );
    }
}
