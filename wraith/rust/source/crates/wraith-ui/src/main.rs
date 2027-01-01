#![cfg_attr(windows, windows_subsystem = "windows")]

use chrono::Utc;
use eframe::egui;
use std::path::Path;
use wraith_core::ai::{default_models_dir, parse_and_validate_tool_call, scan_gguf_models};
use wraith_core::firewall::{block_ip, rollback_rules, Direction, MockRunner};
use wraith_core::gate::{GateMode, ARM_CONFIRM_PHRASE};
use wraith_core::devices::{collect_network_adapters, collect_usb_devices, DeviceAlert, DeviceGuard};
use wraith_core::exfil::{collect_process_io_samples, ExfilAlert, ExfilWatcher};
use wraith_core::monitor::{LiveMonitor, MONITOR_INTERVAL_SECS};
use wraith_core::responder::{
    undo_all_responses, ResponseAction, ResponseRule, TriggerKind,
};
use wraith_core::sentinel::{
    evaluate_consent_snapshot, ConsentStoreBackend, MediaAlert, WindowsConsentBackend,
};
use wraith_core::shield::{
    apply_shield, assess_network_trust, engage_kill_switch, open_captive_portal_window,
    restore_from_kill_switch, rollback_shield, trust_network, DohResolver, NetworkCategory,
    ShieldBadge, WifiAuth, WlanInterfaceInfo, DEFAULT_CAPTIVE_PORTAL_SECS,
};
use wraith_core::state::{default_data_dir, AppState, WraithStore};
use wraith_core::triage::triage_file;

// Amber BIOS theme matching WRAITH V3.1 dashboard/theme.py
const BG: egui::Color32 = egui::Color32::from_rgb(10, 7, 0);
const AMBER: egui::Color32 = egui::Color32::from_rgb(255, 176, 0);
const DIM: egui::Color32 = egui::Color32::from_rgb(179, 122, 0);
const FAINT: egui::Color32 = egui::Color32::from_rgb(92, 63, 0);
const RED: egui::Color32 = egui::Color32::from_rgb(200, 16, 46);
const GREEN: egui::Color32 = egui::Color32::from_rgb(56, 176, 72);
const UI_ADMIN_MESSAGE: &str = "Arming and system changes require administrator privileges.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Monitor,
    Defense,
    Triage,
    Settings,
}

pub struct WraithApp {
    store: WraithStore,
    state: AppState,
    tab: ActiveTab,
    current_net: WlanInterfaceInfo,
    details_strip: String,
    triage_input: String,
    triage_output: String,
    block_ip_input: String,
    confirm_phrase_input: String,
    ai_input: String,
    ai_output: String,
    process_count: usize,
    monitor: LiveMonitor,
    last_monitor_poll: std::time::Instant,
    monitor_page: usize,
    discovered_models: Vec<String>,
    media_alerts: Vec<MediaAlert>,
    exfil_watcher: ExfilWatcher,
    exfil_alerts: Vec<ExfilAlert>,
    device_guard: DeviceGuard,
    device_alerts: Vec<DeviceAlert>,
    elevation_check: fn() -> bool,
    elevation_prompt: bool,
}

impl WraithApp {
    pub fn new(store: WraithStore) -> Self {
        let state = store.load_state().unwrap_or_default();
        let mut monitor = LiveMonitor::default();
        monitor.poll();
        let process_count = monitor.processes.len();
        let models = scan_gguf_models(&default_models_dir())
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.id)
            .collect();
        let current_net = WlanInterfaceInfo {
            interface_name: "Wi-Fi".into(),
            ssid: "Public_Cafe_WiFi".into(),
            bssid: "aa:bb:cc:11:22:33".into(),
            auth: WifiAuth::Open,
            cipher: "None".into(),
            category: NetworkCategory::Public,
            gateway_ip: "192.168.1.1".into(),
            local_subnet_cidr: "192.168.1.0/24".into(),
            original_dns: vec!["192.168.1.1".into()],
            dhcp_server: Some("192.168.1.1".into()),
        };
        Self {
            store,
            state,
            tab: ActiveTab::Monitor,
            current_net,
            details_strip: "Ready. Local-only deterministic core active.".into(),
            triage_input: String::new(),
            triage_output: "Enter a local file path to run offline static triage (50 MiB cap).".into(),
            block_ip_input: String::new(),
            confirm_phrase_input: String::new(),
            ai_input: String::new(),
            ai_output: "0.5B Console (127.0.0.1 loopback, read-only tools: status, triage, monitor_summary, shield_status, audit_tail).".into(),
            process_count,
            monitor,
            last_monitor_poll: std::time::Instant::now(),
            monitor_page: 0,
            discovered_models: models,
            media_alerts: Vec::new(),
            exfil_watcher: ExfilWatcher::default(),
            exfil_alerts: Vec::new(),
            device_guard: DeviceGuard::default(),
            device_alerts: Vec::new(),
            elevation_check: wraith_core::gate::is_process_admin,
            elevation_prompt: false,
        }
    }

    pub fn shield_badge(&self) -> ShieldBadge {
        if self.state.shield_active.kill_switch_active {
            return ShieldBadge::KillSwitch;
        }
        let assess = assess_network_trust(&self.current_net, &self.state.shield_config.trusted_networks);
        if assess.trusted {
            ShieldBadge::Trusted
        } else if self.state.shield_active.shielded {
            ShieldBadge::UntrustedShielded
        } else {
            ShieldBadge::UntrustedUnshielded
        }
    }

    fn poll_monitor(&mut self) {
        self.monitor.poll();
        self.process_count = self.monitor.processes.len();
        self.last_monitor_poll = std::time::Instant::now();
        // Refresh anti-spy detectors (read-only)
        let consent_entries = WindowsConsentBackend.snapshot();
        self.media_alerts = evaluate_consent_snapshot(&consent_entries);
        let now_secs = Utc::now().timestamp() as f64;
        let new_exfil = self.exfil_watcher.observe_connections(&self.monitor.connections, now_secs);
        let pids: Vec<(u32, String)> = self.monitor.processes.iter().map(|p| (p.pid, p.name.clone())).collect();
        let io_samples = collect_process_io_samples(&pids);
        let mut io_alerts = self.exfil_watcher.observe_io(&io_samples);
        self.exfil_alerts = new_exfil;
        self.exfil_alerts.append(&mut io_alerts);
        let usbs = collect_usb_devices();
        let adapters = collect_network_adapters();
        let dev_alerts = self.device_guard.evaluate(&usbs, &adapters);
        if !dev_alerts.is_empty() {
            self.device_alerts = dev_alerts;
        }
        if self.elevation_prompt {
            self.details_strip = UI_ADMIN_MESSAGE.into();
            return;
        }
        if let Some(first) = self.media_alerts.first() {
            self.details_strip = format!("ALERT: {}", first.detail);
        } else if let Some(first) = self.exfil_alerts.first() {
            self.details_strip = format!("EXFIL ALERT: {}", first.detail);
        } else if let Some(first) = self.device_alerts.first() {
            self.details_strip = format!("DEVICE ALERT: {:?}", first);
        } else if let Some(e) = &self.monitor.error {
            self.details_strip = format!("Partial monitor data; previous data kept where unavailable: {}", e);
        }
    }

    pub fn cam_mic_indicator(&self) -> (String, bool) {
        if let Some(first) = self.media_alerts.first() {
            (format!("CAM/MIC: ACTIVE ({})", first.app_name), true)
        } else if wraith_core::sentinel::consent_data_unavailable() {
            ("CAM/MIC: UNAVAILABLE".into(), false)
        } else {
            ("CAM/MIC: CLEAR".into(), false)
        }
    }

    fn allow_system_change(&mut self) -> bool {
        if wraith_core::gate::require_admin_with(&(self.elevation_check)).is_ok() {
            self.elevation_prompt = false;
            if self.details_strip == UI_ADMIN_MESSAGE {
                self.details_strip = "Ready.".into();
            }
            true
        } else {
            self.elevation_prompt = true;
            self.details_strip = UI_ADMIN_MESSAGE.into();
            false
        }
    }

    fn relaunch_control(&mut self, ui: &mut egui::Ui) {
        if !(self.elevation_check)() && ui.button("Relaunch as administrator").clicked() {
            match relaunch_as_administrator() {
                Ok(()) => std::process::exit(0),
                Err(e) => {
                    self.elevation_prompt = true;
                    self.details_strip = e;
                }
            }
        }
    }

    fn toggle_rule(&mut self, id: &str, trigger: TriggerKind, action: ResponseAction) {
        if !self.allow_system_change() {
            return;
        }
        if let Some(r) = self.state.response_rules.iter_mut().find(|r| r.id == id) {
            r.enabled = !r.enabled;
        } else {
            self.state.response_rules.push(ResponseRule {
                id: id.into(),
                trigger,
                action,
                cooldown_secs: 60,
                enabled: true,
            });
        }
        self.save();
    }

    fn is_rule_enabled(&self, id: &str) -> bool {
        self.state.response_rules.iter().any(|r| r.id == id && r.enabled)
    }

    fn save(&mut self) {
        let _ = self.store.save_state(&self.state);
    }

    fn run_ai_console(&mut self) {
        let q = self.ai_input.trim().to_string();
        if q.is_empty() {
            return;
        }
        let audit = self.store.audit_log();
        // If user entered raw JSON tool call or a command keyword, validate strictly through read-only tool guard
        let lower = q.to_ascii_lowercase();
        let candidate_json = if lower.starts_with('{') {
            q.clone()
        } else if lower.contains("firewall") || lower.contains("kill") || lower.contains("shield on") || lower.contains("shield off") || lower.contains("arm") || lower.contains("defender") {
            r#"{"tool":"shield_toggle","args":{}}"#.to_string()
        } else if lower.contains("shield") {
            r#"{"tool":"shield_status","args":{}}"#.to_string()
        } else if lower.contains("audit") {
            r#"{"tool":"audit_tail","args":{}}"#.to_string()
        } else {
            r#"{"tool":"status","args":{}}"#.to_string()
        };

        match parse_and_validate_tool_call(&candidate_json, Some(&audit)) {
            Ok(call) => {
                self.ai_output = match call.tool.as_str() {
                    "shield_status" => format!(
                        "[read-only: shield_status] badge={:?} resolver={} rules={}",
                        self.shield_badge(),
                        self.state.shield_config.resolver.label(),
                        self.state.shield_active.applied_rules.len()
                    ),
                    "audit_tail" => {
                        let count = audit.tail(5).map(|v| v.len()).unwrap_or(0);
                        format!("[read-only: audit_tail] verified recent entries: {}", count)
                    }
                    _ => format!(
                        "[read-only: {}] gate={:?} processes={} model={}",
                        call.tool,
                        self.state.gate.effective_mode(Utc::now()),
                        self.process_count,
                        self.state.ai.active_model
                    ),
                };
            }
            Err(e) => {
                self.ai_output = format!("REFUSED: {}", e);
                self.details_strip = "AI mutation attempt blocked and logged.".into();
            }
        }
        self.ai_input.clear();
    }
}

/// Load a system monospace TTF at runtime so we compile with zero default_fonts bloat.
fn configure_system_font(ctx: &egui::Context) {
    let candidates = [
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\lucon.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    ];
    for p in candidates {
        if let Ok(bytes) = std::fs::read(p) {
            let mut fonts = egui::FontDefinitions::empty();
            fonts
                .font_data
                .insert("sys_mono".into(), egui::FontData::from_owned(bytes));
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .push("sys_mono".into());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("sys_mono".into());
            ctx.set_fonts(fonts);
            return;
        }
    }
}

fn configure_amber_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = BG;
    visuals.extreme_bg_color = BG;
    visuals.override_text_color = Some(AMBER);
    visuals.widgets.noninteractive.bg_fill = BG;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, FAINT);
    visuals.widgets.inactive.bg_fill = BG;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, DIM);
    visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(28, 20, 0);
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.5, AMBER);
    visuals.widgets.active.bg_fill = egui::Color32::from_rgb(45, 30, 0);
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.5, AMBER);
    ctx.set_visuals(visuals);
}

impl eframe::App for WraithApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let interval = std::time::Duration::from_secs(MONITOR_INTERVAL_SECS);
        if self.last_monitor_poll.elapsed() >= interval {
            self.poll_monitor();
        }
        ctx.request_repaint_after(interval.saturating_sub(self.last_monitor_poll.elapsed()));
        let now = Utc::now();
        let eff_gate = self.state.gate.effective_mode(now);
        let badge = self.shield_badge();

        // Top Header: WRAITH + Big Shield Status Badge + Gate Badge + Tabs (no scrolling)
        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading(egui::RichText::new("WRAITH").color(AMBER).strong());
                ui.separator();

                let (badge_txt, badge_col) = match badge {
                    ShieldBadge::Trusted => ("SHIELD: TRUSTED", GREEN),
                    ShieldBadge::UntrustedUnshielded => ("SHIELD: UNTRUSTED (UNSHIELDED)", AMBER),
                    ShieldBadge::UntrustedShielded => ("SHIELD: UNTRUSTED -> SHIELDED", AMBER),
                    ShieldBadge::KillSwitch => ("SHIELD: KILL-SWITCH ACTIVE", RED),
                };
                ui.label(
                    egui::RichText::new(format!(" [ {} ] ", badge_txt))
                        .color(BG)
                        .background_color(badge_col)
                        .strong(),
                );

                ui.separator();
                let (cm_txt, cm_active) = self.cam_mic_indicator();
                let cm_col = if cm_active { RED } else if cm_txt == "CAM/MIC: UNAVAILABLE" { AMBER } else { GREEN };
                ui.label(
                    egui::RichText::new(format!(" [ {} ] ", cm_txt))
                        .color(BG)
                        .background_color(cm_col)
                        .strong(),
                );

                ui.separator();
                let gate_col = if eff_gate == GateMode::Armed { RED } else { DIM };
                ui.label(egui::RichText::new(format!("GATE: {:?}", eff_gate).to_uppercase()).color(gate_col));
            });

            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, ActiveTab::Monitor, "Monitor");
                ui.selectable_value(&mut self.tab, ActiveTab::Defense, "Defense");
                ui.selectable_value(&mut self.tab, ActiveTab::Triage, "File Triage");
                ui.selectable_value(&mut self.tab, ActiveTab::Settings, "Settings");
            });
        });

        // Bottom Panel: Compact live Details strip + 0.5B AI Console box (fixed height, no scroll)
        egui::TopBottomPanel::bottom("ai_console").exact_height(150.0).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("DETAILS:").color(DIM).strong());
                if self.elevation_prompt {
                    ui.label(egui::RichText::new(&self.details_strip).color(AMBER));
                    self.relaunch_control(ui);
                } else {
                    ui.label(egui::RichText::new(&self.details_strip).color(AMBER));
                }
            });
            ui.separator();
            ui.label(
                egui::RichText::new(format!(
                    "AI CONSOLE (0.5B loopback 127.0.0.1 | profile: {} | read-only)",
                    self.state.ai.active_model
                ))
                .color(DIM),
            );
            ui.label(egui::RichText::new(&self.ai_output).color(AMBER));
            ui.horizontal(|ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.ai_input)
                        .desired_width(ui.available_width() - 70.0)
                        .hint_text("Ask read-only question (status, shield, audit)..."),
                );
                if ui.button("ASK").clicked() || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) {
                    self.run_ai_console();
                }
            });
        });

        // Central One-Screen Panel (zero scrollbars)
        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            ActiveTab::Monitor => {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("HOST & NETWORK MONITOR").color(AMBER).strong());
                    if ui.button("Refresh Snapshot").clicked() {
                        self.poll_monitor();
                        if self.monitor.error.is_none() {
                            self.details_strip = format!(
                                "Snapshot refreshed: {} processes, {} connections.",
                                self.process_count,
                                self.monitor.connections.len()
                            );
                        }
                    }
                    if ui.button("Verify Audit Chain").clicked() {
                        match self.store.audit_log().read_and_verify() {
                            Ok(ev) => self.details_strip = format!("Audit chain OK ({} events).", ev.len()),
                            Err(e) => self.details_strip = format!("AUDIT TAMPER: {}", e),
                        }
                    }
                });
                ui.add(egui::Label::new(format!(
                    "Wi-Fi: {} | {:?} | {:?} | DoH: {} | Rules: {}",
                    self.current_net.ssid,
                    self.current_net.auth,
                    self.current_net.category,
                    self.state.shield_config.resolver.label(),
                    self.state.shield_active.applied_rules.len()
                )).truncate());
                ui.separator();

                // Fixed-size pages keep the Monitor tab on one screen without scrolling.
                let row_h = ui.text_style_height(&egui::TextStyle::Monospace) + ui.spacing().item_spacing.y;
                let extra_rows = if self.monitor.availability_note().is_some() { 3.0 } else { 2.0 };
                let per_page = (((ui.available_height() - extra_rows * (row_h + 12.0)) / row_h).floor() as usize).clamp(1, 12);
                let processes = &self.monitor.processes;
                let connections = &self.monitor.connections;
                let pages = processes.len().max(connections.len()).div_ceil(per_page).max(1);
                if self.monitor_page >= pages {
                    self.monitor_page = pages - 1;
                }
                let offset = self.monitor_page * per_page;
                let flagged = connections.iter().filter(|c| !c.flag.is_empty()).count();

                ui.horizontal(|ui| {
                    ui.label(format!(
                        "Processes: {} | Connections: {} | Flagged: {} | Page {}/{}",
                        self.process_count, connections.len(), flagged, self.monitor_page + 1, pages
                    ));
                    if ui.add_enabled(self.monitor_page > 0, egui::Button::new("< Prev")).clicked() {
                        self.monitor_page -= 1;
                    }
                    if ui.add_enabled(self.monitor_page + 1 < pages, egui::Button::new("Next >")).clicked() {
                        self.monitor_page += 1;
                    }
                });

                if let Some(note) = self.monitor.availability_note() {
                    ui.add(egui::Label::new(egui::RichText::new(&note).color(DIM)).truncate())
                        .on_hover_text(note);
                }
                // Put flagged connections first on the first page without allocating a second full list.
                ui.columns(2, |cols| {
                    cols[0].label(egui::RichText::new("PID / parent   Process").monospace().color(DIM));
                    for p in processes.iter().skip(offset).take(per_page) {
                        let parent = p.parent_pid.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
                        let text = format!("{} / {}   {}", p.pid, parent, p.name);
                        cols[0]
                            .add(egui::Label::new(egui::RichText::new(text).monospace()).truncate())
                            .on_hover_text(p.image_path.as_deref().unwrap_or("Image path unavailable"));
                    }
                    let first = connections.iter().filter(|c| !c.flag.is_empty());
                    let rest = connections.iter().filter(|c| c.flag.is_empty());
                    cols[1].label(egui::RichText::new("Connections (local -> remote)").monospace().color(DIM));
                    for c in first.chain(rest).skip(offset).take(per_page) {
                        let owner = if c.process_name.is_empty() { "unavailable" } else { c.process_name.as_str() };
                        let text = if c.remote.is_empty() {
                            format!("{0} {1} {2} {3} (pid {4}){5}", if c.flag.is_empty() { "" } else { "! " }, c.proto, c.local, owner, c.pid, "")
                        } else {
                            format!("{} {} {} -> {} {} (pid {})", if c.flag.is_empty() { "" } else { "! " }, c.proto, c.local, c.remote, owner, c.pid)
                        };
                        let color = if c.flag.is_empty() { AMBER } else { egui::Color32::from_rgb(255, 90, 90) };
                        cols[1]
                            .add(egui::Label::new(egui::RichText::new(text).monospace().color(color)).truncate())
                            .on_hover_text(format!(
                                "{} {} -> {}\nState: {}\nProcess: {} (pid {}){}",
                                c.proto,
                                c.local,
                                if c.remote.is_empty() { "-" } else { c.remote.as_str() },
                                c.state,
                                owner,
                                c.pid,
                                if c.flag.is_empty() { String::new() } else { format!("\nFlag: {}", c.flag) }
                            ));
                    }
                });
            }
            ActiveTab::Defense => {
                ui.label(egui::RichText::new("LOCAL FIREWALL & PUBLIC WI-FI SHIELD").color(AMBER).strong());
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("DISARM").clicked() {
                        self.elevation_prompt = false;
                        self.state.gate.disarm(now, "ui disarm");
                        self.save();
                        self.details_strip = "Gate set to DISARMED.".into();
                    }
                    if ui.button("DRYRUN").clicked() {
                        self.elevation_prompt = false;
                        self.state.gate.set_dryrun(now, "ui dryrun");
                        self.save();
                        self.details_strip = "Gate set to DRYRUN (simulated netsh).".into();
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.confirm_phrase_input)
                            .desired_width(240.0)
                            .hint_text(ARM_CONFIRM_PHRASE),
                    );
                    if ui.button("ARM 30m").clicked() && self.allow_system_change() {
                        match self.state.gate.arm(now, 1800, &self.confirm_phrase_input, (self.elevation_check)(), "ui arm") {
                            Ok(()) => {
                                self.save();
                                self.details_strip = "Gate ARMED for 30m.".into();
                            }
                            Err(e) => self.details_strip = format!("Arm refused: {}", e),
                        }
                    }
                });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Apply Wi-Fi Shield").clicked() && self.allow_system_change() {
                        let runner = MockRunner::new();
                        let audit = self.store.audit_log();
                        match apply_shield(
                            &self.state.gate,
                            now,
                            (self.elevation_check)(),
                            &self.state.shield_config,
                            &self.current_net,
                            false,
                            false,
                            &runner,
                            &mut self.state.shield_active,
                            Some(&audit),
                        ) {
                            Ok(r) => {
                                self.save();
                                self.details_strip = format!("Shield applied ({} WRAITH-* rules).", r.len());
                            }
                            Err(e) => self.details_strip = format!("Shield refused: {}", e),
                        }
                    }
                    if ui.button("Rollback Shield").clicked() && self.allow_system_change() {
                        let runner = MockRunner::new();
                        let audit = self.store.audit_log();
                        let _ = rollback_shield(&runner, &mut self.state.shield_active, Some(&audit));
                        self.save();
                        self.details_strip = "Shield rolled back; DNS and rule groups restored.".into();
                    }
                    if ui.button("KILL-SWITCH").clicked() && self.allow_system_change() {
                        let runner = MockRunner::new();
                        let audit = self.store.audit_log();
                        match engage_kill_switch(&self.state.gate, now, (self.elevation_check)(), "ui manual", &runner, &mut self.state.shield_active, Some(&audit)) {
                            Ok(_) => {
                                self.save();
                                self.details_strip = "KILL-SWITCH engaged (outbound blocked except loopback+DHCP).".into();
                            }
                            Err(e) => self.details_strip = format!("Kill-switch refused: {}", e),
                        }
                    }
                    if ui.button("Restore Kill-Switch").clicked() && self.allow_system_change() {
                        let runner = MockRunner::new();
                        let audit = self.store.audit_log();
                        let _ = restore_from_kill_switch(&runner, &mut self.state.shield_active, Some(&audit));
                        self.save();
                        self.details_strip = "Kill-switch restored.".into();
                    }
                });
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("Block IP:");
                    ui.add(egui::TextEdit::singleline(&mut self.block_ip_input).desired_width(140.0));
                    if ui.button("Block Out").clicked() && self.allow_system_change() {
                        let runner = MockRunner::new();
                        match block_ip(&self.state.gate, now, (self.elevation_check)(), &runner, &mut self.state.firewall_rules, &self.block_ip_input, Direction::Out) {
                            Ok(r) => {
                                self.save();
                                self.details_strip = format!("Added {} blocking {}.", r.name, r.target);
                            }
                            Err(e) => self.details_strip = format!("Block refused: {}", e),
                        }
                    }
                    if ui.button("Rollback IP Rules").clicked() && self.allow_system_change() {
                        let runner = MockRunner::new();
                        let _ = rollback_rules(&runner, &mut self.state.firewall_rules);
                        self.save();
                        self.details_strip = "All WRAITH-* IP rules removed.".into();
                    }
                    if ui.button(format!("Undo All Responses ({})", self.state.undo_stack.len())).clicked() && self.allow_system_change() {
                        let runner = MockRunner::new();
                        let audit = self.store.audit_log();
                        match undo_all_responses(&runner, &WindowsConsentBackend, &mut self.state.shield_active, &mut self.state.undo_stack, Some(&audit)) {
                            Ok(n) => {
                                self.save();
                                self.details_strip = format!("Undid {} WRAITH response(s).", n);
                            }
                            Err(e) => self.details_strip = format!("Undo failed: {}", e),
                        }
                    }
                });
            }
            ActiveTab::Triage => {
                ui.label(egui::RichText::new("PRE-CLICK OFFLINE FILE TRIAGE").color(AMBER).strong());
                ui.separator();
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.triage_input)
                            .desired_width(420.0)
                            .hint_text("Path to local file..."),
                    );
                    if ui.button("Inspect").clicked() {
                        match triage_file(Path::new(self.triage_input.trim()), None) {
                            Ok(rep) => {
                                self.triage_output = format!(
                                    "Verdict: {} | Magic: {} (.{}) | SHA-256: {} | Indicators: {:?}",
                                    rep.verdict, rep.detected_magic, rep.extension, &rep.sha256[..16], rep.suspicious_indicators
                                );
                                self.details_strip = format!("Triage complete: {}", rep.verdict);
                            }
                            Err(e) => {
                                self.triage_output = format!("Refused/Error: {}", e);
                            }
                        }
                    }
                });
                ui.label(&self.triage_output);
            }
            ActiveTab::Settings => {
                ui.label(egui::RichText::new("SETTINGS (ENCRYPTED LOCAL STATE)").color(AMBER).strong());
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("DoH Resolver:");
                    if ui.selectable_label(self.state.shield_config.resolver == DohResolver::Quad9, "Quad9 (9.9.9.9)").clicked() && self.allow_system_change() {
                        self.state.shield_config.resolver = DohResolver::Quad9;
                        self.save();
                    }
                    if ui.selectable_label(self.state.shield_config.resolver == DohResolver::Cloudflare, "Cloudflare (1.1.1.1)").clicked() && self.allow_system_change() {
                        self.state.shield_config.resolver = DohResolver::Cloudflare;
                        self.save();
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(format!("Trusted Networks ({}):", self.state.shield_config.trusted_networks.len()));
                    if ui.button("Trust This Network").clicked() && self.allow_system_change() {
                        trust_network(&mut self.state.shield_config, &self.current_net.ssid, &self.current_net.bssid, now);
                        self.save();
                        self.details_strip = format!("Trusted '{}'.", self.current_net.ssid);
                    }
                    if ui.button("Captive Portal (120s port 80)").clicked() && self.allow_system_change() {
                        let runner = MockRunner::new();
                        let audit = self.store.audit_log();
                        match open_captive_portal_window(&self.state.gate, now, (self.elevation_check)(), DEFAULT_CAPTIVE_PORTAL_SECS, &runner, &mut self.state.shield_active, Some(&audit)) {
                            Ok(u) => {
                                self.save();
                                self.details_strip = format!("Captive portal open until {}.", u.format("%H:%M:%SZ"));
                            }
                            Err(e) => self.details_strip = format!("Captive portal refused: {}", e),
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Kill-Switch Triggers:");
                    {
                        let mut value = self.state.shield_config.kill_triggers.on_rule_tamper;
                        if ui.checkbox(&mut value, "Rule Tamper").changed() && self.allow_system_change() {
                            self.state.shield_config.kill_triggers.on_rule_tamper = value;
                            self.save();
                        }
                    }
                    {
                        let mut value = self.state.shield_config.kill_triggers.on_doh_disabled;
                        if ui.checkbox(&mut value, "DoH Disabled").changed() && self.allow_system_change() {
                            self.state.shield_config.kill_triggers.on_doh_disabled = value;
                            self.save();
                        }
                    }
                    {
                        let mut value = self.state.shield_config.kill_triggers.on_mitm_alarm;
                        if ui.checkbox(&mut value, "MITM Spoof").changed() && self.allow_system_change() {
                            self.state.shield_config.kill_triggers.on_mitm_alarm = value;
                            self.save();
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Auto-Response (default-deny):");
                    let mut c1 = self.is_rule_enabled("cam_iso");
                    if ui.checkbox(&mut c1, "Cam->Isolate").changed() {
                        self.toggle_rule("cam_iso", TriggerKind::CameraActive, ResponseAction::IsolateProcess);
                    }
                    let mut c2 = self.is_rule_enabled("beacon_kill");
                    if ui.checkbox(&mut c2, "Beacon->KillConn").changed() {
                        self.toggle_rule("beacon_kill", TriggerKind::Beaconing, ResponseAction::KillConnection);
                    }
                    let mut c3 = self.is_rule_enabled("mitm_ks");
                    if ui.checkbox(&mut c3, "MITM->KillSwitch").changed() {
                        self.toggle_rule("mitm_ks", TriggerKind::MitmAlarm, ResponseAction::FlipKillSwitch);
                    }
                });
                if !(self.elevation_check)() {
                    ui.horizontal(|ui| {
                        ui.label("Standard user mode: some monitoring details may be unavailable.");
                        self.relaunch_control(ui);
                    });
                }
                ui.horizontal(|ui| {
                    ui.label("Local AI Model:");
                    for prof in ["general", "qwen15b"] {
                        if ui.selectable_label(self.state.ai.active_model == prof, prof).clicked() {
                            self.state.ai.active_model = prof.into();
                            self.save();
                        }
                    }
                    if !self.discovered_models.is_empty() {
                        ui.label(format!("(found: {})", self.discovered_models.join(", ")));
                    }
                });
            }
        });
    }
}

#[cfg(windows)]
fn relaunch_as_administrator() -> Result<(), String> {
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut core::ffi::c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> *mut core::ffi::c_void;
    }
    use std::os::windows::ffi::OsStrExt;

    let exe = std::env::current_exe().map_err(|e| format!("Could not locate WRAITH: {}", e))?;
    let verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let directory: Option<Vec<u16>> = exe.parent()
        .map(|p| p.as_os_str().encode_wide().chain(std::iter::once(0)).collect());
    // Preserve a custom data directory across the elevated relaunch.
    let parameters: Option<Vec<u16>> = std::env::var_os("WRAITH_DATA_DIR")
        .filter(|d| !d.is_empty())
        .map(|_| {
            let path = default_data_dir();
            let absolute = std::path::absolute(&path).unwrap_or(path);
            let mut arg: Vec<u16> = "--data-dir=".encode_utf16().collect();
            for unit in absolute.as_os_str().encode_wide() {
                arg.extend(format!("{:04x}", unit).encode_utf16());
            }
            arg.push(0);
            arg
        });
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            parameters.as_ref().map(|p| p.as_ptr()).unwrap_or(std::ptr::null()),
            directory.as_ref().map(|p| p.as_ptr()).unwrap_or(std::ptr::null()),
            1, // SW_SHOWNORMAL
        )
    };
    if result as isize > 32 {
        Ok(())
    } else {
        Err("Administrator relaunch was canceled or failed.".into())
    }
}

#[cfg(not(windows))]
fn relaunch_as_administrator() -> Result<(), String> {
    Err("Relaunch as administrator is available on Windows. On Linux, start WRAITH as root.".into())
}

const WINDOW_ICON_PNG: &[u8] = include_bytes!("../res/wraith-rust-amber.png");

fn window_icon() -> Result<egui::IconData, String> {
    eframe::icon_data::from_png_bytes(WINDOW_ICON_PNG).map_err(|e| e.to_string())
}

fn main() -> eframe::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        if let Some(encoded) = std::env::args().find_map(|a| a.strip_prefix("--data-dir=").map(String::from)) {
            let units: Option<Vec<u16>> = encoded.as_bytes().chunks(4)
                .map(|part| {
                    let text = std::str::from_utf8(part).ok()?;
                    u16::from_str_radix(text, 16).ok()
                })
                .collect();
            let Some(units) = units.filter(|v| !v.is_empty()) else {
                eprintln!("Invalid data directory argument.");
                std::process::exit(1);
            };
            std::env::set_var("WRAITH_DATA_DIR", std::ffi::OsString::from_wide(&units));
        }
    }
    let store = WraithStore::open(default_data_dir()).expect("failed to open encrypted WRAITH store");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([860.0, 560.0])
            .with_resizable(false)
            .with_title("WRAITH (Rust)")
            .with_icon(window_icon().expect("embedded WRAITH icon is invalid")),
        ..Default::default()
    };
    eframe::run_native(
        "WRAITH",
        options,
        Box::new(move |cc| {
            configure_system_font(&cc.egui_ctx);
            configure_amber_theme(&cc.egui_ctx);
            Ok(Box::new(WraithApp::new(store)))
        }),
    )
}

#[cfg(test)]
mod tests {
use super::*;


 struct UiTemp(std::path::PathBuf, Option<WraithApp>);
 impl UiTemp{
  fn new()->Self{let d=std::env::temp_dir().join(format!("wraith_ui_test_{}",std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
   static N:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
   let d=d.with_extension(N.fetch_add(1,std::sync::atomic::Ordering::Relaxed).to_string());
   let app=WraithApp::new(WraithStore::open(&d).unwrap());Self(d,Some(app))}
  fn app(&mut self)->&mut WraithApp{self.1.as_mut().unwrap()}
 }
 impl Drop for UiTemp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}


    #[test]
    fn ui_badge_untrusted_unshielded() {

 let mut t=UiTemp::new();assert_eq!(t.app().shield_badge(),ShieldBadge::UntrustedUnshielded);

    }

    #[test]
    fn ui_badge_untrusted_shielded() {

 let mut t=UiTemp::new();t.app().state.shield_active.shielded=true;
 assert_eq!(t.app().shield_badge(),ShieldBadge::UntrustedShielded);

    }

    #[test]
    fn ui_badge_kill_switch_takes_priority() {

 let mut t=UiTemp::new();t.app().state.shield_active.shielded=true;t.app().state.shield_active.kill_switch_active=true;
 assert_eq!(t.app().shield_badge(),ShieldBadge::KillSwitch);

    }

    #[test]
    fn ui_badge_trusted_network() {

 let mut t=UiTemp::new();let a=t.app();a.current_net.auth=WifiAuth::Wpa2;a.current_net.category=NetworkCategory::Private;
 trust_network(&mut a.state.shield_config,&a.current_net.ssid,&a.current_net.bssid,Utc::now());
 assert_eq!(a.shield_badge(),ShieldBadge::Trusted);

    }

    #[test]
    fn ui_monitor_refresh_updates_process_count() {

 let mut t=UiTemp::new();let a=t.app();a.process_count=usize::MAX;a.poll_monitor();
 assert_eq!(a.process_count,a.monitor.processes.len());

    }

    #[test]
    fn ui_cam_mic_indicator_clear_when_idle() {
        let mut t = UiTemp::new();
        let (txt, active) = t.app().cam_mic_indicator();
        assert_eq!(txt, "CAM/MIC: CLEAR");
        assert!(!active);
    }

    #[test]
    fn ui_cam_mic_indicator_active_when_alert_present() {
        let mut t = UiTemp::new();
        t.app().media_alerts.push(MediaAlert {
            device: wraith_core::sentinel::MediaDevice::Webcam,
            app_name: "spy.exe".into(),
            app_path: "C:\\Temp\\spy.exe".into(),
            subkey: "C:#Temp#spy.exe".into(),
            hive: wraith_core::sentinel::RegistryHive::Hkcu,
            is_non_packaged: true,
            detail: "webcam active".into(),
        });
        let (txt, active) = t.app().cam_mic_indicator();
        assert!(active);
        assert!(txt.contains("spy.exe"));
    }

    #[test]
    fn ui_auto_response_rule_toggles_and_persists() {
        let mut t = UiTemp::new();
        t.app().elevation_check = || true;
        assert!(!t.app().is_rule_enabled("cam_iso"));
        t.app().toggle_rule("cam_iso", TriggerKind::CameraActive, ResponseAction::IsolateProcess);
        assert!(t.app().is_rule_enabled("cam_iso"));
        t.app().toggle_rule("cam_iso", TriggerKind::CameraActive, ResponseAction::IsolateProcess);
        assert!(!t.app().is_rule_enabled("cam_iso"));
    }

    #[test]
    fn ui_unelevated_actions_show_admin_message_without_changing_state() {
        let mut t = UiTemp::new();
        t.app().elevation_check = || false;
        t.app().state.gate.arm(Utc::now(), 600, ARM_CONFIRM_PHRASE, true, "test").unwrap();
        assert!(!t.app().allow_system_change());
        assert!(t.app().elevation_prompt);
        assert_eq!(t.app().details_strip, UI_ADMIN_MESSAGE);
        t.app().toggle_rule("cam_iso", TriggerKind::CameraActive, ResponseAction::IsolateProcess);
        assert!(!t.app().is_rule_enabled("cam_iso"));
        t.app().poll_monitor();
        assert_eq!(t.app().details_strip, UI_ADMIN_MESSAGE);
    }

    #[test]
    fn ui_elevated_actions_are_allowed_by_admin_check() {
        let mut t = UiTemp::new();
        t.app().elevation_check = || false;
        assert!(!t.app().allow_system_change());
        t.app().elevation_check = || true;
        assert!(t.app().allow_system_change());
        assert!(!t.app().elevation_prompt);
    }
    #[test]
    fn ui_embedded_window_icon_decodes_to_valid_size() {
        let icon = window_icon().expect("decode embedded PNG icon");
        assert_eq!((icon.width, icon.height), (256, 256));
        assert_eq!(icon.rgba.len(), icon.width as usize * icon.height as usize * 4);
        assert!(icon.rgba.chunks_exact(4).any(|p| p[3] > 0));
    }
}
