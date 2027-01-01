use crate::audit::AuditLog;
use crate::error::{Result, WraithError};
use crate::firewall::{build_delete_rule_args, CommandRunner};
use crate::gate::{GateMode, GateState};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DEFAULT_CAPTIVE_PORTAL_SECS: i64 = 120;
pub const PLAINTEXT_PORTS: &str = "80,21,23,110,143,25";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DohResolver {
    Quad9,
    Cloudflare,
}

impl Default for DohResolver {
    fn default() -> Self {
        Self::Quad9
    }
}

impl DohResolver {
    pub fn ip(&self) -> &'static str {
        match self {
            DohResolver::Quad9 => "9.9.9.9",
            DohResolver::Cloudflare => "1.1.1.1",
        }
    }

    pub fn template(&self) -> &'static str {
        match self {
            DohResolver::Quad9 => "https://dns.quad9.net/dns-query",
            DohResolver::Cloudflare => "https://cloudflare-dns.com/dns-query",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            DohResolver::Quad9 => "Quad9 (9.9.9.9)",
            DohResolver::Cloudflare => "Cloudflare (1.1.1.1)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkCategory {
    Private,
    Domain,
    Public,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WifiAuth {
    Open,
    Wep,
    Wpa,
    Wpa2,
    Wpa3,
    Unknown,
}

impl WifiAuth {
    pub fn parse(s: &str) -> Self {
        let u = s.trim().to_ascii_uppercase();
        if u.contains("WPA3") {
            WifiAuth::Wpa3
        } else if u.contains("WPA2") {
            WifiAuth::Wpa2
        } else if u.contains("WPA") {
            WifiAuth::Wpa
        } else if u.contains("WEP") {
            WifiAuth::Wep
        } else if u.contains("OPEN") || u.contains("NONE") {
            WifiAuth::Open
        } else {
            WifiAuth::Unknown
        }
    }

    pub fn is_weak(&self) -> bool {
        matches!(self, WifiAuth::Open | WifiAuth::Wep | WifiAuth::Unknown)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedNetwork {
    pub ssid: String,
    pub bssid: String,
    pub added_utc: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WlanInterfaceInfo {
    pub interface_name: String,
    pub ssid: String,
    pub bssid: String,
    pub auth: WifiAuth,
    pub cipher: String,
    pub category: NetworkCategory,
    pub gateway_ip: String,
    pub local_subnet_cidr: String,
    pub original_dns: Vec<String>,
    pub dhcp_server: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BssEntry {
    pub ssid: String,
    pub bssid: String,
    pub auth: WifiAuth,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: String,
    pub mac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkSnapshot {
    pub captured_utc: DateTime<Utc>,
    pub iface: WlanInterfaceInfo,
    pub arp_table: Vec<ArpEntry>,
    pub visible_bss: Vec<BssEntry>,
    pub active_dns: Vec<String>,
    pub doh_enabled: bool,
    pub shield_rules_intact: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShieldBadge {
    Trusted,
    UntrustedUnshielded,
    UntrustedShielded,
    KillSwitch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillSwitchTriggers {
    pub on_rule_tamper: bool,
    pub on_doh_disabled: bool,
    pub on_mitm_alarm: bool,
}

impl Default for KillSwitchTriggers {
    fn default() -> Self {
        Self {
            on_rule_tamper: true,
            on_doh_disabled: true,
            on_mitm_alarm: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ShieldActiveState {
    pub shielded: bool,
    pub kill_switch_active: bool,
    pub interface_name: Option<String>,
    pub applied_rules: Vec<String>,
    pub original_dns: Vec<String>,
    pub prior_file_sharing_enabled: bool,
    pub prior_network_discovery_enabled: bool,
    pub captive_portal_until_utc: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldConfig {
    pub resolver: DohResolver,
    pub trusted_networks: Vec<TrustedNetwork>,
    pub kill_triggers: KillSwitchTriggers,
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            resolver: DohResolver::Quad9,
            trusted_networks: Vec::new(),
            kill_triggers: KillSwitchTriggers::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAssessment {
    pub trusted: bool,
    pub reasons: Vec<String>,
}

/// Classify whether the current Wi-Fi network is trusted or untrusted.
/// Untrusted if auth is Open/WEP, category is Public, or (SSID, BSSID) is not in trusted list.
pub fn assess_network_trust(info: &WlanInterfaceInfo, trusted: &[TrustedNetwork]) -> TrustAssessment {
    let mut reasons = Vec::new();
    if info.auth.is_weak() {
        reasons.push(format!("weak_or_open_auth:{:?}", info.auth));
    }
    if info.category == NetworkCategory::Public {
        reasons.push("windows_category_public".into());
    }
    let norm_bssid = info.bssid.trim().to_ascii_lowercase();
    let on_list = trusted.iter().any(|t| {
        t.ssid == info.ssid && t.bssid.trim().to_ascii_lowercase() == norm_bssid
    });
    if !on_list {
        reasons.push("unknown_ssid_bssid".into());
    }
    TrustAssessment {
        trusted: reasons.is_empty(),
        reasons,
    }
}

pub fn trust_network(cfg: &mut ShieldConfig, ssid: &str, bssid: &str, now: DateTime<Utc>) {
    let norm = bssid.trim().to_ascii_lowercase();
    if !cfg
        .trusted_networks
        .iter()
        .any(|t| t.ssid == ssid && t.bssid.trim().to_ascii_lowercase() == norm)
    {
        cfg.trusted_networks.push(TrustedNetwork {
            ssid: ssid.to_string(),
            bssid: norm,
            added_utc: now,
        });
    }
}

/// Parse Windows netsh wlan show interfaces output.
pub fn parse_netsh_wlan_interfaces(text: &str) -> Option<WlanInterfaceInfo> {
    let mut name = String::new();
    let mut ssid = String::new();
    let mut bssid = String::new();
    let mut auth = WifiAuth::Unknown;
    let mut cipher = String::new();

    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "name" if name.is_empty() => name = val.to_string(),
            "ssid" => ssid = val.to_string(),
            "bssid" | "ap bssid" => bssid = val.to_ascii_lowercase(),
            "authentication" => auth = WifiAuth::parse(val),
            "cipher" => cipher = val.to_string(),
            _ => {}
        }
    }
    if ssid.is_empty() && bssid.is_empty() {
        return None;
    }
    Some(WlanInterfaceInfo {
        interface_name: if name.is_empty() { "Wi-Fi".into() } else { name },
        ssid,
        bssid,
        auth,
        cipher,
        category: NetworkCategory::Public,
        gateway_ip: String::new(),
        local_subnet_cidr: String::new(),
        original_dns: Vec::new(),
        dhcp_server: None,
    })
}

/// Parse Windows netsh wlan show networks mode=bssid output for evil-twin monitoring.
pub fn parse_netsh_wlan_bss_list(text: &str) -> Vec<BssEntry> {
    let mut out = Vec::new();
    let mut cur_ssid = String::new();
    let mut cur_auth = WifiAuth::Unknown;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key.starts_with("ssid ") {
                cur_ssid = val.to_string();
                cur_auth = WifiAuth::Unknown;
            } else if key == "authentication" {
                cur_auth = WifiAuth::parse(val);
            } else if key.starts_with("bssid ") && !cur_ssid.is_empty() {
                out.push(BssEntry {
                    ssid: cur_ssid.clone(),
                    bssid: val.to_ascii_lowercase(),
                    auth: cur_auth,
                });
            }
        }
    }
    out
}

/// Parse arp -a output (Windows or Linux style) into (ip, mac) entries.
pub fn parse_arp_output(text: &str) -> Vec<ArpEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let cand_ip = parts[0].trim_matches(|c| c == '(' || c == ')');
            let cand_mac = parts[1];
            if cand_ip.parse::<std::net::Ipv4Addr>().is_ok() && is_mac(cand_mac) {
                out.push(ArpEntry {
                    ip: cand_ip.to_string(),
                    mac: normalize_mac(cand_mac),
                });
                continue;
            }
            if parts.len() >= 4 && parts[2] == "at" {
                let ip2 = parts[1].trim_matches(|c| c == '(' || c == ')');
                let mac2 = parts[3];
                if ip2.parse::<std::net::Ipv4Addr>().is_ok() && is_mac(mac2) {
                    out.push(ArpEntry {
                        ip: ip2.to_string(),
                        mac: normalize_mac(mac2),
                    });
                }
            }
        }
    }
    out
}

fn is_mac(s: &str) -> bool {
    let norm = s.replace('-', ":");
    let segs: Vec<&str> = norm.split(':').collect();
    segs.len() == 6 && segs.iter().all(|g| g.len() == 2 && g.chars().all(|c| c.is_ascii_hexdigit()))
}

fn normalize_mac(s: &str) -> String {
    s.replace('-', ":").to_ascii_lowercase()
}

/// Collect current WLAN + ARP snapshot on Windows via netsh/arp (fallback for WlanAPI).
pub fn collect_wlan_snapshot_via_runner(runner: &dyn CommandRunner) -> Result<Option<WlanInterfaceInfo>> {
    let out = runner.run(
        "netsh",
        &["wlan".into(), "show".into(), "interfaces".into()],
    )?;
    if out.exit_code != 0 {
        return Ok(None);
    }
    Ok(parse_netsh_wlan_interfaces(&out.stdout))
}

/// Apply the fixed, local-only, reversible Public Wi-Fi Shield rule set.
/// Requires WRAITH to be ARMED (or DRYRUN for simulation).
pub fn apply_shield(
    gate: &GateState,
    now: DateTime<Utc>,
    is_admin: bool,
    cfg: &ShieldConfig,
    iface: &WlanInterfaceInfo,
    prior_file_sharing_enabled: bool,
    prior_network_discovery_enabled: bool,
    runner: &dyn CommandRunner,
    state: &mut ShieldActiveState,
    audit: Option<&AuditLog>,
) -> Result<Vec<String>> {
    let eff = gate.require_defense_ready(now, is_admin)?;
    let mut rules_added: Vec<String> = Vec::new();
    let mut cmds: Vec<Vec<String>> = Vec::new();

    // 1. Windows 11 native DoH + set interface DNS
    let res_ip = cfg.resolver.ip();
    let res_tpl = cfg.resolver.template();
    cmds.push(vec![
        "dns".into(),
        "add".into(),
        "encryption".into(),
        format!("server={}", res_ip),
        format!("dohtemplate={}", res_tpl),
        "autoupgrade=yes".into(),
        "udpfallback=no".into(),
    ]);
    cmds.push(vec![
        "interface".into(),
        "ip".into(),
        "set".into(),
        "dns".into(),
        format!("name={}", iface.interface_name),
        "static".into(),
        res_ip.into(),
    ]);

    // 2. Block outbound DNS 53 (UDP/TCP) and 853 (DoT) except to chosen resolver
    for (rule_name, proto, port) in [
        ("WRAITH-SHIELD-DNS-ALLOW-443", "TCP", "443"),
        ("WRAITH-SHIELD-DNS-BLOCK-53U", "UDP", "53"),
        ("WRAITH-SHIELD-DNS-BLOCK-53T", "TCP", "53"),
        ("WRAITH-SHIELD-DNS-BLOCK-853", "TCP", "853"),
    ] {
        let mut args = vec![
            "advfirewall".into(),
            "firewall".into(),
            "add".into(),
            "rule".into(),
            format!("name={}", rule_name),
            "dir=out".into(),
            format!("protocol={}", proto),
            format!("remoteport={}", port),
            "enable=yes".into(),
        ];
        if rule_name.contains("ALLOW") {
            args.push("action=allow".into());
            args.push(format!("remoteip={}", res_ip));
        } else {
            args.push("action=block".into());
        }
        cmds.push(args);
        rules_added.push(rule_name.into());
    }

    // 3. Block all inbound on the interface
    let inbound_rule = "WRAITH-SHIELD-IN-BLOCK-ALL";
    cmds.push(vec![
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={}", inbound_rule),
        "dir=in".into(),
        "action=block".into(),
        "profile=public".into(),
        "enable=yes".into(),
    ]);
    rules_added.push(inbound_rule.into());

    // 4. Disable File & Printer Sharing and Network Discovery on Public profile
    for grp in ["File and Printer Sharing", "Network Discovery"] {
        cmds.push(vec![
            "advfirewall".into(),
            "firewall".into(),
            "set".into(),
            "rule".into(),
            format!("group={}", grp),
            "new".into(),
            "enable=No".into(),
            "profile=public".into(),
        ]);
    }

    // 5. Block outbound to local subnet except gateway, DHCP (67/68), and DNS
    if !iface.gateway_ip.is_empty() {
        let gw_rule = "WRAITH-SHIELD-LAN-ALLOW-GW";
        cmds.push(vec![
            "advfirewall".into(),
            "firewall".into(),
            "add".into(),
            "rule".into(),
            format!("name={}", gw_rule),
            "dir=out".into(),
            "action=allow".into(),
            format!("remoteip={}", iface.gateway_ip),
            "enable=yes".into(),
        ]);
        rules_added.push(gw_rule.into());
    }
    let dhcp_rule = "WRAITH-SHIELD-LAN-ALLOW-DHCP";
    cmds.push(vec![
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={}", dhcp_rule),
        "dir=out".into(),
        "action=allow".into(),
        "protocol=UDP".into(),
        "localport=68".into(),
        "remoteport=67".into(),
        "enable=yes".into(),
    ]);
    rules_added.push(dhcp_rule.into());

    if !iface.local_subnet_cidr.is_empty() {
        let lan_rule = "WRAITH-SHIELD-LAN-BLOCK-PEERS";
        cmds.push(vec![
            "advfirewall".into(),
            "firewall".into(),
            "add".into(),
            "rule".into(),
            format!("name={}", lan_rule),
            "dir=out".into(),
            "action=block".into(),
            format!("remoteip={}", iface.local_subnet_cidr),
            "enable=yes".into(),
        ]);
        rules_added.push(lan_rule.into());
    }

    // 6. Block outbound plaintext ports (80, 21, 23, 110, 143, 25)
    let pt_rule = "WRAITH-SHIELD-PLAINTEXT-BLOCK";
    cmds.push(vec![
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={}", pt_rule),
        "dir=out".into(),
        "action=block".into(),
        "protocol=TCP".into(),
        format!("remoteport={}", PLAINTEXT_PORTS),
        "enable=yes".into(),
    ]);
    rules_added.push(pt_rule.into());

    for args in &cmds {
        let out = runner.run("netsh", args)?;
        if eff == GateMode::Armed && out.exit_code != 0 {
            return Err(WraithError::Refused(format!("netsh shield failed: {}", out.stderr)));
        }
    }

    state.shielded = true;
    state.interface_name = Some(iface.interface_name.clone());
    state.applied_rules = rules_added.clone();
    state.original_dns = iface.original_dns.clone();
    state.prior_file_sharing_enabled = prior_file_sharing_enabled;
    state.prior_network_discovery_enabled = prior_network_discovery_enabled;

    if let Some(log) = audit {
        let _ = log.append(
            "shield",
            "apply",
            if eff == GateMode::Armed { "armed_ok" } else { "dryrun_ok" },
            &format!(
                "iface={} ssid={} resolver={} rules={}",
                iface.interface_name,
                iface.ssid,
                cfg.resolver.ip(),
                rules_added.len()
            ),
        );
    }
    Ok(rules_added)
}

/// Open a bounded, logged captive-portal window allowing port 80 TCP only.
pub fn open_captive_portal_window(
    gate: &GateState,
    now: DateTime<Utc>,
    is_admin: bool,
    duration_secs: i64,
    runner: &dyn CommandRunner,
    state: &mut ShieldActiveState,
    audit: Option<&AuditLog>,
) -> Result<DateTime<Utc>> {
    let eff = gate.require_defense_ready(now, is_admin)?;
    if duration_secs <= 0 || duration_secs > 300 {
        return Err(WraithError::Validation(
            "captive portal window must be 1..=300 seconds".into(),
        ));
    }
    let rule_name = "WRAITH-SHIELD-CAPTIVE-80";
    let args = vec![
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={}", rule_name),
        "dir=out".into(),
        "action=allow".into(),
        "protocol=TCP".into(),
        "remoteport=80".into(),
        "enable=yes".into(),
    ];
    let out = runner.run("netsh", &args)?;
    if eff == GateMode::Armed && out.exit_code != 0 {
        return Err(WraithError::Refused(format!("captive portal rule failed: {}", out.stderr)));
    }
    if !state.applied_rules.iter().any(|r| r == rule_name) {
        state.applied_rules.push(rule_name.into());
    }
    let until = now + Duration::seconds(duration_secs);
    state.captive_portal_until_utc = Some(until);
    if let Some(log) = audit {
        let _ = log.append(
            "shield",
            "captive_portal_open",
            "ok",
            &format!("port=80 duration={}s until={}", duration_secs, until.to_rfc3339()),
        );
    }
    Ok(until)
}

/// Expire the captive-portal window if past deadline, deleting WRAITH-SHIELD-CAPTIVE-80.
pub fn expire_captive_portal_if_due(
    now: DateTime<Utc>,
    runner: &dyn CommandRunner,
    state: &mut ShieldActiveState,
    audit: Option<&AuditLog>,
) -> Result<bool> {
    let Some(until) = state.captive_portal_until_utc else {
        return Ok(false);
    };
    if now < until {
        return Ok(false);
    }
    let rule_name = "WRAITH-SHIELD-CAPTIVE-80";
    let args = build_delete_rule_args(rule_name)?;
    let _ = runner.run("netsh", &args)?;
    state.applied_rules.retain(|r| r != rule_name);
    state.captive_portal_until_utc = None;
    if let Some(log) = audit {
        let _ = log.append("shield", "captive_portal_expired", "ok", "removed WRAITH-SHIELD-CAPTIVE-80");
    }
    Ok(true)
}

/// Roll back ALL WRAITH shield rules and restore original DNS + Public rule-group states.
pub fn rollback_shield(
    runner: &dyn CommandRunner,
    state: &mut ShieldActiveState,
    audit: Option<&AuditLog>,
) -> Result<Vec<String>> {
    let mut removed = Vec::new();
    for name in &state.applied_rules {
        let args = build_delete_rule_args(name)?;
        let out = runner.run("netsh", &args)?;
        if out.exit_code == 0 {
            removed.push(name.clone());
        }
    }

    if let Some(ref iface) = state.interface_name {
        if state.original_dns.is_empty() {
            let _ = runner.run(
                "netsh",
                &[
                    "interface".into(),
                    "ip".into(),
                    "set".into(),
                    "dns".into(),
                    format!("name={}", iface),
                    "dhcp".into(),
                ],
            )?;
        } else {
            let _ = runner.run(
                "netsh",
                &[
                    "interface".into(),
                    "ip".into(),
                    "set".into(),
                    "dns".into(),
                    format!("name={}", iface),
                    "static".into(),
                    state.original_dns[0].clone(),
                ],
            )?;
        }
    }

    let restore_groups = [
        ("File and Printer Sharing", state.prior_file_sharing_enabled),
        ("Network Discovery", state.prior_network_discovery_enabled),
    ];
    for (grp, was_enabled) in restore_groups {
        let _ = runner.run(
            "netsh",
            &[
                "advfirewall".into(),
                "firewall".into(),
                "set".into(),
                "rule".into(),
                format!("group={}", grp),
                "new".into(),
                format!("enable={}", if was_enabled { "Yes" } else { "No" }),
                "profile=public".into(),
            ],
        )?;
    }

    state.shielded = false;
    state.kill_switch_active = false;
    state.applied_rules.clear();
    state.captive_portal_until_utc = None;

    if let Some(log) = audit {
        let _ = log.append(
            "shield",
            "rollback",
            "ok",
            &format!("removed_rules={} dns_restored=true", removed.len()),
        );
    }
    Ok(removed)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MitmAlarm {
    pub kind: String,
    pub severity: String,
    pub detail: String,
}

/// Pure-logic MITM detector fed consecutive NetworkSnapshots.
#[derive(Debug, Default)]
pub struct MitmDetector {
    pub baseline_gateway_mac: Option<String>,
    pub baseline_dhcp_server: Option<String>,
    pub baseline_dns: Vec<String>,
}

impl MitmDetector {
    pub fn evaluate(&mut self, snap: &NetworkSnapshot) -> Vec<MitmAlarm> {
        let mut alarms = Vec::new();

        if let Some(gw_entry) = snap.arp_table.iter().find(|e| e.ip == snap.iface.gateway_ip) {
            match &self.baseline_gateway_mac {
                None => self.baseline_gateway_mac = Some(gw_entry.mac.clone()),
                Some(prev) if prev != &gw_entry.mac => {
                    alarms.push(MitmAlarm {
                        kind: "gateway_mac_changed".into(),
                        severity: "critical".into(),
                        detail: format!(
                            "gateway {} MAC changed {} -> {}",
                            snap.iface.gateway_ip, prev, gw_entry.mac
                        ),
                    });
                }
                _ => {}
            }
        }

        let mut mac_to_ips: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for entry in &snap.arp_table {
            let list = mac_to_ips.entry(entry.mac.clone()).or_default();
            if !list.contains(&entry.ip) {
                list.push(entry.ip.clone());
            }
        }
        for (mac, ips) in mac_to_ips {
            if ips.len() > 1 {
                alarms.push(MitmAlarm {
                    kind: "duplicate_arp_mac".into(),
                    severity: "critical".into(),
                    detail: format!("MAC {} claimed by multiple IPs: {}", mac, ips.join(", ")),
                });
            }
        }

        if let Some(ref cur_dhcp) = snap.iface.dhcp_server {
            match &self.baseline_dhcp_server {
                None => self.baseline_dhcp_server = Some(cur_dhcp.clone()),
                Some(prev) if prev != cur_dhcp => {
                    alarms.push(MitmAlarm {
                        kind: "dhcp_server_changed".into(),
                        severity: "high".into(),
                        detail: format!("DHCP server changed {} -> {}", prev, cur_dhcp),
                    });
                }
                _ => {}
            }
        }

        if !snap.active_dns.is_empty() {
            if self.baseline_dns.is_empty() {
                self.baseline_dns = snap.active_dns.clone();
            } else if self.baseline_dns != snap.active_dns {
                alarms.push(MitmAlarm {
                    kind: "dns_server_changed".into(),
                    severity: "high".into(),
                    detail: format!(
                        "DNS servers changed {:?} -> {:?}",
                        self.baseline_dns, snap.active_dns
                    ),
                });
            }
        }

        let cur_bssid = snap.iface.bssid.trim().to_ascii_lowercase();
        for bss in &snap.visible_bss {
            if bss.ssid == snap.iface.ssid
                && bss.bssid.trim().to_ascii_lowercase() != cur_bssid
                && (bss.auth < snap.iface.auth || bss.auth.is_weak())
            {
                alarms.push(MitmAlarm {
                    kind: "evil_twin_ap".into(),
                    severity: "critical".into(),
                    detail: format!(
                        "evil-twin candidate SSID '{}' BSSID {} auth={:?} (connected auth={:?})",
                        bss.ssid, bss.bssid, bss.auth, snap.iface.auth
                    ),
                });
            }
        }

        alarms
    }
}

pub fn should_trigger_kill_switch(
    snap: &NetworkSnapshot,
    alarms: &[MitmAlarm],
    triggers: &KillSwitchTriggers,
) -> Option<String> {
    if triggers.on_rule_tamper && !snap.shield_rules_intact {
        return Some("shield_rules_tampered_or_missing".into());
    }
    if triggers.on_doh_disabled && !snap.doh_enabled {
        return Some("doh_disabled_unexpectedly".into());
    }
    if triggers.on_mitm_alarm && !alarms.is_empty() {
        return Some(format!("mitm_alarm:{}", alarms[0].kind));
    }
    None
}

pub fn engage_kill_switch(
    gate: &GateState,
    now: DateTime<Utc>,
    is_admin: bool,
    reason: &str,
    runner: &dyn CommandRunner,
    state: &mut ShieldActiveState,
    audit: Option<&AuditLog>,
) -> Result<Vec<String>> {
    let eff = gate.require_defense_ready(now, is_admin)?;
    let rules = [
        (
            "WRAITH-KILL-ALLOW-LOOPBACK",
            vec![
                "advfirewall".into(),
                "firewall".into(),
                "add".into(),
                "rule".into(),
                "name=WRAITH-KILL-ALLOW-LOOPBACK".into(),
                "dir=out".into(),
                "action=allow".into(),
                "remoteip=127.0.0.0/8".into(),
                "enable=yes".into(),
            ],
        ),
        (
            "WRAITH-KILL-ALLOW-DHCP",
            vec![
                "advfirewall".into(),
                "firewall".into(),
                "add".into(),
                "rule".into(),
                "name=WRAITH-KILL-ALLOW-DHCP".into(),
                "dir=out".into(),
                "action=allow".into(),
                "protocol=UDP".into(),
                "localport=68".into(),
                "remoteport=67".into(),
                "enable=yes".into(),
            ],
        ),
        (
            "WRAITH-KILL-BLOCK-ALL-OUT",
            vec![
                "advfirewall".into(),
                "firewall".into(),
                "add".into(),
                "rule".into(),
                "name=WRAITH-KILL-BLOCK-ALL-OUT".into(),
                "dir=out".into(),
                "action=block".into(),
                "remoteip=any".into(),
                "enable=yes".into(),
            ],
        ),
    ];

    let mut added = Vec::new();
    for (name, args) in &rules {
        let out = runner.run("netsh", args)?;
        if eff == GateMode::Armed && out.exit_code != 0 {
            return Err(WraithError::Refused(format!("kill switch failed: {}", out.stderr)));
        }
        if !state.applied_rules.iter().any(|r| r == name) {
            state.applied_rules.push((*name).to_string());
        }
        added.push((*name).to_string());
    }
    state.kill_switch_active = true;

    if let Some(log) = audit {
        let _ = log.append("shield", "kill_switch_engaged", "ok", reason);
    }
    Ok(added)
}

pub fn restore_from_kill_switch(
    runner: &dyn CommandRunner,
    state: &mut ShieldActiveState,
    audit: Option<&AuditLog>,
) -> Result<Vec<String>> {
    let kill_names: Vec<String> = state
        .applied_rules
        .iter()
        .filter(|r| r.starts_with("WRAITH-KILL-"))
        .cloned()
        .collect();
    let mut removed = Vec::new();
    for name in &kill_names {
        let args = build_delete_rule_args(name)?;
        let out = runner.run("netsh", &args)?;
        if out.exit_code == 0 {
            removed.push(name.clone());
        }
    }
    state.applied_rules.retain(|r| !r.starts_with("WRAITH-KILL-"));
    state.kill_switch_active = false;
    if let Some(log) = audit {
        let _ = log.append(
            "shield",
            "kill_switch_restored",
            "ok",
            &format!("removed={}", removed.len()),
        );
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
use super::*; use crate::firewall::MockRunner; use crate::gate::ARM_CONFIRM_PHRASE;


 fn sample_cafe_iface()->WlanInterfaceInfo{
  WlanInterfaceInfo{
   interface_name:"Wi-Fi".into(),ssid:"CoffeeShop_Free".into(),bssid:"aa:bb:cc:11:22:33".into(),
   auth:WifiAuth::Open,cipher:"None".into(),category:NetworkCategory::Public,
   gateway_ip:"192.168.10.1".into(),local_subnet_cidr:"192.168.10.0/24".into(),
   original_dns:vec!["192.168.10.1".into()],dhcp_server:Some("192.168.10.1".into())
  }
 }
 fn home()->WlanInterfaceInfo{
  WlanInterfaceInfo{ssid:"HomeNet".into(),bssid:"10:20:30:40:50:60".into(),auth:WifiAuth::Wpa2,cipher:"CCMP".into(),category:NetworkCategory::Private,..sample_cafe_iface()}
 }
 struct Fixture{now:DateTime<Utc>,gate:GateState,runner:MockRunner,state:ShieldActiveState}
 impl Fixture{
  fn new()->Self{let now=Utc::now();let mut gate=GateState::default();gate.arm(now,3600,ARM_CONFIRM_PHRASE,true,"test").unwrap();Self{now,gate,runner:MockRunner::new(),state:ShieldActiveState::default()}}
  fn apply_with(&mut self,cfg:&ShieldConfig,iface:&WlanInterfaceInfo){
   apply_shield(&self.gate,self.now,true,cfg,iface,true,false,&self.runner,&mut self.state,None).unwrap();
  }
  fn applied()->Self{let mut f=Self::new();f.apply_with(&ShieldConfig::default(),&sample_cafe_iface());f}
  fn rule(&self,name:&str)->Vec<String>{
   let key=format!("name={}",name);
   self.runner.commands().into_iter().rev().find(|c|c.contains(&key)&&c.iter().any(|x|x=="add")).unwrap_or_else(||panic!("missing {}",name))
  }
  fn clear(&self){self.runner.recorded.lock().unwrap().clear();}
  fn portal(&mut self){open_captive_portal_window(&self.gate,self.now,true,DEFAULT_CAPTIVE_PORTAL_SECS,&self.runner,&mut self.state,None).unwrap();}
 }
 fn has(c:&[String],s:&str)->bool{c.iter().any(|x|x==s)}
 fn snapshot()->NetworkSnapshot{
  let iface=home();
  NetworkSnapshot{captured_utc:Utc::now(),arp_table:vec![
   ArpEntry{ip:"192.168.10.1".into(),mac:"aa:bb:cc:11:22:33".into()},
   ArpEntry{ip:"192.168.10.2".into(),mac:"00:11:22:33:44:55".into()}],
   visible_bss:vec![BssEntry{ssid:iface.ssid.clone(),bssid:iface.bssid.clone(),auth:WifiAuth::Wpa2}],
   iface,active_dns:vec!["9.9.9.9".into()],doh_enabled:true,shield_rules_intact:true}
 }
 fn kinds(a:Vec<MitmAlarm>)->Vec<String>{a.into_iter().map(|x|x.kind).collect()}


    #[test]
    fn shield_classifies_open_wifi_as_untrusted() {

 let mut n=home();let mut c=ShieldConfig::default();trust_network(&mut c,&n.ssid,&n.bssid,Utc::now());
 n.auth=WifiAuth::Open;assert_eq!(assess_network_trust(&n,&c.trusted_networks).reasons,vec!["weak_or_open_auth:Open"]);

    }

    #[test]
    fn shield_classifies_wep_wifi_as_untrusted() {

 let mut n=home();let mut c=ShieldConfig::default();trust_network(&mut c,&n.ssid,&n.bssid,Utc::now());
 n.auth=WifiAuth::Wep;assert_eq!(assess_network_trust(&n,&c.trusted_networks).reasons,vec!["weak_or_open_auth:Wep"]);

    }

    #[test]
    fn shield_classifies_public_category_as_untrusted() {

 let mut n=home();let mut c=ShieldConfig::default();trust_network(&mut c,&n.ssid,&n.bssid,Utc::now());
 n.category=NetworkCategory::Public;assert_eq!(assess_network_trust(&n,&c.trusted_networks).reasons,vec!["windows_category_public"]);

    }

    #[test]
    fn shield_classifies_unknown_bssid_as_untrusted() {

 let mut n=home();let mut c=ShieldConfig::default();trust_network(&mut c,&n.ssid,&n.bssid,Utc::now());
 n.bssid="10:20:30:40:50:61".into();assert_eq!(assess_network_trust(&n,&c.trusted_networks).reasons,vec!["unknown_ssid_bssid"]);

    }

    #[test]
    fn shield_accepts_known_private_encrypted_network() {

 let n=home();let mut c=ShieldConfig::default();trust_network(&mut c,&n.ssid,&n.bssid.to_uppercase(),Utc::now());
 assert!(assess_network_trust(&n,&c.trusted_networks).trusted);

    }

    #[test]
    fn shield_trust_does_not_duplicate_network() {

 let n=home();let mut c=ShieldConfig::default();
 trust_network(&mut c,&n.ssid,&n.bssid,Utc::now());trust_network(&mut c,&n.ssid,&n.bssid,Utc::now());
 assert_eq!(c.trusted_networks.len(),1);

    }

    #[test]
    fn shield_disarmed_refuses_to_apply() {

 let mut f=Fixture::new();f.gate.disarm(f.now,"test");
 assert!(apply_shield(&f.gate,f.now,true,&ShieldConfig::default(),&sample_cafe_iface(),false,false,&f.runner,&mut f.state,None).is_err());
 assert!(f.runner.commands().is_empty());

    }

    #[test]
    fn shield_quad9_doh_exact_commands() {

 let f=Fixture::applied();let c=f.runner.commands();
 assert_eq!(c[0],vec!["netsh","dns","add","encryption","server=9.9.9.9","dohtemplate=https://dns.quad9.net/dns-query","autoupgrade=yes","udpfallback=no"]);
 assert_eq!(c[1],vec!["netsh","interface","ip","set","dns","name=Wi-Fi","static","9.9.9.9"]);

    }

    #[test]
    fn shield_cloudflare_doh_exact_commands() {

 let mut f=Fixture::new();let mut cfg=ShieldConfig::default();cfg.resolver=DohResolver::Cloudflare;
 f.apply_with(&cfg,&sample_cafe_iface());let c=f.runner.commands();
 assert_eq!(c[0],vec!["netsh","dns","add","encryption","server=1.1.1.1","dohtemplate=https://cloudflare-dns.com/dns-query","autoupgrade=yes","udpfallback=no"]);
 assert_eq!(c[1],vec!["netsh","interface","ip","set","dns","name=Wi-Fi","static","1.1.1.1"]);

    }

    #[test]
    fn shield_blocks_plaintext_dns_and_dot() {

 let f=Fixture::applied();
 for (n,p,port) in [("WRAITH-SHIELD-DNS-BLOCK-53U","protocol=UDP","remoteport=53"),("WRAITH-SHIELD-DNS-BLOCK-53T","protocol=TCP","remoteport=53"),("WRAITH-SHIELD-DNS-BLOCK-853","protocol=TCP","remoteport=853")]{
  let c=f.rule(n);assert!(has(&c,"dir=out")&&has(&c,"action=block")&&has(&c,p)&&has(&c,port));
 }

    }

    #[test]
    fn shield_allows_https_to_selected_resolver() {

 let c=Fixture::applied().rule("WRAITH-SHIELD-DNS-ALLOW-443");
 assert!(has(&c,"action=allow")&&has(&c,"remoteip=9.9.9.9")&&has(&c,"remoteport=443"));

    }

    #[test]
    fn shield_blocks_inbound_public_traffic() {

 let c=Fixture::applied().rule("WRAITH-SHIELD-IN-BLOCK-ALL");
 assert!(has(&c,"dir=in")&&has(&c,"action=block"));

    }

    #[test]
    fn shield_disables_public_sharing_groups() {

 let c=Fixture::applied().runner.commands();
 for g in ["group=File and Printer Sharing","group=Network Discovery"]{
  assert_eq!(c.iter().filter(|x|has(x,g)).cloned().collect::<Vec<_>>(),
   vec![vec!["netsh","advfirewall","firewall","set","rule",g,"new","enable=No","profile=public"].into_iter().map(String::from).collect::<Vec<_>>()]);
 }

    }

    #[test]
    fn shield_lan_blocks_local_subnet() {

 let c=Fixture::applied().rule("WRAITH-SHIELD-LAN-BLOCK-PEERS");
 assert!(has(&c,"dir=out")&&has(&c,"action=block")&&has(&c,"remoteip=192.168.10.0/24"));

    }

    #[test]
    fn shield_lan_creates_gateway_exception() {

 let c=Fixture::applied().rule("WRAITH-SHIELD-LAN-ALLOW-GW");
 assert!(has(&c,"action=allow")&&has(&c,"remoteip=192.168.10.1"));

    }

    #[test]
    fn shield_lan_creates_dhcp_exception() {

 let c=Fixture::applied().rule("WRAITH-SHIELD-LAN-ALLOW-DHCP");
 assert!(has(&c,"protocol=UDP")&&has(&c,"localport=68")&&has(&c,"remoteport=67")&&has(&c,"action=allow"));

    }

    #[test]
    fn shield_blocks_plaintext_ports() {

 let c=Fixture::applied().rule("WRAITH-SHIELD-PLAINTEXT-BLOCK");
 assert_eq!(c,vec!["netsh","advfirewall","firewall","add","rule","name=WRAITH-SHIELD-PLAINTEXT-BLOCK","dir=out","action=block","protocol=TCP","remoteport=80,21,23,110,143,25","enable=yes"]);

    }

    #[test]
    fn captive_portal_opens_only_tcp_80() {

 let mut f=Fixture::applied();f.clear();f.portal();
 assert_eq!(f.runner.commands(),vec![vec!["netsh","advfirewall","firewall","add","rule","name=WRAITH-SHIELD-CAPTIVE-80","dir=out","action=allow","protocol=TCP","remoteport=80","enable=yes"]]);
 assert_eq!(f.state.captive_portal_until_utc,Some(f.now+Duration::seconds(120)));

    }

    #[test]
    fn captive_portal_remains_open_before_expiry() {

 let mut f=Fixture::applied();f.portal();f.clear();
 assert!(!expire_captive_portal_if_due(f.now+Duration::seconds(119),&f.runner,&mut f.state,None).unwrap());
 assert!(f.runner.commands().is_empty());

    }

    #[test]
    fn captive_portal_expires_at_deadline() {

 let mut f=Fixture::applied();f.portal();f.clear();
 assert!(expire_captive_portal_if_due(f.now+Duration::seconds(120),&f.runner,&mut f.state,None).unwrap());
 assert_eq!(f.runner.commands(),vec![vec!["netsh","advfirewall","firewall","delete","rule","name=WRAITH-SHIELD-CAPTIVE-80"]]);
 assert!(f.state.captive_portal_until_utc.is_none());
 assert!(has(&f.state.applied_rules,"WRAITH-SHIELD-PLAINTEXT-BLOCK"));

    }

    #[test]
    fn captive_portal_rejects_excessive_duration() {

 let mut f=Fixture::applied();f.clear();
 assert!(open_captive_portal_window(&f.gate,f.now,true,301,&f.runner,&mut f.state,None).is_err());
 assert!(f.runner.commands().is_empty());

    }

    #[test]
    fn shield_rollback_removes_exactly_recorded_rules() {

 let mut f=Fixture::applied();f.portal();let expected=f.state.applied_rules.clone();f.clear();
 let removed=rollback_shield(&f.runner,&mut f.state,None).unwrap();
 assert_eq!(removed,expected);
 let deleted:Vec<String>=f.runner.commands().iter().filter(|c|has(c,"delete")).map(|c|c.last().unwrap().trim_start_matches("name=").to_string()).collect();
 assert_eq!(deleted,expected);
 assert!(deleted.iter().all(|n|n.starts_with("WRAITH-")));
 assert!(!f.state.shielded && f.state.applied_rules.is_empty());

    }

    #[test]
    fn shield_rollback_restores_static_dns() {

 let mut f=Fixture::applied();f.clear();rollback_shield(&f.runner,&mut f.state,None).unwrap();
 assert!(f.runner.commands().contains(&vec!["netsh","interface","ip","set","dns","name=Wi-Fi","static","192.168.10.1"].into_iter().map(String::from).collect::<Vec<_>>()));

    }

    #[test]
    fn shield_rollback_restores_dhcp_dns() {

 let mut f=Fixture::new();let mut n=sample_cafe_iface();n.original_dns.clear();
 f.apply_with(&ShieldConfig::default(),&n);f.clear();rollback_shield(&f.runner,&mut f.state,None).unwrap();
 assert!(f.runner.commands().contains(&vec!["netsh","interface","ip","set","dns","name=Wi-Fi","dhcp"].into_iter().map(String::from).collect::<Vec<_>>()));

    }

    #[test]
    fn shield_rollback_restores_previous_sharing_state() {

 let mut f=Fixture::applied();f.clear();rollback_shield(&f.runner,&mut f.state,None).unwrap();
 let c=f.runner.commands();
 assert!(c.iter().any(|x|has(x,"group=File and Printer Sharing")&&has(x,"enable=Yes")&&has(x,"profile=public")));
 assert!(c.iter().any(|x|has(x,"group=Network Discovery")&&has(x,"enable=No")&&has(x,"profile=public")));

    }

    #[test]
    fn mitm_unchanged_snapshot_has_no_alarms() {

 let mut d=MitmDetector::default();let s=snapshot();assert!(d.evaluate(&s).is_empty());assert!(d.evaluate(&s).is_empty());

    }

    #[test]
    fn mitm_detects_gateway_mac_change() {

 let mut d=MitmDetector::default();let mut s=snapshot();d.evaluate(&s);
 s.arp_table[0].mac="de:ad:be:ef:99:99".into();assert_eq!(kinds(d.evaluate(&s)),vec!["gateway_mac_changed"]);

    }

    #[test]
    fn mitm_detects_duplicate_arp_mac() {

 let mut d=MitmDetector::default();let mut s=snapshot();d.evaluate(&s);
 s.arp_table[1].mac=s.arp_table[0].mac.clone();assert_eq!(kinds(d.evaluate(&s)),vec!["duplicate_arp_mac"]);

    }

    #[test]
    fn mitm_detects_dhcp_server_change() {

 let mut d=MitmDetector::default();let mut s=snapshot();d.evaluate(&s);
 s.iface.dhcp_server=Some("192.168.10.99".into());assert_eq!(kinds(d.evaluate(&s)),vec!["dhcp_server_changed"]);

    }

    #[test]
    fn mitm_detects_dns_server_change() {

 let mut d=MitmDetector::default();let mut s=snapshot();d.evaluate(&s);
 s.active_dns=vec!["192.168.10.99".into()];assert_eq!(kinds(d.evaluate(&s)),vec!["dns_server_changed"]);

    }

    #[test]
    fn mitm_detects_evil_twin() {

 let mut d=MitmDetector::default();let mut s=snapshot();d.evaluate(&s);
 s.visible_bss.push(BssEntry{ssid:s.iface.ssid.clone(),bssid:"fe:ed:fa:ce:00:01".into(),auth:WifiAuth::Open});
 assert_eq!(kinds(d.evaluate(&s)),vec!["evil_twin_ap"]);

    }

    #[test]
    fn mitm_ignores_equally_secure_roaming_access_point() {

 let mut d=MitmDetector::default();let mut s=snapshot();d.evaluate(&s);
 s.visible_bss.push(BssEntry{ssid:s.iface.ssid.clone(),bssid:"fe:ed:fa:ce:00:01".into(),auth:WifiAuth::Wpa2});
 assert!(d.evaluate(&s).is_empty());

    }

    #[test]
    fn kill_switch_not_triggered_by_healthy_snapshot() {

 assert_eq!(should_trigger_kill_switch(&snapshot(),&[],&KillSwitchTriggers::default()),None);

    }

    #[test]
    fn kill_switch_triggered_by_rule_tamper() {

 let mut s=snapshot();s.shield_rules_intact=false;
 assert_eq!(should_trigger_kill_switch(&s,&[],&KillSwitchTriggers::default()).as_deref(),Some("shield_rules_tampered_or_missing"));

    }

    #[test]
    fn kill_switch_triggered_by_disabled_doh() {

 let mut s=snapshot();s.doh_enabled=false;
 assert_eq!(should_trigger_kill_switch(&s,&[],&KillSwitchTriggers::default()).as_deref(),Some("doh_disabled_unexpectedly"));

    }

    #[test]
    fn kill_switch_triggered_by_spoofing() {

 let a=vec![MitmAlarm{kind:"gateway_mac_changed".into(),severity:"critical".into(),detail:String::new()}];
 assert_eq!(should_trigger_kill_switch(&snapshot(),&a,&KillSwitchTriggers::default()).as_deref(),Some("mitm_alarm:gateway_mac_changed"));

    }

    #[test]
    fn kill_switch_respects_disabled_spoof_trigger() {

 let a=vec![MitmAlarm{kind:"gateway_mac_changed".into(),severity:"critical".into(),detail:String::new()}];
 let t=KillSwitchTriggers{on_mitm_alarm:false,..Default::default()};
 assert_eq!(should_trigger_kill_switch(&snapshot(),&a,&t),None);

    }

    #[test]
    fn kill_switch_engages_local_blocking_rules() {

 let mut f=Fixture::applied();f.clear();
 engage_kill_switch(&f.gate,f.now,true,"test",&f.runner,&mut f.state,None).unwrap();
 assert!(f.state.kill_switch_active);
 let b=f.rule("WRAITH-KILL-BLOCK-ALL-OUT");assert!(has(&b,"dir=out")&&has(&b,"action=block"));
 assert!(has(&f.rule("WRAITH-KILL-ALLOW-DHCP"),"remoteport=67"));
 assert!(has(&f.rule("WRAITH-KILL-ALLOW-LOOPBACK"),"remoteip=127.0.0.0/8"));

    }

    #[test]
    fn kill_switch_restores_only_kill_rules() {

 let mut f=Fixture::applied();let before=f.state.applied_rules.clone();
 engage_kill_switch(&f.gate,f.now,true,"test",&f.runner,&mut f.state,None).unwrap();f.clear();
 let removed=restore_from_kill_switch(&f.runner,&mut f.state,None).unwrap();
 assert_eq!(removed.len(),3);assert!(removed.iter().all(|r|r.starts_with("WRAITH-KILL-")));
 assert_eq!(f.state.applied_rules,before);assert!(!f.state.kill_switch_active);assert!(f.state.shielded);

    }

    #[test]
    fn kill_switch_disarmed_refuses() {

 let mut f=Fixture::new();f.gate.disarm(f.now,"test");
 assert!(engage_kill_switch(&f.gate,f.now,true,"test",&f.runner,&mut f.state,None).is_err());
 assert!(f.runner.commands().is_empty());

    }

    #[test]
    fn parser_netsh_wlan_interfaces() {

 let t="    Name                   : Wi-Fi\r\n    State                  : connected\r\n    SSID                   : CafeHotspot\r\n    BSSID                  : DE:AD:BE:EF:01:02\r\n    Authentication         : Open\r\n    Cipher                 : None\r\n";
 let i=parse_netsh_wlan_interfaces(t).unwrap();
 assert_eq!((i.interface_name.as_str(),i.ssid.as_str(),i.bssid.as_str(),i.auth,i.cipher.as_str()),
 ("Wi-Fi","CafeHotspot","de:ad:be:ef:01:02",WifiAuth::Open,"None"));

    }

    #[test]
    fn parser_netsh_wlan_windows11_ap_bssid() {

 let i=parse_netsh_wlan_interfaces("Name : Wi-Fi\nSSID : HomeNet\nAP BSSID : 10:20:30:40:50:60\nAuthentication : WPA2-Personal\n").unwrap();
 assert_eq!(i.bssid,"10:20:30:40:50:60");assert_eq!(i.auth,WifiAuth::Wpa2);

    }

    #[test]
    fn parser_netsh_wlan_disconnected() {

 assert!(parse_netsh_wlan_interfaces("Name : Wi-Fi\nState : disconnected\n").is_none());

    }

    #[test]
    fn parser_netsh_wlan_bss_list() {

 let b=parse_netsh_wlan_bss_list("SSID 1 : CafeHotspot\n Authentication : WPA2-Personal\n BSSID 1 : 11:22:33:44:55:66\nSSID 2 : CafeHotspot\n Authentication : Open\n BSSID 1 : aa:bb:cc:dd:ee:ff\n");
 assert_eq!(b,vec![
 BssEntry{ssid:"CafeHotspot".into(),bssid:"11:22:33:44:55:66".into(),auth:WifiAuth::Wpa2},
 BssEntry{ssid:"CafeHotspot".into(),bssid:"aa:bb:cc:dd:ee:ff".into(),auth:WifiAuth::Open}]);

    }

    #[test]
    fn parser_arp_windows() {

 let a=parse_arp_output("Interface: 192.168.10.42 --- 0x5\r\n Internet Address Physical Address Type\r\n 192.168.10.1 aa-bb-cc-11-22-33 dynamic\r\n 192.168.10.9 incomplete\r\n");
 assert_eq!(a,vec![ArpEntry{ip:"192.168.10.1".into(),mac:"aa:bb:cc:11:22:33".into()}]);

    }

    #[test]
    fn parser_arp_linux() {

 let a=parse_arp_output("? (192.168.10.1) at aa:bb:cc:11:22:33 [ether] on wlan0\n");
 assert_eq!(a,vec![ArpEntry{ip:"192.168.10.1".into(),mac:"aa:bb:cc:11:22:33".into()}]);

    }
}
