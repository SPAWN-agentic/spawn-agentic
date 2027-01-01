//! Outbound exfil watch: new remote destinations, per-process IO volume spikes
//! (GetProcessIoCounters on Windows; avoids GetPerTcpConnectionEStats elevation issues),
//! low-jitter beaconing detection, and armed IPv4 SetTcpEntry kill-connection + WRAITH block rule.
use crate::audit::AuditLog;
use crate::error::{Result, WraithError};
use crate::firewall::{build_block_ip_args, build_delete_rule_args, CommandRunner, Direction};
use crate::gate::{GateMode, GateState};
use crate::monitor::{is_ignored_ip, ConnectionEntry};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExfilConfig {
    pub min_beacon_samples: usize,
    pub max_beacon_cv: f64,
    pub min_beacon_interval_secs: f64,
    pub spike_multiplier: f64,
    pub min_spike_delta_bytes: u64,
}

impl Default for ExfilConfig {
    fn default() -> Self {
        Self {
            min_beacon_samples: 5,
            max_beacon_cv: 0.15,
            min_beacon_interval_secs: 2.0,
            spike_multiplier: 5.0,
            min_spike_delta_bytes: 1_048_576,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExfilAlertKind {
    NewDestination,
    VolumeSpike,
    Beaconing,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExfilAlert {
    pub kind: ExfilAlertKind,
    pub process_name: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIoSample {
    pub pid: u32,
    pub process_name: String,
    pub write_bytes: u64,
}

#[derive(Debug, Default)]
pub struct ExfilWatcher {
    pub config: ExfilConfig,
    baseline_ready: bool,
    known_dests: BTreeMap<String, BTreeSet<String>>,
    last_io: BTreeMap<u32, u64>,
    avg_delta: BTreeMap<String, (f64, u64)>,
    beacon_times: BTreeMap<(String, String, u16), Vec<f64>>,
}

impl ExfilWatcher {
    pub fn with_config(config: ExfilConfig) -> Self {
        Self {
            config,
            ..Default::default()
        }
    }

    pub fn observe_connections(&mut self, conns: &[ConnectionEntry], ts_secs: f64) -> Vec<ExfilAlert> {
        let mut alerts = Vec::new();
        for c in conns {
            if c.state != "ESTABLISHED" || c.remote_ip.is_empty() || is_ignored_ip(&c.remote_ip) {
                continue;
            }
            let proc_key = if c.process_name.is_empty() {
                format!("pid:{}", c.pid)
            } else {
                c.process_name.to_ascii_lowercase()
            };

            let set = self.known_dests.entry(proc_key.clone()).or_default();
            let is_new = set.insert(c.remote_ip.clone());
            if self.baseline_ready && is_new {
                alerts.push(ExfilAlert {
                    kind: ExfilAlertKind::NewDestination,
                    process_name: proc_key.clone(),
                    remote_ip: c.remote_ip.clone(),
                    remote_port: c.remote_port,
                    detail: format!("new outbound destination {}:{} for {}", c.remote_ip, c.remote_port, proc_key),
                });
            }

            let times = self
                .beacon_times
                .entry((proc_key.clone(), c.remote_ip.clone(), c.remote_port))
                .or_default();
            if times.last().map(|&last| ts_secs > last).unwrap_or(true) {
                times.push(ts_secs);
                if times.len() > 32 {
                    times.remove(0);
                }
            }
            if let Some((mean, cv)) = detect_beaconing(
                times,
                self.config.min_beacon_samples,
                self.config.min_beacon_interval_secs,
                self.config.max_beacon_cv,
            ) {
                alerts.push(ExfilAlert {
                    kind: ExfilAlertKind::Beaconing,
                    process_name: proc_key,
                    remote_ip: c.remote_ip.clone(),
                    remote_port: c.remote_port,
                    detail: format!(
                        "regular beaconing to {}:{} (interval={:.1}s, cv={:.3})",
                        c.remote_ip, c.remote_port, mean, cv
                    ),
                });
            }
        }
        self.baseline_ready = true;
        alerts
    }

    pub fn observe_io(&mut self, samples: &[ProcessIoSample]) -> Vec<ExfilAlert> {
        let mut alerts = Vec::new();
        for s in samples {
            let prev = self.last_io.insert(s.pid, s.write_bytes);
            let Some(prev_bytes) = prev else { continue };
            let delta = s.write_bytes.saturating_sub(prev_bytes);
            let key = s.process_name.to_ascii_lowercase();
            let entry = self.avg_delta.entry(key.clone()).or_insert((0.0, 0));
            if entry.1 >= 2 {
                let threshold = (entry.0 * self.config.spike_multiplier)
                    .max(self.config.min_spike_delta_bytes as f64);
                if (delta as f64) >= threshold {
                    alerts.push(ExfilAlert {
                        kind: ExfilAlertKind::VolumeSpike,
                        process_name: key.clone(),
                        remote_ip: String::new(),
                        remote_port: 0,
                        detail: format!(
                            "write volume spike for {}: {} bytes (baseline avg {:.0} bytes)",
                            s.process_name, delta, entry.0
                        ),
                    });
                }
            }
            let n = entry.1 + 1;
            entry.0 = (entry.0 * entry.1 as f64 + delta as f64) / n as f64;
            entry.1 = n;
        }
        alerts
    }
}

pub fn detect_beaconing(
    timestamps: &[f64],
    min_samples: usize,
    min_interval_secs: f64,
    max_cv: f64,
) -> Option<(f64, f64)> {
    if timestamps.len() < min_samples || min_samples < 3 {
        return None;
    }
    let mut intervals = Vec::with_capacity(timestamps.len() - 1);
    for w in timestamps.windows(2) {
        let dt = w[1] - w[0];
        if dt <= 0.0 {
            return None;
        }
        intervals.push(dt);
    }
    let mean = intervals.iter().sum::<f64>() / intervals.len() as f64;
    if mean < min_interval_secs {
        return None;
    }
    let var = intervals.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / intervals.len() as f64;
    let cv = var.sqrt() / mean;
    if cv < max_cv {
        Some((mean, cv))
    } else {
        None
    }
}

#[cfg(windows)]
pub fn collect_process_io_samples(pids: &[(u32, String)]) -> Vec<ProcessIoSample> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetProcessIoCounters, OpenProcess, IO_COUNTERS, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let mut out = Vec::new();
    for (pid, name) in pids {
        if *pid == 0 || *pid == 4 {
            continue;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, *pid);
            if h.is_null() {
                continue;
            }
            let mut counters: IO_COUNTERS = std::mem::zeroed();
            if GetProcessIoCounters(h, &mut counters) != 0 {
                out.push(ProcessIoSample {
                    pid: *pid,
                    process_name: name.clone(),
                    write_bytes: counters.WriteTransferCount,
                });
            }
            CloseHandle(h);
        }
    }
    out
}

#[cfg(not(windows))]
pub fn collect_process_io_samples(_pids: &[(u32, String)]) -> Vec<ProcessIoSample> {
    Vec::new()
}

pub trait TcpKiller: Send + Sync {
    fn terminate_ipv4(
        &self,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> Result<()>;
}

#[derive(Default)]
pub struct MockTcpKiller {
    pub killed: Mutex<Vec<(Ipv4Addr, u16, Ipv4Addr, u16)>>,
}

impl MockTcpKiller {
    pub fn killed(&self) -> Vec<(Ipv4Addr, u16, Ipv4Addr, u16)> {
        self.killed.lock().unwrap().clone()
    }
}

impl TcpKiller for MockTcpKiller {
    fn terminate_ipv4(
        &self,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> Result<()> {
        self.killed
            .lock()
            .unwrap()
            .push((local_ip, local_port, remote_ip, remote_port));
        Ok(())
    }
}

pub struct WindowsTcpKiller;

impl TcpKiller for WindowsTcpKiller {
    fn terminate_ipv4(
        &self,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> Result<()> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::NO_ERROR;
            crate::gate::require_admin_with(&crate::gate::is_process_admin)?;
            use windows_sys::Win32::NetworkManagement::IpHelper::{
                SetTcpEntry, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCP_STATE_DELETE_TCB,
            };
            let row = MIB_TCPROW_LH {
                Anonymous: MIB_TCPROW_LH_0 {
                    State: MIB_TCP_STATE_DELETE_TCB,
                },
                dwLocalAddr: u32::from_ne_bytes(local_ip.octets()),
                dwLocalPort: (local_port.to_be()) as u32,
                dwRemoteAddr: u32::from_ne_bytes(remote_ip.octets()),
                dwRemotePort: (remote_port.to_be()) as u32,
            };
            let rc = unsafe { SetTcpEntry(&row) };
            if rc != NO_ERROR {
                return Err(WraithError::Refused(format!("SetTcpEntry failed ({})", rc)));
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = (local_ip, local_port, remote_ip, remote_port);
            Err(WraithError::Refused("SetTcpEntry is only available on Windows".into()))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillConnectionUndo {
    pub block_rule_name: String,
    pub remote_ip: String,
}

pub fn kill_connection_and_block(
    gate: &GateState,
    now: DateTime<Utc>,
    is_admin: bool,
    killer: &dyn TcpKiller,
    runner: &dyn CommandRunner,
    local_ip: &str,
    local_port: u16,
    remote_ip: &str,
    remote_port: u16,
    audit: Option<&AuditLog>,
) -> Result<KillConnectionUndo> {
    let eff = gate.require_defense_ready(now, is_admin)?;
    let lip: Ipv4Addr = local_ip.trim().parse().map_err(|_| {
        WraithError::Validation(format!("kill-connection supports IPv4 only (bad local '{}')", local_ip))
    })?;
    let rip: Ipv4Addr = remote_ip.trim().parse().map_err(|_| {
        WraithError::Validation(format!("kill-connection supports IPv4 only (bad remote '{}')", remote_ip))
    })?;

    let mut rand_b = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut rand_b);
    let rule_name = format!("WRAITH-KILLCONN-{}", hex::encode(rand_b));
    let block_args = build_block_ip_args(&rule_name, &rip.to_string(), Direction::Out)?;

    if eff == GateMode::Armed {
        killer.terminate_ipv4(lip, local_port, rip, remote_port)?;
        let out = runner.run("netsh", &block_args)?;
        if out.exit_code != 0 {
            return Err(WraithError::Refused(format!("netsh block failed: {}", out.stderr)));
        }
    }

    if let Some(log) = audit {
        let _ = log.append(
            "exfil",
            "kill_connection",
            if eff == GateMode::Armed { "armed_ok" } else { "dryrun_ok" },
            &format!("{}:{} -> {}:{} rule={}", lip, local_port, rip, remote_port, rule_name),
        );
    }
    Ok(KillConnectionUndo {
        block_rule_name: rule_name,
        remote_ip: rip.to_string(),
    })
}

pub fn rollback_kill_connection(
    runner: &dyn CommandRunner,
    undo: &KillConnectionUndo,
    audit: Option<&AuditLog>,
) -> Result<()> {
    let args = build_delete_rule_args(&undo.block_rule_name)?;
    let _ = runner.run("netsh", &args)?;
    if let Some(log) = audit {
        let _ = log.append("exfil", "rollback_kill_connection", "ok", &undo.block_rule_name);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::MockRunner;
    use crate::gate::ARM_CONFIRM_PHRASE;

    fn est(proc_name: &str, remote_ip: &str, port: u16) -> ConnectionEntry {
        ConnectionEntry {
            proto: "TCP".into(),
            local: "192.168.1.5:50000".into(),
            remote: format!("{}:{}", remote_ip, port),
            state: "ESTABLISHED".into(),
            local_ip: "192.168.1.5".into(),
            local_port: 50000,
            remote_ip: remote_ip.into(),
            remote_port: port,
            pid: 42,
            process_name: proc_name.into(),
            flag: String::new(),
        }
    }

    #[test]
    fn exfil_flags_new_remote_destination_after_baseline() {
        let mut w = ExfilWatcher::default();
        assert!(w.observe_connections(&[est("app.exe", "198.51.100.1", 443)], 10.0).is_empty());
        let alerts = w.observe_connections(&[est("app.exe", "203.0.113.9", 443)], 20.0);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, ExfilAlertKind::NewDestination);
    }

    #[test]
    fn exfil_ignores_already_known_destination() {
        let mut w = ExfilWatcher::default();
        w.observe_connections(&[est("app.exe", "198.51.100.1", 443)], 10.0);
        assert!(w.observe_connections(&[est("app.exe", "198.51.100.1", 443)], 20.0).is_empty());
    }

    #[test]
    fn exfil_flags_regular_low_jitter_beaconing() {
        let times = [10.0, 20.1, 30.0, 40.2, 50.1];
        let res = detect_beaconing(&times, 5, 2.0, 0.15);
        assert!(res.is_some());
        let (mean, cv) = res.unwrap();
        assert!((mean - 10.025).abs() < 0.2);
        assert!(cv < 0.05);
    }

    #[test]
    fn exfil_ignores_jittery_human_traffic() {
        let times = [10.0, 13.0, 45.0, 47.0, 120.0];
        assert!(detect_beaconing(&times, 5, 2.0, 0.15).is_none());
    }

    #[test]
    fn exfil_flags_io_volume_spike() {
        let mut w = ExfilWatcher::default();
        let s = |bytes| vec![ProcessIoSample { pid: 10, process_name: "app.exe".into(), write_bytes: bytes }];
        assert!(w.observe_io(&s(1000)).is_empty());
        assert!(w.observe_io(&s(2000)).is_empty());
        assert!(w.observe_io(&s(3000)).is_empty());
        let alerts = w.observe_io(&s(3000 + 2_000_000));
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, ExfilAlertKind::VolumeSpike);
    }

    #[test]
    fn exfil_ignores_steady_io_volume() {
        let mut w = ExfilWatcher::default();
        let s = |bytes| vec![ProcessIoSample { pid: 10, process_name: "app.exe".into(), write_bytes: bytes }];
        w.observe_io(&s(1000));
        w.observe_io(&s(2000));
        w.observe_io(&s(3000));
        assert!(w.observe_io(&s(4000)).is_empty());
    }

    #[test]
    fn exfil_kill_connection_terminates_ipv4_adds_block_rule_and_rolls_back() {
        let now = Utc::now();
        let mut gate = GateState::default();
        gate.arm(now, 600, ARM_CONFIRM_PHRASE, true, "test").unwrap();
        let killer = MockTcpKiller::default();
        let runner = MockRunner::new();

        let undo = kill_connection_and_block(
            &gate, now, true, &killer, &runner,
            "192.168.1.5", 50000, "203.0.113.9", 443, None,
        ).unwrap();
        assert_eq!(killer.killed().len(), 1);
        assert!(undo.block_rule_name.starts_with("WRAITH-KILLCONN-"));
        assert!(runner.commands()[0].iter().any(|a| a == "remoteip=203.0.113.9"));

        rollback_kill_connection(&runner, &undo, None).unwrap();
        assert!(runner.commands()[1].iter().any(|a| a == "delete"));
        assert!(runner.commands()[1].iter().any(|a| a == &format!("name={}", undo.block_rule_name)));
    }

    #[test]
    fn exfil_kill_connection_rejects_ipv6_as_documented() {
        let now = Utc::now();
        let mut gate = GateState::default();
        gate.arm(now, 600, ARM_CONFIRM_PHRASE, true, "test").unwrap();
        let killer = MockTcpKiller::default();
        let runner = MockRunner::new();
        assert!(kill_connection_and_block(
            &gate, now, true, &killer, &runner,
            "2001:db8::1", 50000, "2001:db8::2", 443, None,
        ).is_err());
    }
}
