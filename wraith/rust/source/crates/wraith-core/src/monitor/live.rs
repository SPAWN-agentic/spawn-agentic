//! Read-only host process and connection polling.
use super::{BaselineFinding, ConnectionEntry, ProcessEntry};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// V3.1 dashboard refresh interval.
pub const MONITOR_INTERVAL_SECS: u64 = 5;
const MAX_ROWS: usize = 8192;
const MAX_BASELINE: usize = 8192;

pub trait RowReuse {
    fn reuse(&mut self);
}
impl RowReuse for ProcessEntry {
    fn reuse(&mut self) {
        self.pid = 0;
        self.name.clear();
        self.parent_pid = None;
        self.image_path = None;
    }
}
impl RowReuse for ConnectionEntry {
    fn reuse(&mut self) {
        self.proto.clear();
        self.local.clear();
        self.remote.clear();
        self.state.clear();
        self.local_ip.clear();
        self.remote_ip.clear();
        self.local_port = 0;
        self.remote_port = 0;
        self.pid = 0;
        self.process_name.clear();
        self.flag.clear();
    }
}

/// Overwrites existing rows in place, retaining their string capacity.
pub struct Rows<'a, T: Default + RowReuse> {
    pub vec: &'a mut Vec<T>,
    len: usize,
}
impl<'a, T: Default + RowReuse> Rows<'a, T> {
    pub fn new(vec: &'a mut Vec<T>) -> Self {
        Self { vec, len: 0 }
    }
    pub fn next(&mut self) -> &mut T {
        if self.len == self.vec.len() {
            self.vec.push(T::default());
        }
        let i = self.len;
        self.len += 1;
        self.vec[i].reuse();
        &mut self.vec[i]
    }
    pub fn len(&self) -> usize {
        self.len
    }
}
impl<T: Default + RowReuse> Drop for Rows<'_, T> {
    fn drop(&mut self) {
        // The caller has finished; entries beyond len are stale.
        self.vec.truncate(self.len);
        self.len = self.len.min(self.vec.len());
    }
}

fn assign(dst: &mut String, src: &str) {
    dst.clear();
    dst.push_str(src);
}

#[cfg(windows)]
fn wide(dst: &mut String, src: &[u16]) {
    dst.clear();
    let end = src.iter().position(|&c| c == 0).unwrap_or(src.len());
    for c in char::decode_utf16(src[..end].iter().copied()) {
        dst.push(c.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
}

fn parse_csv_fields(line: &str) -> Option<[String; 2]> {
    // Only the first two fields are needed: image name and PID.
    let mut fields = [String::new(), String::new()];
    let mut chars = line.trim_start_matches('\u{feff}').trim().chars().peekable();
    for (idx, field) in fields.iter_mut().enumerate() {
        if chars.peek() == Some(&'"') {
            chars.next();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        field.push('"');
                    } else {
                        closed = true;
                        break;
                    }
                } else {
                    field.push(c);
                }
            }
            if !closed {
                return None;
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c == ',' {
                    break;
                }
                field.push(chars.next().unwrap());
            }
        }
        if idx == 0 && chars.next() != Some(',') {
            return None;
        }
    }
    Some(fields)
}

/// Parse tasklist /fo csv /nh. tasklist does not report parent PIDs or image paths.
pub fn parse_tasklist_csv_into(text: &str, out: &mut Vec<ProcessEntry>) {
    let mut rows = Rows::new(out);
    for line in text.lines() {
        if rows.len() >= MAX_ROWS {
            break;
        }
        let Some([image, pid]) = parse_csv_fields(line) else { continue };
        let Ok(pid) = pid.trim().parse::<u32>() else { continue };
        if image.trim().is_empty() {
            continue;
        }
        let p = rows.next();
        p.pid = pid;
        assign(&mut p.name, image.trim());
    }
}

pub fn parse_tasklist_csv(text: &str) -> Vec<ProcessEntry> {
    let mut out = Vec::new();
    parse_tasklist_csv_into(text, &mut out);
    out
}

fn endpoint(text: &str) -> Option<(&str, u16)> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        rest.rsplit_once("]:")?
    } else {
        text.rsplit_once(':')?
    };
    let host = host.split('%').next().unwrap_or(host);
    let host = if host == "*" { "0.0.0.0" } else { host };
    host.parse::<IpAddr>().ok()?;
    let port = if port == "*" { 0 } else { port.parse::<u16>().ok()? };
    Some((host, port))
}

fn write_endpoint(dst: &mut String, host: &str, port: u16) {
    dst.clear();
    if host.contains(':') {
        let _ = write!(dst, "[{}]:{}", host, port);
    } else {
        let _ = write!(dst, "{}:{}", host, port);
    }
}

impl ConnectionEntry {
    fn set_local(&mut self, ip: &str, port: u16) {
        assign(&mut self.local_ip, ip);
        self.local_port = port;
        write_endpoint(&mut self.local, ip, port);
    }
    fn set_remote(&mut self, ip: &str, port: u16) {
        assign(&mut self.remote_ip, ip);
        self.remote_port = port;
        write_endpoint(&mut self.remote, ip, port);
    }
    pub fn is_listener(&self) -> bool {
        self.state == "LISTENING" || self.proto.starts_with("UDP")
    }
}

pub fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTENING",
        3 => "SYN_SENT",
        4 => "SYN_RECEIVED",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT_1",
        7 => "FIN_WAIT_2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn update_connection(
    c: &mut ConnectionEntry,
    proto: &str,
    local: (&str, u16),
    remote: Option<(&str, u16)>,
    state: &str,
    pid: u32,
) {
    assign(&mut c.proto, proto);
    c.set_local(local.0, local.1);
    if let Some((ip, port)) = remote {
        c.set_remote(ip, port);
    }
    assign(&mut c.state, state);
    c.pid = pid;
}

/// Parse Windows netstat -ano. Like V3.1, keeps TCP listeners, established TCP, and UDP.
pub fn parse_netstat_into(text: &str, out: &mut Vec<ConnectionEntry>) {
    let mut rows = Rows::new(out);
    for line in text.lines() {
        if rows.len() >= MAX_ROWS {
            break;
        }
        let mut it = line.split_whitespace();
        let Some(proto) = it.next() else { continue };
        let udp = proto.eq_ignore_ascii_case("UDP");
        if !udp && !proto.eq_ignore_ascii_case("TCP") {
            continue;
        }
        let (Some(local), Some(remote)) = (it.next(), it.next()) else { continue };
        let Some(l) = endpoint(local) else { continue };
        if udp {
            let Some(pid) = it.next().and_then(|p| p.parse::<u32>().ok()) else { continue };
            let p = if l.0.contains(':') { "UDP6" } else { "UDP" };
            update_connection(rows.next(), p, l, None, "LISTENING", pid);
        } else {
            let (Some(state), Some(pid)) = (it.next(), it.next()) else { continue };
            let Ok(pid) = pid.parse::<u32>() else { continue };
            let Some(r) = endpoint(remote) else { continue };
            let p = if l.0.contains(':') { "TCP6" } else { "TCP" };
            if state.eq_ignore_ascii_case("LISTENING") || state.eq_ignore_ascii_case("LISTEN") {
                update_connection(rows.next(), p, l, None, "LISTENING", pid);
            } else if state.eq_ignore_ascii_case("ESTABLISHED") {
                update_connection(rows.next(), p, l, Some(r), "ESTABLISHED", pid);
            }
        }
    }
}

pub fn parse_netstat(text: &str) -> Vec<ConnectionEntry> {
    let mut out = Vec::new();
    parse_netstat_into(text, &mut out);
    out
}

/// Platform-independent representation of an IP Helper owner-PID row.
pub enum NativeRow {
    Tcp4 { state: u32, local_addr: u32, local_port: u32, remote_addr: u32, remote_port: u32, pid: u32 },
    Tcp6 { state: u32, local_addr: [u8; 16], local_port: u32, remote_addr: [u8; 16], remote_port: u32, pid: u32 },
    Udp4 { local_addr: u32, local_port: u32, pid: u32 },
    Udp6 { local_addr: [u8; 16], local_port: u32, pid: u32 },
}

fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

struct AddrText {
    data: [u8; 48],
    len: usize,
}
impl std::fmt::Write for AddrText {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let end = self.len + s.len();
        if end > self.data.len() {
            return Err(std::fmt::Error);
        }
        self.data[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}
impl AddrText {
    fn new(ip: IpAddr) -> Self {
        let mut a = Self { data: [0; 48], len: 0 };
        let _ = write!(a, "{}", ip);
        a
    }
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.data[..self.len]).unwrap_or("")
    }
}

pub fn map_native_row(row: NativeRow, c: &mut ConnectionEntry) {
    let v4 = |a: u32| IpAddr::V4(Ipv4Addr::from(a.to_ne_bytes()));
    let v6 = |a: [u8; 16]| IpAddr::V6(Ipv6Addr::from(a));
    let (proto, local, lp, remote, state, pid) = match row {
        NativeRow::Tcp4 { state, local_addr, local_port, remote_addr, remote_port, pid } => (
            "TCP", v4(local_addr), local_port,
            Some((v4(remote_addr), remote_port)), tcp_state_name(state), pid,
        ),
        NativeRow::Tcp6 { state, local_addr, local_port, remote_addr, remote_port, pid } => (
            "TCP6", v6(local_addr), local_port,
            Some((v6(remote_addr), remote_port)), tcp_state_name(state), pid,
        ),
        NativeRow::Udp4 { local_addr, local_port, pid } => {
            ("UDP", v4(local_addr), local_port, None, "LISTENING", pid)
        }
        NativeRow::Udp6 { local_addr, local_port, pid } => {
            ("UDP6", v6(local_addr), local_port, None, "LISTENING", pid)
        }
    };
    let l = AddrText::new(local);
    // Match V3.1 collectors: retain listeners and established connections only.
    let remote_text = remote
        .filter(|_| state != "LISTENING")
        .map(|(ip, p)| (AddrText::new(ip), p));
    let r = remote_text.as_ref().map(|(a, p)| (a.as_str(), port(*p)));
    update_connection(c, proto, (l.as_str(), port(lp)), r, state, pid);
}

pub fn map_processes(connections: &mut [ConnectionEntry], processes: &[ProcessEntry], index: &mut BTreeMap<u32, usize>) {
    index.clear();
    for (i, p) in processes.iter().enumerate() {
        index.insert(p.pid, i);
    }
    for c in connections {
        c.process_name.clear();
        if let Some(&i) = index.get(&c.pid) {
            c.process_name.push_str(&processes[i].name);
        }
    }
}

/// V3.1 ignores loopback and link-local addresses, as well as unparseable ones.
pub fn is_ignored_ip(ip: &str) -> bool {
    let text = ip.split('%').next().unwrap_or("").trim();
    if text.is_empty() || text == "*" {
        return false;
    }
    match text.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => a.is_loopback() || a.is_link_local(),
        Ok(IpAddr::V6(a)) => a.is_loopback() || (a.segments()[0] & 0xffc0) == 0xfe80,
        Err(_) => true,
    }
}

#[derive(Debug, Clone, Default)]
pub struct NetworkBaseline {
    ready: bool,
    listeners: BTreeSet<String>,
    processes: BTreeSet<String>,
    key: String,
}

fn process_key(dst: &mut String, c: &ConnectionEntry) {
    dst.clear();
    if c.process_name.is_empty() {
        let _ = write!(dst, "pid:{}", c.pid);
    } else {
        for ch in c.process_name.chars() {
            dst.extend(ch.to_lowercase());
        }
    }
}

impl NetworkBaseline {
    pub fn is_ready(&self) -> bool {
        self.ready
    }

    /// First successful cycle stores the baseline. Later cycles flag deviations.
    /// New items are remembered after being flagged once, as in V3.1 connections.py.
    /// Flags remain on the live row for the user to see: returning flags are derived
    /// from the initial baseline plus previously unacknowledged flags below.
    pub fn evaluate(&mut self, connections: &mut [ConnectionEntry]) -> Vec<BaselineFinding> {
        let mut findings = Vec::new();
        self.evaluate_into(connections, &mut findings);
        findings
    }

    pub fn evaluate_into(&mut self, connections: &mut [ConnectionEntry], findings: &mut Vec<BaselineFinding>) {
        findings.clear();
        // Listeners establish process names too; process them first so a connection
        // from the same program in the same cycle is consistent regardless of order.
        for pass in 0..2 {
            for c in connections.iter_mut() {
                let listener = c.is_listener();
                if (pass == 0) != listener {
                    continue;
                }
                if pass == 0 || !listener {
                    c.flag.clear();
                }
                if is_ignored_ip(&c.local_ip) || is_ignored_ip(&c.remote_ip) {
                    continue;
                }
                if !listener && (c.state != "ESTABLISHED" || c.remote_ip.is_empty() || c.remote_port == 0) {
                    continue;
                }
                process_key(&mut self.key, c);
                let unknown_process = !self.processes.contains(&self.key);
                if self.processes.len() < MAX_BASELINE && unknown_process {
                    self.processes.insert(self.key.clone());
                }
                if listener {
                    if c.local_port == 0 {
                        continue;
                    }
                    let _ = write!(self.key, "|{}|{}|{}", c.proto, c.local_ip, c.local_port);
                    // Keep the original spelling of the local endpoint irrelevant: use parsed form.
                    if !self.listeners.contains(&self.key) {
                        if self.listeners.len() < MAX_BASELINE {
                            self.listeners.insert(self.key.clone());
                        }
                        if self.ready {
                            assign(&mut c.flag, "new-listener");
                            findings.push(BaselineFinding {
                                kind: "new-listener".into(),
                                severity: "high".into(),
                                subject: format!("{} {}", c.proto, c.local),
                                detail: format!(
                                    "new listener {} (pid {})",
                                    display_process(c),
                                    c.pid
                                ),
                            });
                        }
                    }
                } else if self.ready && (unknown_process || c.process_name.is_empty()) {
                    // Unattributed connections are always of interest.
                    assign(&mut c.flag, "unknown-process");
                    if unknown_process {
                        findings.push(BaselineFinding {
                            kind: "unknown-process".into(),
                            severity: "medium".into(),
                            subject: display_process(c),
                            detail: format!("established connection from a process not seen before (pid {})", c.pid),
                        });
                    }
                }
            }
        }
        self.ready = true;
    }
}

pub fn display_process(c: &ConnectionEntry) -> String {
    if c.process_name.is_empty() {
        format!("pid:{}", c.pid)
    } else {
        c.process_name.clone()
    }
}

/// Compare two saved snapshots against a fixed baseline (used by CLI baseline diff).
pub fn diff_network(baseline: &[ConnectionEntry], current: &[ConnectionEntry]) -> Vec<BaselineFinding> {
    if baseline.is_empty() {
        return Vec::new();
    }
    let mut b = NetworkBaseline::default();
    let mut base = baseline.to_vec();
    b.evaluate(&mut base);
    let mut cur = current.to_vec();
    b.evaluate(&mut cur)
}

/// Reusable polling state. Buffers are replaced in place on every tick.
#[derive(Default)]
pub struct LiveMonitor {
    pub processes: Vec<ProcessEntry>,
    pub connections: Vec<ConnectionEntry>,
    pub findings: Vec<BaselineFinding>,
    pub error: Option<String>,
    baseline: NetworkBaseline,
    pending_processes: Vec<ProcessEntry>,
    pending_connections: Vec<ConnectionEntry>,
    index: BTreeMap<u32, usize>,
    /// Flags retained across polls until the connection disappears, so a one-time
    /// finding stays visible to the user.
    visible_flags: BTreeMap<String, String>,
    #[cfg(windows)]
    win: windows_impl::WindowsCollector,
}

fn flag_identity(c: &ConnectionEntry) -> String {
    format!("{}|{}|{}|{}|{}", c.proto, c.local, c.remote, c.pid, c.process_name)
}

impl LiveMonitor {
    pub fn apply_sample(&mut self) {
        map_processes(&mut self.pending_connections, &self.pending_processes, &mut self.index);
        self.baseline.evaluate_into(&mut self.pending_connections, &mut self.findings);

        // Avoid retaining flags for connections that have closed.
        let mut next = BTreeMap::new();
        for c in &mut self.pending_connections {
            if !c.flag.is_empty() {
                next.insert(flag_identity(c), c.flag.clone());
            } else if !self.visible_flags.is_empty() {
                let id = flag_identity(c);
                if let Some(f) = self.visible_flags.get(&id) {
                    c.flag.push_str(f);
                    next.insert(id, f.clone());
                }
            }
        }
        self.visible_flags = next;
        self.pending_processes.sort_by_key(|p| p.pid);
        std::mem::swap(&mut self.processes, &mut self.pending_processes);
        std::mem::swap(&mut self.connections, &mut self.pending_connections);
    }

    /// Feed externally collected data (used by deterministic tests).
    pub fn ingest(&mut self, processes: Vec<ProcessEntry>, connections: Vec<ConnectionEntry>) {
        self.pending_processes = processes;
        self.pending_connections = connections;
        self.apply_sample();
    }

    pub fn poll(&mut self) {
        #[cfg(windows)]
        let (p, c) = (
            self.win.processes(&mut self.pending_processes),
            self.win.connections(&mut self.pending_connections),
        );
        #[cfg(target_os = "linux")]
        let (p, c) = (
            linux::processes(&mut self.pending_processes),
            linux::connections(&mut self.pending_connections),
        );
        #[cfg(not(any(windows, target_os = "linux")))]
        let (p, c): (std::result::Result<(), String>, std::result::Result<(), String>) = {
            self.pending_processes.clear();
            self.pending_connections.clear();
            (Ok(()), Ok(()))
        };
        self.finish_poll(p, c);
    }

    fn finish_poll(&mut self, p: std::result::Result<(), String>, c: std::result::Result<(), String>) {
        if let Err(first) = &p {
            if let Err(second) = &c {
                self.error = Some(format!("processes: {}; connections: {}", first, second));
                return;
            }
        }
        let mut missing = Vec::new();
        if let Err(e) = p {
            self.pending_processes.clone_from(&self.processes);
            missing.push(format!("processes unavailable ({})", e));
        }
        if let Err(e) = c {
            self.pending_connections.clone_from(&self.connections);
            missing.push(format!("connections unavailable ({})", e));
        }
        self.error = if missing.is_empty() { None } else { Some(missing.join("; ")) };
        self.apply_sample();
    }

    /// Describe missing details without treating limited visibility as a fatal error.
    pub fn availability_note(&self) -> Option<String> {
        let paths = self.processes.iter()
            .filter(|p| p.pid != 0 && p.pid != 4 && p.image_path.as_deref().unwrap_or("").is_empty())
            .count();
        let owners = self.connections.iter()
            .filter(|c| c.process_name.is_empty())
            .count();
        let mut parts = Vec::new();
        if let Some(e) = &self.error {
            parts.push(format!("Partial monitor data; previous data kept for unavailable lists: {}", e));
        }
        if paths > 0 {
            parts.push(format!("{} process path(s) unavailable", paths));
        }
        if owners > 0 {
            parts.push(format!("{} connection owner(s) unavailable", owners));
        }
        if parts.is_empty() { None } else { Some(parts.join("; ")) }
    }
}

pub(super) fn collect_processes_once() -> Vec<ProcessEntry> {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    let _ = linux::processes(&mut out);
    #[cfg(windows)]
    let _ = windows_impl::WindowsCollector::default().processes(&mut out);
    out
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::collections::HashMap;
    use std::fs;

    pub fn processes(out: &mut Vec<ProcessEntry>) -> std::result::Result<(), String> {
        let entries = fs::read_dir("/proc").map_err(|e| e.to_string())?;
        let mut rows = Rows::new(out);
        for ent in entries.flatten() {
            if rows.len() >= MAX_ROWS {
                break;
            }
            let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else { continue };
            let Ok(comm) = fs::read_to_string(ent.path().join("comm")) else { continue };
            let p = rows.next();
            p.pid = pid;
            assign(&mut p.name, comm.trim());
            if let Ok(stat) = fs::read_to_string(ent.path().join("stat")) {
                p.parent_pid = stat
                    .rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().nth(1))
                    .and_then(|s| s.parse().ok());
            }
            p.image_path = fs::read_link(ent.path().join("exe"))
                .ok()
                .map(|p| p.to_string_lossy().into_owned());
        }
        Ok(())
    }

    fn endpoint6(s: &str, v6: bool) -> Option<(IpAddr, u16)> {
        let (a, p) = s.split_once(':')?;
        let port = u16::from_str_radix(p, 16).ok()?;
        if !v6 {
            let n = u32::from_str_radix(a, 16).ok()?;
            Some((IpAddr::V4(Ipv4Addr::from(n.to_le_bytes())), port))
        } else {
            if a.len() != 32 {
                return None;
            }
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                let n = u32::from_str_radix(a.get(i * 8..i * 8 + 8)?, 16).ok()?;
                bytes[i * 4..i * 4 + 4].copy_from_slice(&n.to_le_bytes());
            }
            Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
        }
    }

    pub fn connections(out: &mut Vec<ConnectionEntry>) -> std::result::Result<(), String> {
        let mut owners: HashMap<u64, u32> = HashMap::new();
        if let Ok(dir) = fs::read_dir("/proc") {
            for ent in dir.flatten() {
                let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else { continue };
                if let Ok(fds) = fs::read_dir(ent.path().join("fd")) {
                    for fd in fds.flatten() {
                        if let Ok(link) = fs::read_link(fd.path()) {
                            let s = link.to_string_lossy();
                            if let Some(n) = s.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) {
                                if let Ok(inode) = n.parse() {
                                    owners.insert(inode, pid);
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut rows = Rows::new(out);
        let mut any = false;
        for (file, proto, v6, udp) in [
            ("/proc/net/tcp", "TCP", false, false),
            ("/proc/net/tcp6", "TCP6", true, false),
            ("/proc/net/udp", "UDP", false, true),
            ("/proc/net/udp6", "UDP6", true, true),
        ] {
            let Ok(text) = fs::read_to_string(file) else { continue };
            any = true;
            for line in text.lines().skip(1) {
                if rows.len() >= MAX_ROWS {
                    break;
                }
                let mut f = line.split_whitespace().skip(1);
                let (Some(l), Some(r), Some(st)) = (f.next(), f.next(), f.next()) else { continue };
                let inode = f.nth(5).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                let (Some((lip, lp)), Some((rip, rp))) = (endpoint6(l, v6), endpoint6(r, v6)) else { continue };
                let state = if udp || st == "0A" {
                    "LISTENING"
                } else if st == "01" {
                    "ESTABLISHED"
                } else {
                    continue;
                };
                let l = AddrText::new(lip);
                let r = AddrText::new(rip);
                let remote = if state == "LISTENING" { None } else { Some((r.as_str(), rp)) };
                update_connection(rows.next(), proto, (l.as_str(), lp), remote, state, owners.get(&inode).copied().unwrap_or(0));
            }
        }
        if any { Ok(()) } else { Err("could not read local connection tables".into()) }
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Threading::*;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[derive(Default)]
    pub struct WindowsCollector {
        table: Vec<u64>,
        path: Vec<u16>,
    }

    fn run(program: &str, args: &[&str]) -> std::result::Result<String, String> {
        // Use absolute System32 paths to avoid executing a same-named file from the working directory.
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let path = std::path::PathBuf::from(root).join("System32").join(program);
        let out = std::process::Command::new(path)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("{} failed: {}", program, e))?;
        if !out.status.success() {
            return Err(format!("{} exited with {}", program, out.status));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    impl WindowsCollector {
        fn image_path(&mut self, pid: u32) -> Option<String> {
            if pid == 0 || pid == 4 {
                return None;
            }
            unsafe {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if h.is_null() {
                    return None; // Access denied or process exited.
                }
                if self.path.is_empty() {
                    self.path.resize(1024, 0);
                }
                let mut result = None;
                loop {
                    let mut len = self.path.len() as u32;
                    if QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, self.path.as_mut_ptr(), &mut len) != 0 {
                        let mut s = String::new();
                        wide(&mut s, &self.path[..(len as usize).min(self.path.len())]);
                        result = Some(s);
                        break;
                    }
                    if GetLastError() == ERROR_INSUFFICIENT_BUFFER && self.path.len() < 32768 {
                        let n = (self.path.len() * 2).min(32768);
                        self.path.resize(n, 0);
                        continue;
                    }
                    break;
                }
                CloseHandle(h);
                result
            }
        }

        fn native_processes(&mut self, out: &mut Vec<ProcessEntry>) -> std::result::Result<(), String> {
            unsafe {
                let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if h == INVALID_HANDLE_VALUE || h.is_null() {
                    return Err(format!("CreateToolhelp32Snapshot failed ({})", GetLastError()));
                }
                let mut e: PROCESSENTRY32W = zeroed();
                e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
                let mut rows = Rows::new(out);
                let mut ok = Process32FirstW(h, &mut e);
                while ok != 0 && rows.len() < MAX_ROWS {
                    let image = self.image_path(e.th32ProcessID);
                    let p = rows.next();
                    p.pid = e.th32ProcessID;
                    p.parent_pid = Some(e.th32ParentProcessID);
                    wide(&mut p.name, &e.szExeFile);
                    p.image_path = image;
                    ok = Process32NextW(h, &mut e);
                }
                let last = GetLastError();
                let count = rows.len();
                drop(rows);
                CloseHandle(h);
                if count == 0 || (ok == 0 && last != ERROR_NO_MORE_FILES) {
                    return Err(format!("ToolHelp process enumeration failed ({})", last));
                }
                Ok(())
            }
        }

        pub fn processes(&mut self, out: &mut Vec<ProcessEntry>) -> std::result::Result<(), String> {
            match self.native_processes(out) {
                Ok(()) => Ok(()),
                Err(native) => {
                    let text = run("tasklist.exe", &["/fo", "csv", "/nh"])
                        .map_err(|e| format!("{}; fallback: {}", native, e))?;
                    parse_tasklist_csv_into(&text, out);
                    if out.is_empty() {
                        return Err(format!("{}; fallback returned no processes", native));
                    }
                    for p in out.iter_mut() {
                        p.image_path = self.image_path(p.pid);
                    }
                    Ok(())
                }
            }
        }

        fn read_table(&mut self, tcp: bool, family: u16) -> std::result::Result<usize, String> {
            unsafe {
                let mut size = (self.table.len() * 8) as u32;
                for _ in 0..5 {
                    let ptr = if self.table.is_empty() {
                        std::ptr::null_mut()
                    } else {
                        size = (self.table.len() * 8) as u32;
                        self.table.as_mut_ptr() as *mut c_void
                    };
                    let code = if tcp {
                        GetExtendedTcpTable(ptr, &mut size, 0, family as u32, TCP_TABLE_OWNER_PID_ALL, 0)
                    } else {
                        GetExtendedUdpTable(ptr, &mut size, 0, family as u32, UDP_TABLE_OWNER_PID, 0)
                    };
                    if code == NO_ERROR {
                        return Ok((size as usize).min(self.table.len() * 8));
                    }
                    if code == ERROR_INSUFFICIENT_BUFFER {
                        if size > 16 * 1024 * 1024 {
                            return Err("connection table exceeds size limit".into());
                        }
                        let words = (size as usize + 7) / 8;
                        if words > self.table.len() {
                            self.table.resize(words.max(1), 0);
                        }
                        continue;
                    }
                    return Err(format!("IP Helper connection table failed ({})", code));
                }
            }
            Err("connection table changed repeatedly while reading".into())
        }

        fn append_table<T: Copy>(
            &mut self,
            rows: &mut Rows<'_, ConnectionEntry>,
            tcp: bool,
            family: u16,
            convert: fn(T) -> NativeRow,
        ) -> std::result::Result<(), String> {
            let bytes = self.read_table(tcp, family)?;
            if bytes == 0 {
                return Ok(());
            }
            if bytes < 4 {
                return Err("truncated connection table".into());
            }
            let base = self.table.as_ptr() as *const u8;
            unsafe {
                let count = std::ptr::read_unaligned(base as *const u32) as usize;
                let offset = 4usize;
                let available = (bytes - offset) / size_of::<T>();
                if count > available {
                    return Err("truncated connection table".into());
                }
                for i in 0..count {
                    if rows.len() >= MAX_ROWS {
                        break;
                    }
                    let raw = std::ptr::read_unaligned(base.add(offset + i * size_of::<T>()) as *const T);
                    let c = rows.next();
                    map_native_row(convert(raw), c);
                    // The Rows writer doesn't support dropping the latest row; filter below.
                }
            }
            Ok(())
        }

        fn native_connections(&mut self, out: &mut Vec<ConnectionEntry>) -> std::result::Result<(), String> {
            // All four tables start with a DWORD count followed immediately by DWORD-aligned rows.
            let mut rows = Rows::new(out);
            self.append_table::<MIB_TCPROW_OWNER_PID>(&mut rows, true, AF_INET, |r| NativeRow::Tcp4 {
                state: r.dwState, local_addr: r.dwLocalAddr, local_port: r.dwLocalPort,
                remote_addr: r.dwRemoteAddr, remote_port: r.dwRemotePort, pid: r.dwOwningPid,
            })?;
            self.append_table::<MIB_TCP6ROW_OWNER_PID>(&mut rows, true, AF_INET6, |r| NativeRow::Tcp6 {
                state: r.dwState, local_addr: r.ucLocalAddr, local_port: r.dwLocalPort,
                remote_addr: r.ucRemoteAddr, remote_port: r.dwRemotePort, pid: r.dwOwningPid,
            })?;
            self.append_table::<MIB_UDPROW_OWNER_PID>(&mut rows, false, AF_INET, |r| NativeRow::Udp4 {
                local_addr: r.dwLocalAddr, local_port: r.dwLocalPort, pid: r.dwOwningPid,
            })?;
            self.append_table::<MIB_UDP6ROW_OWNER_PID>(&mut rows, false, AF_INET6, |r| NativeRow::Udp6 {
                local_addr: r.ucLocalAddr, local_port: r.dwLocalPort, pid: r.dwOwningPid,
            })?;
            drop(rows);
            out.retain(|c| c.is_listener() || c.state == "ESTABLISHED");
            Ok(())
        }

        pub fn connections(&mut self, out: &mut Vec<ConnectionEntry>) -> std::result::Result<(), String> {
            match self.native_connections(out) {
                Ok(()) => Ok(()),
                Err(native) => {
                    let text = run("netstat.exe", &["-ano"])
                        .map_err(|e| format!("{}; fallback: {}", native, e))?;
                    parse_netstat_into(&text, out);
                    Ok(())
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "live_tests.rs"]
mod tests;
