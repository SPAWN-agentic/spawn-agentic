//! Webcam and microphone sentinel via Windows CapabilityAccessManager ConsentStore.
//! Read-only detection by default; armed blocking sets per-app Value=Deny and records prior value for exact restore.
use crate::audit::AuditLog;
use crate::error::{Result, WraithError};
use crate::gate::{GateMode, GateState};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaDevice {
    Webcam,
    Microphone,
}

impl MediaDevice {
    pub fn store_name(&self) -> &'static str {
        match self {
            MediaDevice::Webcam => "webcam",
            MediaDevice::Microphone => "microphone",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegistryHive {
    Hkcu,
    Hklm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentEntry {
    pub hive: RegistryHive,
    pub device: MediaDevice,
    pub subkey: String,
    pub is_non_packaged: bool,
    pub app_name: String,
    pub app_path: String,
    pub value: Option<String>,
    pub last_used_start: u64,
    pub last_used_stop: u64,
}

impl ConsentEntry {
    /// Non-zero LastUsedTimeStart with LastUsedTimeStop == 0 indicates active device use right now.
    pub fn is_in_use(&self) -> bool {
        self.last_used_start > 0 && self.last_used_stop == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaAlert {
    pub device: MediaDevice,
    pub app_name: String,
    pub app_path: String,
    pub subkey: String,
    pub hive: RegistryHive,
    pub is_non_packaged: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaBlockUndo {
    pub hive: RegistryHive,
    pub device: MediaDevice,
    pub subkey: String,
    pub is_non_packaged: bool,
    pub prior_value: Option<String>,
}

/// Decode a Windows ConsentStore NonPackaged subkey name (e.g. "C:#Program Files#App#app.exe")
/// into (app_name, app_path).
pub fn decode_non_packaged_key(subkey: &str) -> (String, String) {
    let decoded = subkey.replace('#', "\\");
    let name = decoded
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&decoded)
        .to_string();
    (name, decoded)
}

/// Pure snapshot evaluator: returns an alert for every entry actively using camera or microphone.
pub fn evaluate_consent_snapshot(entries: &[ConsentEntry]) -> Vec<MediaAlert> {
    let mut alerts = Vec::new();
    for e in entries {
        if e.is_in_use() {
            alerts.push(MediaAlert {
                device: e.device,
                app_name: e.app_name.clone(),
                app_path: e.app_path.clone(),
                subkey: e.subkey.clone(),
                hive: e.hive,
                is_non_packaged: e.is_non_packaged,
                detail: format!(
                    "{} active: {} ({})",
                    e.device.store_name(),
                    e.app_name,
                    e.app_path
                ),
            });
        }
    }
    alerts
}

/// Pluggable backend for reading/updating ConsentStore values (Windows Registry or Mock).
pub trait ConsentStoreBackend: Send + Sync {
    fn snapshot(&self) -> Vec<ConsentEntry>;
    fn read_value(&self, hive: RegistryHive, device: MediaDevice, is_non_packaged: bool, subkey: &str) -> Option<String>;
    fn write_value(
        &self,
        hive: RegistryHive,
        device: MediaDevice,
        is_non_packaged: bool,
        subkey: &str,
        value: &str,
    ) -> Result<()>;
}

#[derive(Default)]
pub struct MockConsentBackend {
    pub entries: Mutex<Vec<ConsentEntry>>,
    pub values: Mutex<BTreeMap<(RegistryHive, MediaDevice, bool, String), String>>,
    pub writes: Mutex<Vec<(String, String)>>,
}

impl MockConsentBackend {
    pub fn with_entries(entries: Vec<ConsentEntry>) -> Self {
        let mut map = BTreeMap::new();
        for e in &entries {
            if let Some(ref v) = e.value {
                map.insert((e.hive, e.device, e.is_non_packaged, e.subkey.clone()), v.clone());
            }
        }
        Self {
            entries: Mutex::new(entries),
            values: Mutex::new(map),
            writes: Mutex::new(Vec::new()),
        }
    }

    pub fn recorded_writes(&self) -> Vec<(String, String)> {
        self.writes.lock().unwrap().clone()
    }
}

impl ConsentStoreBackend for MockConsentBackend {
    fn snapshot(&self) -> Vec<ConsentEntry> {
        self.entries.lock().unwrap().clone()
    }

    fn read_value(&self, hive: RegistryHive, device: MediaDevice, is_non_packaged: bool, subkey: &str) -> Option<String> {
        self.values
            .lock()
            .unwrap()
            .get(&(hive, device, is_non_packaged, subkey.to_string()))
            .cloned()
    }

    fn write_value(
        &self,
        hive: RegistryHive,
        device: MediaDevice,
        is_non_packaged: bool,
        subkey: &str,
        value: &str,
    ) -> Result<()> {
        self.values
            .lock()
            .unwrap()
            .insert((hive, device, is_non_packaged, subkey.to_string()), value.to_string());
        self.writes
            .lock()
            .unwrap()
            .push((subkey.to_string(), value.to_string()));
        Ok(())
    }
}

static CONSENT_UNAVAILABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// True when the most recent privacy-data scan could not read part of the registry.
pub fn consent_data_unavailable() -> bool {
    CONSENT_UNAVAILABLE.load(std::sync::atomic::Ordering::Relaxed)
}

/// Real Windows ConsentStore backend using Win32 Registry APIs (degrades gracefully on missing keys/access denied).
pub struct WindowsConsentBackend;

#[cfg(windows)]
mod win_reg {
    use super::*;
    use std::ptr;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::*;

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn hkey_of(hive: RegistryHive) -> HKEY {
        match hive {
            RegistryHive::Hkcu => HKEY_CURRENT_USER,
            RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
        }
    }

    fn base_path(device: MediaDevice, is_non_packaged: bool) -> String {
        if is_non_packaged {
            format!(
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\{}\\NonPackaged",
                device.store_name()
            )
        } else {
            format!(
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\{}",
                device.store_name()
            )
        }
    }

    fn read_qword(key: HKEY, name: &str) -> u64 {
        let w = to_wide(name);
        let mut val: u64 = 0;
        let mut sz = std::mem::size_of::<u64>() as u32;
        let mut kind: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                key,
                w.as_ptr(),
                ptr::null(),
                &mut kind,
                &mut val as *mut u64 as *mut u8,
                &mut sz,
            )
        };
        if rc == ERROR_SUCCESS && kind == REG_QWORD {
            val
        } else {
            0
        }
    }

    fn read_sz(key: HKEY, name: &str) -> Option<String> {
        let w = to_wide(name);
        let mut buf = vec![0u16; 256];
        let mut sz = (buf.len() * 2) as u32;
        let mut kind: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                key,
                w.as_ptr(),
                ptr::null(),
                &mut kind,
                buf.as_mut_ptr() as *mut u8,
                &mut sz,
            )
        };
        if rc == ERROR_SUCCESS && kind == REG_SZ {
            let units = (sz as usize / 2).min(buf.len());
            let end = buf[..units].iter().position(|&c| c == 0).unwrap_or(units);
            Some(String::from_utf16_lossy(&buf[..end]))
        } else {
            None
        }
    }

    pub fn scan_all() -> Vec<ConsentEntry> {
        crate::sentinel::CONSENT_UNAVAILABLE.store(false, std::sync::atomic::Ordering::Relaxed);
        let mut out = Vec::new();
        for hive in [RegistryHive::Hkcu, RegistryHive::Hklm] {
            for device in [MediaDevice::Webcam, MediaDevice::Microphone] {
                for non_pkg in [false, true] {
                    scan_branch(hive, device, non_pkg, &mut out);
                }
            }
        }
        out
    }

    fn scan_branch(hive: RegistryHive, device: MediaDevice, non_pkg: bool, out: &mut Vec<ConsentEntry>) {
        let path = to_wide(&base_path(device, non_pkg));
        let mut root: HKEY = ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(hkey_of(hive), path.as_ptr(), 0, KEY_READ, &mut root) };
        if rc != ERROR_SUCCESS {
            if rc != 2 && rc != 3 {
                crate::sentinel::CONSENT_UNAVAILABLE.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            return;
        }
        let mut idx: u32 = 0;
        let mut name_buf = vec![0u16; 512];
        loop {
            let mut len = name_buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    root,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut len,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if rc != ERROR_SUCCESS {
                break;
            }
            idx += 1;
            let subkey = String::from_utf16_lossy(&name_buf[..len as usize]);
            if !non_pkg && subkey.eq_ignore_ascii_case("NonPackaged") {
                continue;
            }
            let sub_w = to_wide(&subkey);
            let mut child: HKEY = ptr::null_mut();
            let child_rc = unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut child) };
            if child_rc != ERROR_SUCCESS && child_rc != 2 && child_rc != 3 {
                crate::sentinel::CONSENT_UNAVAILABLE.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            if child_rc == ERROR_SUCCESS {
                let start = read_qword(child, "LastUsedTimeStart");
                let stop = read_qword(child, "LastUsedTimeStop");
                let value = read_sz(child, "Value");
                unsafe { RegCloseKey(child) };
                let (app_name, app_path) = if non_pkg {
                    decode_non_packaged_key(&subkey)
                } else {
                    (subkey.clone(), subkey.clone())
                };
                out.push(ConsentEntry {
                    hive,
                    device,
                    subkey,
                    is_non_packaged: non_pkg,
                    app_name,
                    app_path,
                    value,
                    last_used_start: start,
                    last_used_stop: stop,
                });
            }
        }
        unsafe { RegCloseKey(root) };
    }

    pub fn read_one(hive: RegistryHive, device: MediaDevice, non_pkg: bool, subkey: &str) -> Option<String> {
        let full = to_wide(&format!("{}\\{}", base_path(device, non_pkg), subkey));
        let mut h: HKEY = ptr::null_mut();
        if unsafe { RegOpenKeyExW(hkey_of(hive), full.as_ptr(), 0, KEY_READ, &mut h) } != ERROR_SUCCESS {
            return None;
        }
        let v = read_sz(h, "Value");
        unsafe { RegCloseKey(h) };
        v
    }

    pub fn write_one(hive: RegistryHive, device: MediaDevice, non_pkg: bool, subkey: &str, value: &str) -> Result<()> {
        crate::gate::require_admin_with(&crate::gate::is_process_admin)?;
        let full = to_wide(&format!("{}\\{}", base_path(device, non_pkg), subkey));
        let mut h: HKEY = ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(hkey_of(hive), full.as_ptr(), 0, KEY_SET_VALUE, &mut h) };
        if rc != ERROR_SUCCESS {
            return Err(WraithError::Refused(format!("RegOpenKeyExW failed ({})", rc)));
        }
        let val_name = to_wide("Value");
        let val_data = to_wide(value);
        let rc = unsafe {
            RegSetValueExW(
                h,
                val_name.as_ptr(),
                0,
                REG_SZ,
                val_data.as_ptr() as *const u8,
                (val_data.len() * 2) as u32,
            )
        };
        unsafe { RegCloseKey(h) };
        if rc != ERROR_SUCCESS {
            return Err(WraithError::Refused(format!("RegSetValueExW failed ({})", rc)));
        }
        Ok(())
    }
}

impl ConsentStoreBackend for WindowsConsentBackend {
    fn snapshot(&self) -> Vec<ConsentEntry> {
        #[cfg(windows)]
        {
            win_reg::scan_all()
        }
        #[cfg(not(windows))]
        {
            Vec::new()
        }
    }

    fn read_value(&self, hive: RegistryHive, device: MediaDevice, is_non_packaged: bool, subkey: &str) -> Option<String> {
        #[cfg(windows)]
        {
            win_reg::read_one(hive, device, is_non_packaged, subkey)
        }
        #[cfg(not(windows))]
        {
            let _ = (hive, device, is_non_packaged, subkey);
            None
        }
    }

    fn write_value(
        &self,
        hive: RegistryHive,
        device: MediaDevice,
        is_non_packaged: bool,
        subkey: &str,
        value: &str,
    ) -> Result<()> {
        #[cfg(windows)]
        {
            win_reg::write_one(hive, device, is_non_packaged, subkey, value)
        }
        #[cfg(not(windows))]
        {
            let _ = (hive, device, is_non_packaged, subkey, value);
            Err(WraithError::Refused("Windows ConsentStore is only writable on Windows".into()))
        }
    }
}

/// Armed, reversible per-app camera/mic block: sets ConsentStore Value="Deny" and records prior value.
/// Does NOT disable devices globally or touch drivers.
pub fn block_media_app(
    gate: &GateState,
    now: DateTime<Utc>,
    is_admin: bool,
    backend: &dyn ConsentStoreBackend,
    entry: &ConsentEntry,
    audit: Option<&AuditLog>,
) -> Result<MediaBlockUndo> {
    let eff = gate.require_defense_ready(now, is_admin)?;
    let prior = backend
        .read_value(entry.hive, entry.device, entry.is_non_packaged, &entry.subkey)
        .or_else(|| entry.value.clone());
    if eff == GateMode::Armed {
        backend.write_value(entry.hive, entry.device, entry.is_non_packaged, &entry.subkey, "Deny")?;
    }
    if let Some(log) = audit {
        let _ = log.append(
            "sentinel",
            "block_media_app",
            if eff == GateMode::Armed { "armed_ok" } else { "dryrun_ok" },
            &format!("device={} app={} prior={:?}", entry.device.store_name(), entry.app_name, prior),
        );
    }
    Ok(MediaBlockUndo {
        hive: entry.hive,
        device: entry.device,
        subkey: entry.subkey.clone(),
        is_non_packaged: entry.is_non_packaged,
        prior_value: prior,
    })
}

/// Exact restore of a blocked app's ConsentStore Value.
pub fn restore_media_app(
    backend: &dyn ConsentStoreBackend,
    undo: &MediaBlockUndo,
    audit: Option<&AuditLog>,
) -> Result<()> {
    let target = undo.prior_value.as_deref().unwrap_or("Allow");
    backend.write_value(undo.hive, undo.device, undo.is_non_packaged, &undo.subkey, target)?;
    if let Some(log) = audit {
        let _ = log.append(
            "sentinel",
            "restore_media_app",
            "ok",
            &format!("device={} subkey={} restored={}", undo.device.store_name(), undo.subkey, target),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::ARM_CONFIRM_PHRASE;

    fn sample_entry(start: u64, stop: u64) -> ConsentEntry {
        let sub = "C:#Program Files#SpyApp#spy.exe";
        let (name, path) = decode_non_packaged_key(sub);
        ConsentEntry {
            hive: RegistryHive::Hkcu,
            device: MediaDevice::Webcam,
            subkey: sub.into(),
            is_non_packaged: true,
            app_name: name,
            app_path: path,
            value: Some("Allow".into()),
            last_used_start: start,
            last_used_stop: stop,
        }
    }

    #[test]
    fn sentinel_decodes_non_packaged_path() {
        let (name, path) = decode_non_packaged_key("C:#Program Files#Cam#cam.exe");
        assert_eq!(name, "cam.exe");
        assert_eq!(path, "C:\\Program Files\\Cam\\cam.exe");
    }

    #[test]
    fn sentinel_flags_active_camera_in_use() {
        let alerts = evaluate_consent_snapshot(&[sample_entry(133500000000000000, 0)]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].device, MediaDevice::Webcam);
        assert_eq!(alerts[0].app_name, "spy.exe");
    }

    #[test]
    fn sentinel_ignores_idle_device_with_stop_time() {
        let alerts = evaluate_consent_snapshot(&[sample_entry(133500000000000000, 133500000001000000)]);
        assert!(alerts.is_empty());
    }

    #[test]
    fn sentinel_handles_missing_or_empty_keys_gracefully() {
        assert!(evaluate_consent_snapshot(&[]).is_empty());
    }

    #[test]
    fn sentinel_block_refused_when_disarmed() {
        let entry = sample_entry(100, 0);
        let backend = MockConsentBackend::with_entries(vec![entry.clone()]);
        assert!(block_media_app(&GateState::default(), Utc::now(), true, &backend, &entry, None).is_err());
        assert!(backend.recorded_writes().is_empty());
    }

    #[test]
    fn sentinel_armed_block_sets_deny_and_restores_exact_prior_value() {
        let now = Utc::now();
        let mut gate = GateState::default();
        gate.arm(now, 600, ARM_CONFIRM_PHRASE, true, "test").unwrap();
        let entry = sample_entry(100, 0);
        let backend = MockConsentBackend::with_entries(vec![entry.clone()]);

        let undo = block_media_app(&gate, now, true, &backend, &entry, None).unwrap();
        assert_eq!(undo.prior_value.as_deref(), Some("Allow"));
        assert_eq!(
            backend.read_value(entry.hive, entry.device, true, &entry.subkey).as_deref(),
            Some("Deny")
        );

        restore_media_app(&backend, &undo, None).unwrap();
        assert_eq!(
            backend.read_value(entry.hive, entry.device, true, &entry.subkey).as_deref(),
            Some("Allow")
        );
    }

    #[test]
    fn sentinel_dryrun_logs_without_modifying_consent_store() {
        let now = Utc::now();
        let mut gate = GateState::default();
        gate.set_dryrun(now, "test");
        let entry = sample_entry(100, 0);
        let backend = MockConsentBackend::with_entries(vec![entry.clone()]);

        let _undo = block_media_app(&gate, now, false, &backend, &entry, None).unwrap();
        assert!(backend.recorded_writes().is_empty());
        assert_eq!(
            backend.read_value(entry.hive, entry.device, true, &entry.subkey).as_deref(),
            Some("Allow")
        );
    }
}
