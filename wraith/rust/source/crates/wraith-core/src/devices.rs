//! Read-only new USB device & network adapter guard.
//! Windows USB: pnputil /enum-devices /connected parser; Windows adapters: GetAdaptersAddresses.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UsbDevice {
    pub instance_id: String,
    pub description: String,
    pub class: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NetworkAdapter {
    pub name: String,
    pub friendly_name: String,
    pub description: String,
    pub mac: String,
    pub if_type: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceAlert {
    NewUsb(UsbDevice),
    NewAdapter(NetworkAdapter),
}

/// Parse Windows pnputil /enum-devices /connected output for connected USB devices.
pub fn parse_pnputil_connected(text: &str) -> Vec<UsbDevice> {
    let mut out = Vec::new();
    let mut id = String::new();
    let mut desc = String::new();
    let mut class = String::new();
    let mut status = String::new();

    let flush = |out: &mut Vec<UsbDevice>, id: &mut String, desc: &mut String, class: &mut String, status: &mut String| {
        if !id.is_empty() && (id.to_ascii_uppercase().starts_with("USB\\") || id.to_ascii_uppercase().starts_with("USBSTOR\\") || class.eq_ignore_ascii_case("USB")) {
            out.push(UsbDevice {
                instance_id: std::mem::take(id),
                description: std::mem::take(desc),
                class: std::mem::take(class),
                status: std::mem::take(status),
            });
        } else {
            id.clear();
            desc.clear();
            class.clear();
            status.clear();
        }
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(&mut out, &mut id, &mut desc, &mut class, &mut status);
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "instance id" => {
                    if !id.is_empty() {
                        flush(&mut out, &mut id, &mut desc, &mut class, &mut status);
                    }
                    id = val.to_string();
                }
                "device description" => desc = val.to_string(),
                "class name" => class = val.to_string(),
                "status" => status = val.to_string(),
                _ => {}
            }
        }
    }
    flush(&mut out, &mut id, &mut desc, &mut class, &mut status);
    out
}

/// Pure-logic baseline diff for USB devices and network adapters.
#[derive(Debug, Default)]
pub struct DeviceGuard {
    baseline_ready: bool,
    known_usb: BTreeSet<String>,
    known_adapters: BTreeSet<String>,
}

impl DeviceGuard {
    pub fn evaluate(&mut self, usbs: &[UsbDevice], adapters: &[NetworkAdapter]) -> Vec<DeviceAlert> {
        let mut alerts = Vec::new();
        for u in usbs {
            if self.known_usb.insert(u.instance_id.clone()) && self.baseline_ready {
                alerts.push(DeviceAlert::NewUsb(u.clone()));
            }
        }
        for a in adapters {
            let key = format!("{}|{}", a.name, a.mac);
            if self.known_adapters.insert(key) && self.baseline_ready {
                alerts.push(DeviceAlert::NewAdapter(a.clone()));
            }
        }
        self.baseline_ready = true;
        alerts
    }
}

pub fn collect_usb_devices() -> Vec<UsbDevice> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let pnp = std::path::PathBuf::from(root).join("System32").join("pnputil.exe");
        if let Ok(out) = std::process::Command::new(pnp)
            .args(["/enum-devices", "/connected"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            if out.status.success() {
                return parse_pnputil_connected(&String::from_utf8_lossy(&out.stdout));
            }
        }
        Vec::new()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

pub fn collect_network_adapters() -> Vec<NetworkAdapter> {
    #[cfg(windows)]
    {
        use std::ptr;
        use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetAdaptersAddresses, GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

        let mut size: u32 = 16384;
        let mut buf: Vec<u8> = vec![0u8; size as usize];
        let mut rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW && size <= 4 * 1024 * 1024 {
            buf.resize(size as usize, 0);
            rc = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    GAA_FLAG_INCLUDE_PREFIX,
                    ptr::null(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut size,
                )
            };
        }
        if rc != ERROR_SUCCESS {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            unsafe {
                let a = &*cur;
                let name = if a.AdapterName.is_null() {
                    String::new()
                } else {
                    std::ffi::CStr::from_ptr(a.AdapterName as *const i8)
                        .to_string_lossy()
                        .into_owned()
                };
                let friendly = pwstr_to_string(a.FriendlyName);
                let desc = pwstr_to_string(a.Description);
                let mac_len = (a.PhysicalAddressLength as usize).min(a.PhysicalAddress.len());
                let mac = a.PhysicalAddress[..mac_len]
                    .iter()
                    .map(|b| format!("{:02x}", b))
                    .collect::<Vec<_>>()
                    .join(":");
                out.push(NetworkAdapter {
                    name,
                    friendly_name: friendly,
                    description: desc,
                    mac,
                    if_type: a.IfType,
                });
                cur = a.Next;
            }
        }
        out
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[cfg(windows)]
unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 && len < 512 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PNPUTIL: &str = "\
Microsoft PnP Utility

Instance ID:                USB\\VID_1234&PID_5678\\0001
Device Description:         USB Mass Storage Device
Class Name:                 USB
Status:                     Started

Instance ID:                PCI\\VEN_8086&DEV_1234\\0
Device Description:         Host Bridge
Class Name:                 System
Status:                     Started
";

    #[test]
    fn devices_parses_pnputil_connected_usb_only() {
        let usbs = parse_pnputil_connected(SAMPLE_PNPUTIL);
        assert_eq!(usbs.len(), 1);
        assert_eq!(usbs[0].instance_id, "USB\\VID_1234&PID_5678\\0001");
        assert_eq!(usbs[0].description, "USB Mass Storage Device");
    }

    #[test]
    fn devices_guard_flags_new_usb_after_baseline() {
        let mut g = DeviceGuard::default();
        let u1 = parse_pnputil_connected(SAMPLE_PNPUTIL);
        assert!(g.evaluate(&u1, &[]).is_empty());

        let mut u2 = u1.clone();
        u2.push(UsbDevice {
            instance_id: "USB\\VID_DEAD&PID_BEEF\\9".into(),
            description: "Unknown HID Keyboard".into(),
            class: "USB".into(),
            status: "Started".into(),
        });
        let alerts = g.evaluate(&u2, &[]);
        assert_eq!(alerts.len(), 1);
        assert!(matches!(alerts[0], DeviceAlert::NewUsb(_)));
    }

    #[test]
    fn devices_guard_ignores_unchanged_usb_and_adapters() {
        let mut g = DeviceGuard::default();
        let u1 = parse_pnputil_connected(SAMPLE_PNPUTIL);
        let a1 = vec![NetworkAdapter {
            name: "{GUID-1}".into(),
            friendly_name: "Wi-Fi".into(),
            description: "Intel Wireless".into(),
            mac: "aa:bb:cc:11:22:33".into(),
            if_type: 71,
        }];
        g.evaluate(&u1, &a1);
        assert!(g.evaluate(&u1, &a1).is_empty());
    }

    #[test]
    fn devices_guard_flags_new_network_adapter() {
        let mut g = DeviceGuard::default();
        let a1 = vec![NetworkAdapter {
            name: "{GUID-1}".into(),
            friendly_name: "Wi-Fi".into(),
            description: "Intel Wireless".into(),
            mac: "aa:bb:cc:11:22:33".into(),
            if_type: 71,
        }];
        g.evaluate(&[], &a1);

        let mut a2 = a1.clone();
        a2.push(NetworkAdapter {
            name: "{GUID-2}".into(),
            friendly_name: "USB Ethernet".into(),
            description: "Rogue RNDIS Adapter".into(),
            mac: "de:ad:be:ef:00:01".into(),
            if_type: 6,
        });
        let alerts = g.evaluate(&[], &a2);
        assert_eq!(alerts.len(), 1);
        assert!(matches!(alerts[0], DeviceAlert::NewAdapter(_)));
    }
}
