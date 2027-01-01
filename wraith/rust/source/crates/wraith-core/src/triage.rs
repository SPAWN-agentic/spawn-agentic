use crate::error::{Result, WraithError};
use crate::redact::redact;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

/// Hard read cap matching V3.1 triage.py (50 MiB).
pub const MAX_TRIAGE_BYTES: u64 = 50 * 1024 * 1024;
const MAX_URLS: usize = 25;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeInfo {
    pub is_pe: bool,
    pub is_pe32_plus: bool,
    pub has_authenticode_table: bool,
    pub cert_table_size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub detected_magic: String,
    pub extension: String,
    pub magic_mismatch: bool,
    pub pe_info: Option<PeInfo>,
    pub urls: Vec<String>,
    pub suspicious_indicators: Vec<String>,
    pub verdict: String,
}

fn url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}").unwrap())
}

fn detect_magic(data: &[u8]) -> &'static str {
    if data.starts_with(b"MZ") {
        "pe_executable"
    } else if data.starts_with(b"\x7fELF") {
        "elf_executable"
    } else if data.starts_with(b"%PDF-") {
        "pdf"
    } else if data.starts_with(b"PK\x03\x04") {
        "zip_archive"
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "jpeg"
    } else if data.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        "ole_office"
    } else {
        "unknown_or_text"
    }
}

fn check_magic_mismatch(magic: &str, ext: &str) -> bool {
    match magic {
        "pe_executable" => !matches!(ext, "exe" | "dll" | "sys" | "scr" | "ocx" | "cpl" | "efi"),
        "elf_executable" => !matches!(ext, "" | "so" | "bin" | "elf" | "out"),
        "pdf" => ext != "pdf",
        "png" => ext != "png",
        "jpeg" => !matches!(ext, "jpg" | "jpeg"),
        _ => false,
    }
}

/// Pure-Rust PE header + Optional Header DataDirectory[4] (Certificate Table) parser.
fn parse_pe_info(data: &[u8]) -> Option<PeInfo> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(data[0x3C..0x40].try_into().ok()?) as usize;
    if e_lfanew + 24 > data.len() || &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Some(PeInfo {
            is_pe: false,
            is_pe32_plus: false,
            has_authenticode_table: false,
            cert_table_size: 0,
        });
    }
    let opt_off = e_lfanew + 24;
    if opt_off + 2 > data.len() {
        return Some(PeInfo {
            is_pe: true,
            is_pe32_plus: false,
            has_authenticode_table: false,
            cert_table_size: 0,
        });
    }
    let opt_magic = u16::from_le_bytes(data[opt_off..opt_off + 2].try_into().ok()?);
    let (is_pe32_plus, dd_off) = match opt_magic {
        0x10B => (false, opt_off + 96),
        0x20B => (true, opt_off + 112),
        _ => {
            return Some(PeInfo {
                is_pe: true,
                is_pe32_plus: false,
                has_authenticode_table: false,
                cert_table_size: 0,
            });
        }
    };
    let cert_off = dd_off + 4 * 8;
    if cert_off + 8 > data.len() {
        return Some(PeInfo {
            is_pe: true,
            is_pe32_plus,
            has_authenticode_table: false,
            cert_table_size: 0,
        });
    }
    let cert_va = u32::from_le_bytes(data[cert_off..cert_off + 4].try_into().ok()?);
    let cert_sz = u32::from_le_bytes(data[cert_off + 4..cert_off + 8].try_into().ok()?);
    Some(PeInfo {
        is_pe: true,
        is_pe32_plus,
        has_authenticode_table: cert_va > 0 && cert_sz > 0,
        cert_table_size: cert_sz,
    })
}

fn scan_suspicious_strings(data: &[u8]) -> Vec<String> {
    let sample_len = data.len().min(2 * 1024 * 1024);
    let lower = String::from_utf8_lossy(&data[..sample_len]).to_ascii_lowercase();
    let needles = [
        ("powershell -enc", "encoded_powershell"),
        ("invoke-expression", "powershell_iex"),
        ("downloadstring(", "powershell_downloadstring"),
        ("wscript.shell", "wscript_shell"),
        ("cmd.exe /c", "cmd_exec"),
        ("autoopen", "office_macro_autoopen"),
        ("document_open", "office_macro_doc_open"),
        ("certutil -urlcache", "certutil_download"),
        ("bitsadmin /transfer", "bitsadmin_download"),
        ("frombase64string", "base64_decode_script"),
    ];
    let mut hits = Vec::new();
    for (needle, label) in needles {
        if lower.contains(needle) {
            hits.push(label.to_string());
        }
    }
    hits
}

/// Strictly offline, strictly read-only file triage.
pub fn triage_file(path: &Path, allowed_root: Option<&Path>) -> Result<TriageReport> {
    if path.to_string_lossy().contains('\0') {
        return Err(WraithError::Validation("null byte in path".into()));
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(WraithError::Refused("refusing symlink target".into()));
    }
    if !meta.is_file() {
        return Err(WraithError::Refused("target is not a regular file".into()));
    }
    let canonical = fs::canonicalize(path)?;
    if let Some(root) = allowed_root {
        let root_canon = fs::canonicalize(root)?;
        if !canonical.starts_with(&root_canon) {
            return Err(WraithError::Refused("path escapes allowed root".into()));
        }
    }
    let size = meta.len();
    if size > MAX_TRIAGE_BYTES {
        return Err(WraithError::Refused(format!(
            "file exceeds 50 MiB triage cap ({} bytes)",
            size
        )));
    }
    let data = fs::read(&canonical)?;
    let sha256 = hex::encode(Sha256::digest(&data));
    let magic = detect_magic(&data).to_string();
    let ext = canonical
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let magic_mismatch = check_magic_mismatch(&magic, &ext);
    let pe_info = parse_pe_info(&data);

    let text_sample = String::from_utf8_lossy(&data[..data.len().min(1024 * 1024)]);
    let mut urls = Vec::new();
    for m in url_regex().find_iter(&text_sample) {
        if urls.len() >= MAX_URLS {
            break;
        }
        let clean = redact(m.as_str());
        if !urls.contains(&clean) {
            urls.push(clean);
        }
    }

    let mut suspicious_indicators = scan_suspicious_strings(&data);
    if magic_mismatch {
        suspicious_indicators.push(format!("magic_mismatch:{}!=.{}", magic, ext));
    }
    if let Some(ref pe) = pe_info {
        if pe.is_pe && !pe.has_authenticode_table {
            suspicious_indicators.push("unsigned_pe".into());
        }
    }

    let verdict = if magic_mismatch || suspicious_indicators.len() >= 2 {
        "HIGH_RISK"
    } else if !suspicious_indicators.is_empty() {
        "CAUTION"
    } else {
        "CLEAN_STATIC"
    }
    .to_string();

    Ok(TriageReport {
        path: canonical.to_string_lossy().into_owned(),
        size_bytes: size,
        sha256,
        detected_magic: magic,
        extension: ext,
        magic_mismatch,
        pe_info,
        urls,
        suspicious_indicators,
        verdict,
    })
}

#[cfg(test)]
mod tests {
use super::*;


 struct Temp(std::path::PathBuf);
 impl Temp {
  fn new()->Self {let p=std::env::temp_dir().join(format!("wraith_triage_{}",rand::random::<u64>()));fs::create_dir_all(&p).unwrap();Self(p)}
  fn file(&self,n:&str,b:&[u8])->std::path::PathBuf{let p=self.0.join(n);fs::write(&p,b).unwrap();p}
 }
 impl Drop for Temp {fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
 fn fake_pe_bytes(with_cert:bool)->Vec<u8>{
  let mut buf=vec![0u8;512];
  buf[0..2].copy_from_slice(b"MZ");
  buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
  buf[0x80..0x84].copy_from_slice(b"PE\0\0");
  let opt=0x80+24;
  buf[opt..opt+2].copy_from_slice(&0x20Bu16.to_le_bytes());
  if with_cert {let c=opt+112+32;buf[c..c+4].copy_from_slice(&0x4000u32.to_le_bytes());buf[c+4..c+8].copy_from_slice(&0x1200u32.to_le_bytes());}
  buf
 }


    #[test]
    fn triage_detects_pe_masquerading_as_pdf() {

 let t=Temp::new();let p=t.file("invoice.pdf",&fake_pe_bytes(false));
 let r=triage_file(&p,Some(&t.0)).unwrap();
 assert!(r.magic_mismatch);assert_eq!(r.verdict,"HIGH_RISK");

    }

    #[test]
    fn triage_detects_pe_certificate_table() {

 let t=Temp::new();let p=t.file("signed.exe",&fake_pe_bytes(true));
 let r=triage_file(&p,Some(&t.0)).unwrap();let pe=r.pe_info.unwrap();
 assert!(pe.is_pe32_plus && pe.has_authenticode_table);assert_eq!(pe.cert_table_size,0x1200);

    }

    #[test]
    fn triage_flags_unsigned_pe() {

 let t=Temp::new();let p=t.file("unsigned.exe",&fake_pe_bytes(false));
 let r=triage_file(&p,Some(&t.0)).unwrap();
 assert!(r.suspicious_indicators.iter().any(|s|s=="unsigned_pe"));

    }

    #[test]
    fn triage_detects_encoded_powershell() {

 let t=Temp::new();let p=t.file("drop.ps1",b"powershell -enc AAA");
 let r=triage_file(&p,Some(&t.0)).unwrap();
 assert!(r.suspicious_indicators.iter().any(|s|s=="encoded_powershell"));

    }

    #[test]
    fn triage_redacts_embedded_url_secrets() {

 let t=Temp::new();let p=t.file("note.txt",b"https://bob:pass123@evil.test/x?token=abc999");
 let r=triage_file(&p,Some(&t.0)).unwrap();
 assert_eq!(r.urls.len(),1);assert!(!r.urls[0].contains("pass123"));assert!(!r.urls[0].contains("abc999"));

    }

    #[test]
    fn triage_reports_clean_text_and_sha256() {

 let t=Temp::new();let p=t.file("note.txt",b"abc");
 let r=triage_file(&p,Some(&t.0)).unwrap();
 assert_eq!(r.verdict,"CLEAN_STATIC");
 assert_eq!(r.sha256,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    }

    #[test]
    fn triage_refuses_path_outside_root() {

 let t=Temp::new();let o=Temp::new();let p=o.file("outside.txt",b"hello");
 assert!(matches!(triage_file(&p,Some(&t.0)),Err(WraithError::Refused(_))));

    }

    #[test]
    fn triage_refuses_directory() {

 let t=Temp::new();assert!(triage_file(&t.0,None).is_err());

    }

    #[test]
    fn triage_refuses_oversized_file() {

 let t=Temp::new();let p=t.0.join("large.bin");
 fs::File::create(&p).unwrap().set_len(MAX_TRIAGE_BYTES+1).unwrap();
 assert!(matches!(triage_file(&p,None),Err(WraithError::Refused(_))));

    }


 #[cfg(unix)]
 #[test]
 fn triage_refuses_symlink() {
  let t=Temp::new();let p=t.file("a.txt",b"a");let l=t.0.join("link.txt");
  std::os::unix::fs::symlink(p,&l).unwrap();
  assert!(matches!(triage_file(&l,None),Err(WraithError::Refused(_))));
 }

}
