use crate::error::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub mod live;
pub use live::*;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    #[serde(default)]
    pub parent_pid: Option<u32>,
    #[serde(default)]
    pub image_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionEntry {
    pub proto: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    #[serde(default)]
    pub local_ip: String,
    #[serde(default)]
    pub local_port: u16,
    #[serde(default)]
    pub remote_ip: String,
    #[serde(default)]
    pub remote_port: u16,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub flag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSnapshot {
    pub captured_utc: DateTime<Utc>,
    pub files: BTreeMap<String, FileEntry>,
    pub processes: Vec<ProcessEntry>,
    pub connections: Vec<ConnectionEntry>,
    pub startup_items: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaselineFinding {
    pub kind: String,
    pub severity: String,
    pub subject: String,
    pub detail: String,
}

pub fn hash_watched_files(paths: &[&Path]) -> BTreeMap<String, FileEntry> {
    let mut map = BTreeMap::new();
    for p in paths {
        if let Ok(meta) = fs::symlink_metadata(p) {
            if meta.is_file() && meta.len() <= 50 * 1024 * 1024 {
                if let Ok(bytes) = fs::read(p) {
                    let key = p.to_string_lossy().into_owned();
                    map.insert(
                        key.clone(),
                        FileEntry {
                            path: key,
                            sha256: hex::encode(Sha256::digest(&bytes)),
                            size: meta.len(),
                        },
                    );
                }
            }
        }
    }
    map
}

pub fn capture_processes() -> Vec<ProcessEntry> {
    let mut out = collect_processes_once();
    out.sort_by_key(|p| p.pid);
    out
}

pub fn capture_snapshot(watched_files: &[&Path]) -> HostSnapshot {
    let mut live = LiveMonitor::default();
    live.poll();
    HostSnapshot {
        captured_utc: Utc::now(),
        files: hash_watched_files(watched_files),
        processes: live.processes,
        connections: live.connections,
        startup_items: Vec::new(),
    }
}

pub fn diff_snapshots(baseline: &HostSnapshot, current: &HostSnapshot) -> Vec<BaselineFinding> {
    let mut findings = Vec::new();

    for (path, base_entry) in &baseline.files {
        match current.files.get(path) {
            None => findings.push(BaselineFinding {
                kind: "file_deleted".into(),
                severity: "high".into(),
                subject: path.clone(),
                detail: format!("watched file missing (was {})", &base_entry.sha256[..12]),
            }),
            Some(cur_entry) if cur_entry.sha256 != base_entry.sha256 => {
                findings.push(BaselineFinding {
                    kind: "file_modified".into(),
                    severity: "high".into(),
                    subject: path.clone(),
                    detail: format!(
                        "sha256 changed {} -> {}",
                        &base_entry.sha256[..12],
                        &cur_entry.sha256[..12]
                    ),
                });
            }
            _ => {}
        }
    }
    for (path, cur_entry) in &current.files {
        if !baseline.files.contains_key(path) {
            findings.push(BaselineFinding {
                kind: "file_added".into(),
                severity: "medium".into(),
                subject: path.clone(),
                detail: format!("new watched file ({})", &cur_entry.sha256[..12]),
            });
        }
    }

    for item in &current.startup_items {
        if !baseline.startup_items.contains(item) {
            findings.push(BaselineFinding {
                kind: "startup_added".into(),
                severity: "high".into(),
                subject: item.clone(),
                detail: "new startup entry not in baseline".into(),
            });
        }
    }

    findings.extend(diff_network(&baseline.connections, &current.connections));
    findings
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfCheckReport {
    pub process_count: usize,
    pub data_dir_exists: bool,
    pub status: String,
}

pub fn run_self_check(data_dir: &Path) -> Result<SelfCheckReport> {
    let procs = capture_processes();
    Ok(SelfCheckReport {
        process_count: procs.len(),
        data_dir_exists: data_dir.exists(),
        status: "ok".into(),
    })
}

#[cfg(test)]
mod tests {
use super::*;


 fn snap()->HostSnapshot{HostSnapshot{captured_utc:Utc::now(),files:BTreeMap::new(),processes:vec![],connections:vec![],startup_items:vec![]}}
 fn put(s:&mut HostSnapshot,p:&str,c:char){s.files.insert(p.into(),FileEntry{path:p.into(),sha256:c.to_string().repeat(64),size:1});}


    #[test]
    fn baseline_diff_identical_snapshots_empty() {

 let mut a=snap();put(&mut a,"a",'a');assert!(diff_snapshots(&a,&a.clone()).is_empty());

    }

    #[test]
    fn baseline_diff_detects_modified_file() {

 let mut a=snap();put(&mut a,"a",'a');let mut b=a.clone();put(&mut b,"a",'b');
 let d=diff_snapshots(&a,&b);assert_eq!(d.len(),1);assert_eq!(d[0].kind,"file_modified");

    }

    #[test]
    fn baseline_diff_detects_deleted_file() {

 let mut a=snap();put(&mut a,"a",'a');let d=diff_snapshots(&a,&snap());
 assert_eq!(d.len(),1);assert_eq!(d[0].kind,"file_deleted");

    }

    #[test]
    fn baseline_diff_detects_added_file() {

 let mut a=snap();put(&mut a,"a",'a');let d=diff_snapshots(&snap(),&a);
 assert_eq!(d.len(),1);assert_eq!(d[0].kind,"file_added");

    }

    #[test]
    fn baseline_diff_detects_new_startup_item() {

 let a=snap();let mut b=snap();b.startup_items.push("Run\\NewApp".into());
 let d=diff_snapshots(&a,&b);assert_eq!(d.len(),1);assert_eq!(d[0].kind,"startup_added");

    }

    #[test]
    fn monitor_hashes_watched_file() {

 let d=std::env::temp_dir().join(format!("wraith_hash_{}",rand::random::<u64>()));fs::create_dir_all(&d).unwrap();
 let p=d.join("a");fs::write(&p,b"abc").unwrap();
 let h=hash_watched_files(&[p.as_path()]);
 let actual=h.values().next().unwrap().sha256.clone();fs::remove_dir_all(d).unwrap();
 assert_eq!(actual,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    }

    #[test]
    fn monitor_reads_legacy_saved_process_entries() {

 let p:ProcessEntry=serde_json::from_str(r#"{"pid":4,"name":"System"}"#).unwrap();
 assert_eq!(p,(ProcessEntry{pid:4,name:"System".into(),..Default::default()}));

    }
}
