use crate::crypto::{decrypt_bytes, encrypt_bytes};
use crate::error::{Result, WraithError};
use crate::redact::redact;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditEvent {
    pub seq: u64,
    pub ts_utc: String,
    pub category: String,
    pub action: String,
    pub outcome: String,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

impl AuditEvent {
    pub fn compute_hash(
        seq: u64,
        ts_utc: &str,
        category: &str,
        action: &str,
        outcome: &str,
        detail: &str,
        prev_hash: &str,
    ) -> String {
        let canonical = serde_json::json!({
            "seq": seq,
            "ts_utc": ts_utc,
            "category": category,
            "action": action,
            "outcome": outcome,
            "detail": detail,
            "prev_hash": prev_hash,
        });
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        hex::encode(Sha256::digest(&bytes))
    }
}

/// Encrypted, append-only, SHA-256 hash-chained audit log.
/// Each line is hex(ChaCha20Poly1305(json(AuditEvent))).
pub struct AuditLog {
    path: PathBuf,
    key: [u8; 32],
}

impl AuditLog {
    pub fn new(path: impl AsRef<Path>, key: [u8; 32]) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            key,
        }
    }

    pub fn append(
        &self,
        category: &str,
        action: &str,
        outcome: &str,
        detail: &str,
    ) -> Result<AuditEvent> {
        let events = self.read_and_verify()?;
        let (seq, prev_hash) = match events.last() {
            Some(last) => (last.seq + 1, last.hash.clone()),
            None => (1, GENESIS_HASH.to_string()),
        };
        let ts_utc = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let clean_detail = redact(detail);
        let detail_capped = if clean_detail.len() > 2000 {
            clean_detail[..2000].to_string()
        } else {
            clean_detail
        };
        let hash = AuditEvent::compute_hash(
            seq,
            &ts_utc,
            category,
            action,
            outcome,
            &detail_capped,
            &prev_hash,
        );
        let ev = AuditEvent {
            seq,
            ts_utc,
            category: category.to_string(),
            action: action.to_string(),
            outcome: outcome.to_string(),
            detail: detail_capped,
            prev_hash,
            hash,
        };
        let plain = serde_json::to_vec(&ev)?;
        let enc = encrypt_bytes(&self.key, &plain)?;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&self.path)?;
        writeln!(f, "{}", hex::encode(enc))?;
        f.flush()?;
        Ok(ev)
    }

    pub fn read_and_verify(&self) -> Result<Vec<AuditEvent>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let f = fs::File::open(&self.path)?;
        let reader = BufReader::new(f);
        let mut out = Vec::new();
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut expected_seq = 1u64;

        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res?;
            if line.trim().is_empty() {
                continue;
            }
            let raw = hex::decode(line.trim())
                .map_err(|_| WraithError::Tamper(format!("corrupt hex at audit line {}", idx + 1)))?;
            let plain = decrypt_bytes(&self.key, &raw)?;
            let ev: AuditEvent = serde_json::from_slice(&plain)?;
            if ev.seq != expected_seq {
                return Err(WraithError::Tamper(format!(
                    "audit sequence mismatch at line {}: expected {}, got {}",
                    idx + 1,
                    expected_seq,
                    ev.seq
                )));
            }
            if ev.prev_hash != expected_prev {
                return Err(WraithError::Tamper(format!(
                    "audit hash chain broken at seq {}",
                    ev.seq
                )));
            }
            let recomputed = AuditEvent::compute_hash(
                ev.seq,
                &ev.ts_utc,
                &ev.category,
                &ev.action,
                &ev.outcome,
                &ev.detail,
                &ev.prev_hash,
            );
            if recomputed != ev.hash {
                return Err(WraithError::Tamper(format!(
                    "audit event hash mismatch at seq {}",
                    ev.seq
                )));
            }
            expected_prev = ev.hash.clone();
            expected_seq += 1;
            out.push(ev);
        }
        Ok(out)
    }

    pub fn tail(&self, n: usize) -> Result<Vec<AuditEvent>> {
        let all = self.read_and_verify()?;
        let start = all.len().saturating_sub(n);
        Ok(all[start..].to_vec())
    }
}

#[cfg(test)]
mod tests {
use super::*;


 struct Fixture { dir: PathBuf, path: PathBuf, log: AuditLog }
 impl Fixture {
   fn new()->Self {
     let dir=std::env::temp_dir().join(format!("wraith_audit_{}",rand::random::<u64>()));
     let path=dir.join("audit.log.enc");
     let log=AuditLog::new(&path,[7;32]);
     log.append("gate","arm","ok","armed with Bearer secret123456").unwrap();
     log.append("firewall","block","ok","WRAITH-deadbeef").unwrap();
     Self{dir,path,log}
   }
   fn lines(&self)->Vec<String>{fs::read_to_string(&self.path).unwrap().lines().map(str::to_string).collect()}
   fn write(&self,lines:&[String]){fs::write(&self.path,lines.join("\n")+"\n").unwrap();}
 }
 impl Drop for Fixture {fn drop(&mut self){let _=fs::remove_dir_all(&self.dir);}}


    #[test]
    fn audit_log_roundtrip() {

 let f=Fixture::new(); let e=f.log.read_and_verify().unwrap();
 assert_eq!(e.len(),2); assert_eq!(e[1].action,"block"); assert_eq!(e[1].detail,"WRAITH-deadbeef");

    }

    #[test]
    fn audit_events_are_hash_chained() {

 let f=Fixture::new(); let e=f.log.read_and_verify().unwrap();
 assert_eq!(e[0].prev_hash,GENESIS_HASH); assert_eq!(e[1].prev_hash,e[0].hash);
 assert_eq!((e[0].seq,e[1].seq),(1,2));

    }

    #[test]
    fn audit_log_redacts_secrets() {

 let f=Fixture::new(); let e=f.log.read_and_verify().unwrap();
 assert!(!e[0].detail.contains("secret123456"));

    }

    #[test]
    fn audit_log_is_encrypted_on_disk() {

 let f=Fixture::new(); let raw=fs::read_to_string(&f.path).unwrap();
 assert!(!raw.contains("WRAITH-deadbeef"));

    }

    #[test]
    fn audit_deleted_first_event_detected() {

 let f=Fixture::new(); let l=f.lines(); f.write(&l[1..]);
 assert!(matches!(f.log.read_and_verify(),Err(WraithError::Tamper(_))));

    }

    #[test]
    fn audit_reordered_events_detected() {

 let f=Fixture::new(); let mut l=f.lines(); l.swap(0,1); f.write(&l);
 assert!(matches!(f.log.read_and_verify(),Err(WraithError::Tamper(_))));

    }

    #[test]
    fn audit_ciphertext_tamper_detected() {

 let f=Fixture::new(); let mut b=fs::read(&f.path).unwrap();
 b[10]=if b[10]==b'0'{b'1'}else{b'0'}; fs::write(&f.path,b).unwrap();
 assert!(matches!(f.log.read_and_verify(),Err(WraithError::Tamper(_))));

    }

    #[test]
    fn audit_modified_event_hash_detected() {

 let f=Fixture::new(); let mut l=f.lines();
 let mut e:AuditEvent=serde_json::from_slice(&decrypt_bytes(&[7;32],&hex::decode(&l[1]).unwrap()).unwrap()).unwrap();
 e.detail="changed".into();
 l[1]=hex::encode(encrypt_bytes(&[7;32],&serde_json::to_vec(&e).unwrap()).unwrap());
 f.write(&l);
 assert!(matches!(f.log.read_and_verify(),Err(WraithError::Tamper(_))));

    }

    #[test]
    fn audit_tamper_blocks_further_appends() {

 let f=Fixture::new(); fs::write(&f.path,b"corrupt\n").unwrap();
 assert!(f.log.append("gate","disarm","ok","").is_err());
 assert_eq!(fs::read(&f.path).unwrap(),b"corrupt\n");

    }

    #[test]
    fn audit_tail_returns_latest_events() {

 let f=Fixture::new(); let t=f.log.tail(1).unwrap();
 assert_eq!(t.len(),1); assert_eq!(t[0].seq,2);

    }
}
