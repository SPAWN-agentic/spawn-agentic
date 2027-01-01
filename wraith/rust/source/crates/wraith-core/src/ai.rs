use crate::audit::AuditLog;
use crate::error::{Result, WraithError};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

pub const DEFAULT_IDLE_UNLOAD_SECS: i64 = 90;
pub const LOOPBACK_HOST: &str = "127.0.0.1";

/// GBNF grammar locking 0.5B model output to a strict JSON read-only tool call.
pub const TOOL_CALL_GBNF: &str = r#"root ::= "{" ws "\"tool\"" ws ":" ws tool-name ws "," ws "\"args\"" ws ":" ws object ws "}"
tool-name ::= "\"status\"" | "\"triage\"" | "\"monitor_summary\"" | "\"shield_status\"" | "\"audit_tail\""
object ::= "{" ws (pair (ws "," ws pair)*)? ws "}"
pair ::= string ws ":" ws string
string ::= "\"" [^"\\]* "\""
ws ::= [ \t\n]*"#;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelProfile {
    pub id: String,
    pub filename: String,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiSettings {
    pub active_model: String,
    pub server_binary: String,
    pub port: u16,
    pub ctx_size: u32,
    pub threads: u32,
    pub idle_unload_secs: i64,
}

impl Default for AiSettings {
    fn default() -> Self {
        Self {
            active_model: "general".into(),
            server_binary: "llama-server".into(),
            port: 18080,
            ctx_size: 2048,
            threads: 2,
            idle_unload_secs: DEFAULT_IDLE_UNLOAD_SECS,
        }
    }
}

/// Scan models_dir/*.gguf with path containment and SHA-256 verification.
pub fn scan_gguf_models(models_dir: &Path) -> Result<Vec<ModelProfile>> {
    if !models_dir.exists() {
        return Ok(Vec::new());
    }
    let root_canon = fs::canonicalize(models_dir)?;
    let mut out = Vec::new();
    for entry in fs::read_dir(&root_canon)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let canon = fs::canonicalize(&path)?;
        if !canon.starts_with(&root_canon) {
            continue;
        }
        let ext = canon.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !ext.eq_ignore_ascii_case("gguf") {
            continue;
        }
        let bytes = fs::read(&canon)?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let filename = canon
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("model.gguf")
            .to_string();
        let lower = filename.to_ascii_lowercase();
        let id = if lower.contains("0.5b") || lower.contains("0_5b") {
            "general".to_string()
        } else if lower.contains("1.5b") || lower.contains("1_5b") {
            "qwen15b".to_string()
        } else {
            filename.trim_end_matches(".gguf").to_string()
        };
        out.push(ModelProfile {
            id,
            filename,
            path: canon.to_string_lossy().into_owned(),
            sha256,
            size_bytes: meta.len(),
        });
    }
    out.sort_by(|a, b| {
        a.id.cmp(&b.id).then_with(|| {
            let aq = is_q4_0_filename(&a.filename);
            let bq = is_q4_0_filename(&b.filename);
            bq.cmp(&aq).then_with(|| a.filename.to_ascii_lowercase().cmp(&b.filename.to_ascii_lowercase()))
        })
    });
    Ok(out)
}

/// True when a GGUF filename is the recommended Q4_0 quant (not Q4_K / Q4_1).
pub fn is_q4_0_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let needle = b"q4_0";
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let right = i + needle.len();
            let right_ok = right == bytes.len() || !bytes[right].is_ascii_alphanumeric();
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolCall {
    pub tool: String,
    pub args: std::collections::BTreeMap<String, String>,
}

/// Strictly read-only tools permitted for the 0.5B AI console.
pub const ALLOWED_READONLY_TOOLS: &[&str] = &[
    "status",
    "triage",
    "monitor_summary",
    "shield_status",
    "audit_tail",
];

/// Parse and enforce read-only policy on a grammar-locked tool call JSON payload.
pub fn parse_and_validate_tool_call(raw_json: &str, audit: Option<&AuditLog>) -> Result<ToolCall> {
    let call: ToolCall = serde_json::from_str(raw_json.trim())
        .map_err(|e| WraithError::Ai(format!("invalid tool call JSON: {}", e)))?;
    let name = call.tool.trim().to_ascii_lowercase();
    if !ALLOWED_READONLY_TOOLS.contains(&name.as_str()) {
        if let Some(log) = audit {
            let _ = log.append(
                "ai_guard",
                "refuse_tool",
                "refused",
                &format!("AI attempted non-readonly tool '{}'", name),
            );
        }
        return Err(WraithError::Refused(format!(
            "AI console is strictly read-only; tool '{}' is forbidden (cannot modify firewall, shield, kill-switch, gate, config, logs, or Defender)",
            name
        )));
    }
    Ok(ToolCall {
        tool: name,
        args: call.args,
    })
}

/// Loopback-only llama-server lifecycle manager (lazy load + idle unload).
pub struct LocalModelEngine {
    pub settings: AiSettings,
    child: Option<Child>,
    last_used: Option<DateTime<Utc>>,
}

impl LocalModelEngine {
    pub fn new(settings: AiSettings) -> Self {
        Self {
            settings,
            child: None,
            last_used: None,
        }
    }

    pub fn is_running(&self) -> bool {
        self.child.is_some()
    }

    pub fn build_server_args(&self, model_path: &Path) -> Vec<String> {
        vec![
            "--host".into(),
            LOOPBACK_HOST.into(),
            "--port".into(),
            self.settings.port.to_string(),
            "--model".into(),
            model_path.to_string_lossy().into_owned(),
            "--ctx-size".into(),
            self.settings.ctx_size.to_string(),
            "--threads".into(),
            self.settings.threads.to_string(),
            "--no-webui".into(),
            // Lane 1 memory flags: keep mmap (no --mlock / --no-mmap), one slot,
            // small batches, and a 96 MiB cap on the prompt cache.
            "-np".into(),
            "1".into(),
            "-b".into(),
            "128".into(),
            "-ub".into(),
            "64".into(),
            "--cache-ram".into(),
            "96".into(),
        ]
    }

    pub fn ensure_started(&mut self, model_path: &Path, now: DateTime<Utc>) -> Result<()> {
        self.last_used = Some(now);
        if self.child.is_some() {
            return Ok(());
        }
        let args = self.build_server_args(model_path);
        let child = Command::new(&self.settings.server_binary)
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| WraithError::Ai(format!("failed to start llama-server: {}", e)))?;
        self.child = Some(child);
        Ok(())
    }

    pub fn stop_if_idle(&mut self, now: DateTime<Utc>) -> bool {
        let Some(last) = self.last_used else {
            return false;
        };
        if now - last >= Duration::seconds(self.settings.idle_unload_secs) {
            self.stop();
            return true;
        }
        false
    }

    pub fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    pub fn query_loopback(&mut self, prompt: &str, now: DateTime<Utc>) -> Result<String> {
        self.last_used = Some(now);
        let addr: SocketAddr = format!("{}:{}", LOOPBACK_HOST, self.settings.port)
            .parse()
            .map_err(|e| WraithError::Ai(format!("invalid loopback addr: {}", e)))?;
        let mut stream = TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(3))
            .map_err(|e| WraithError::Ai(format!("loopback connect failed: {}", e)))?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(15)))?;

        let body = serde_json::json!({
            "prompt": prompt,
            "n_predict": 128,
            "temperature": 0.1,
            "grammar": TOOL_CALL_GBNF,
            "cache_prompt": true,
            "id_slot": 0,
        })
        .to_string();

        let req = format!(
            "POST /completion HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.settings.port,
            body.len(),
            body
        );
        stream.write_all(req.as_bytes())?;
        let mut resp = String::new();
        stream.read_to_string(&mut resp)?;
        let json_part = resp
            .split_once("\r\n\r\n")
            .map(|(_, b)| b)
            .unwrap_or(&resp);
        let v: serde_json::Value = serde_json::from_str(json_part)
            .map_err(|e| WraithError::Ai(format!("bad llama-server JSON: {}", e)))?;
        Ok(v.get("content")
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .trim()
            .to_string())
    }
}

impl Drop for LocalModelEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn default_models_dir() -> PathBuf {
    if let Ok(up) = std::env::var("USERPROFILE") {
        return PathBuf::from(up).join(".wraith").join("ai").join("models");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".wraith").join("ai").join("models");
    }
    PathBuf::from(".wraith").join("ai").join("models")
}

#[cfg(test)]
mod tests {
use super::*; use std::net::TcpListener;


 fn refused(name:&str){
  let payload=format!("{{\"tool\":\"{}\",\"args\":{{}}}}",name);
  assert!(matches!(parse_and_validate_tool_call(&payload,None),Err(WraithError::Refused(_))));
 }


    #[test]
    fn ai_refuses_firewall_add() {
refused("firewall_add");
    }

    #[test]
    fn ai_refuses_firewall_rollback() {
refused("firewall_rollback");
    }

    #[test]
    fn ai_refuses_shield_enable() {
refused("shield_enable");
    }

    #[test]
    fn ai_refuses_shield_disable() {
refused("shield_disable");
    }

    #[test]
    fn ai_refuses_kill_switch_engage() {
refused("kill_switch");
    }

    #[test]
    fn ai_refuses_kill_switch_restore() {
refused("kill_switch_restore");
    }

    #[test]
    fn ai_refuses_gate_arm() {
refused("gate_arm");
    }

    #[test]
    fn ai_refuses_config_set() {
refused("config_set");
    }

    #[test]
    fn ai_refuses_defender_change() {
refused("defender_disable");
    }

    #[test]
    fn ai_refuses_audit_clear() {
refused("audit_clear");
    }

    #[test]
    fn ai_refuses_trust_network() {
refused("trust_network");
    }

    #[test]
    fn ai_refuses_captive_portal() {
refused("captive_portal");
    }

    #[test]
    fn ai_allows_readonly_status() {

 let c=parse_and_validate_tool_call(r#"{"tool":"status","args":{}}"#,None).unwrap();
 assert_eq!(c.tool,"status");

    }

    #[test]
    fn ai_rejects_malformed_tool_call() {

 assert!(matches!(parse_and_validate_tool_call("not json",None),Err(WraithError::Ai(_))));

    }

    #[test]
    fn ai_rejects_non_string_arguments() {

 assert!(parse_and_validate_tool_call(r#"{"tool":"status","args":{"x":1}}"#,None).is_err());

    }

    #[test]
    fn ai_grammar_contains_only_readonly_tools() {

 let line=TOOL_CALL_GBNF.lines().find(|l|l.starts_with("tool-name")).unwrap();
 let names:Vec<&str>=line.split('|').map(|s|s.trim()).collect();
 assert_eq!(names.len(),ALLOWED_READONLY_TOOLS.len());
 for t in ALLOWED_READONLY_TOOLS {assert!(line.contains(*t));}
 for t in ["firewall","kill_switch","gate_arm","defender"] {assert!(!line.contains(t));}

    }

    #[test]
    fn ai_model_is_not_loaded_until_requested() {

 assert!(!LocalModelEngine::new(AiSettings::default()).is_running());

    }

    #[test]
    fn ai_server_binds_only_to_loopback() {

 let e=LocalModelEngine::new(AiSettings::default());let a=e.build_server_args(Path::new("model.gguf"));
 let i=a.iter().position(|s|s=="--host").unwrap();assert_eq!(a[i+1],"127.0.0.1");

    }

    #[test]
    fn ai_does_not_unload_before_idle_timeout() {

 let mut e=LocalModelEngine::new(AiSettings::default());let n=Utc::now();e.last_used=Some(n);
 assert!(!e.stop_if_idle(n+Duration::seconds(89)));

    }

    #[test]
    fn ai_unloads_after_90_seconds_idle() {

 let mut e=LocalModelEngine::new(AiSettings::default());let n=Utc::now();e.last_used=Some(n);
 assert!(e.stop_if_idle(n+Duration::seconds(90)));assert!(!e.is_running());

    }

    #[test]
    fn ai_loopback_request_sends_grammar() {

 let listener=TcpListener::bind("127.0.0.1:0").unwrap();let port=listener.local_addr().unwrap().port();
 let h=std::thread::spawn(move||{
   let (mut sock,_)=listener.accept().unwrap();
   let mut data=Vec::new();let mut buf=[0u8;4096];
   loop {
     let n=sock.read(&mut buf).unwrap();if n==0{break;}data.extend_from_slice(&buf[..n]);
     if let Some(i)=data.windows(4).position(|w|w==b"\r\n\r\n"){
       let head=String::from_utf8_lossy(&data[..i]);
       let len:usize=head.lines().find_map(|l|l.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
       if data.len()>=i+4+len{break;}
     }
   }
   let body=r#"{"content":"{\"tool\":\"status\",\"args\":{}}"}"#;
   write!(sock,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
   String::from_utf8(data).unwrap()
 });
 let mut s=AiSettings::default();s.port=port;
 let mut e=LocalModelEngine::new(s);
 let reply=e.query_loopback("show status",Utc::now()).unwrap();
 assert_eq!(parse_and_validate_tool_call(&reply,None).unwrap().tool,"status");
 let req=h.join().unwrap();assert!(req.contains("\"grammar\""));

    }


 struct Models(PathBuf);
 impl Models{
 fn new()->Self{
  let d=std::env::temp_dir().join(format!("wraith_gguf_{}",rand::random::<u64>()));fs::create_dir_all(&d).unwrap();
  fs::write(d.join("qwen2.5-0.5b-instruct-q4_k_m.gguf"),b"GGUF_FAKE_05B").unwrap();
  fs::write(d.join("qwen2.5-1.5b-instruct-q4_k_m.gguf"),b"GGUF_FAKE_15B").unwrap();
  fs::write(d.join("ignore.txt"),b"nope").unwrap();Self(d)
 }}
 impl Drop for Models{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}


    #[test]
    fn ai_discovers_default_and_optional_models() {

 let d=Models::new();let m=scan_gguf_models(&d.0).unwrap();
 assert_eq!(m.iter().map(|x|x.id.as_str()).collect::<Vec<_>>(),vec!["general","qwen15b"]);

    }

    #[test]
    fn ai_model_scan_records_sha256() {

 let d=Models::new();let m=scan_gguf_models(&d.0).unwrap();
 assert_eq!(m[0].sha256,hex::encode(Sha256::digest(b"GGUF_FAKE_05B")));

    }


 #[cfg(unix)]
 #[test]
 fn ai_model_scan_skips_symlinks(){
  let d=Models::new();
  std::os::unix::fs::symlink(d.0.join("ignore.txt"),d.0.join("linked.gguf")).unwrap();
  assert!(!scan_gguf_models(&d.0).unwrap().iter().any(|m|m.id=="linked"));
 }


    #[test]
    fn ai_refuses_camera_block() { refused("camera_block"); }
    #[test]
    fn ai_refuses_mic_block() { refused("mic_block"); }
    #[test]
    fn ai_refuses_isolate_process() { refused("isolate_process"); }
    #[test]
    fn ai_refuses_kill_connection() { refused("kill_connection"); }
    #[test]
    fn ai_refuses_auto_response_toggle() { refused("auto_response_toggle"); }
    #[test]
    fn ai_refuses_undo_all_responses() { refused("undo_all_responses"); }
    #[test]
    fn ai_refuses_usb_guard_toggle() { refused("usb_guard_toggle"); }
}
