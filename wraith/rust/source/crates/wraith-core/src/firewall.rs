use crate::error::{Result, WraithError};
use crate::gate::{GateMode, GateState};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Mutex;

pub const WRAITH_RULE_PREFIX: &str = "WRAITH-";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    In,
    Out,
}

impl Direction {
    pub fn as_netsh(&self) -> &'static str {
        match self {
            Direction::In => "in",
            Direction::Out => "out",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecordedRule {
    pub name: String,
    pub direction: Direction,
    pub target: String,
    pub created_utc: DateTime<Utc>,
    pub simulated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommandOutput {
    pub program: String,
    pub args: Vec<String>,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Pluggable OS command runner so Windows netsh runs under cfg(windows)
/// and box tests use MockRunner recording exact argv.
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput>;
}

/// Records every command without mutating the host (used for DRYRUN and unit tests).
#[derive(Default)]
pub struct MockRunner {
    pub recorded: Mutex<Vec<Vec<String>>>,
    pub canned_stdout: Mutex<Vec<String>>,
}

impl MockRunner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_stdout(&self, out: impl Into<String>) {
        self.canned_stdout.lock().unwrap().push(out.into());
    }

    pub fn commands(&self) -> Vec<Vec<String>> {
        self.recorded.lock().unwrap().clone()
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput> {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.push(program.to_string());
        full.extend(args.iter().cloned());
        self.recorded.lock().unwrap().push(full);
        let mut canned = self.canned_stdout.lock().unwrap();
        let stdout = if canned.is_empty() {
            "Ok.\r\n".to_string()
        } else {
            canned.remove(0)
        };
        Ok(CommandOutput {
            program: program.to_string(),
            args: args.to_vec(),
            exit_code: 0,
            stdout,
            stderr: String::new(),
        })
    }
}

/// Real OS runner for Windows (netsh.exe / arp.exe). Never touches Defender or non-local targets.
pub struct RealNetshRunner;

impl CommandRunner for RealNetshRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput> {
        crate::gate::require_admin_with(&crate::gate::is_process_admin)?;
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            if !program.eq_ignore_ascii_case("netsh") && !program.eq_ignore_ascii_case("arp") {
                return Err(WraithError::Refused(format!(
                    "real runner only permits netsh/arp, refused '{}'",
                    program
                )));
            }
            let out = std::process::Command::new(program)
                .args(args)
                .creation_flags(CREATE_NO_WINDOW)
                .output()?;
            Ok(CommandOutput {
                program: program.to_string(),
                args: args.to_vec(),
                exit_code: out.status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (program, args);
            Err(WraithError::Refused(
                "Windows netsh backend is only available on Windows; use DRYRUN/MockRunner on Linux".into(),
            ))
        }
    }
}

/// Validate that a rule name is strictly WRAITH-prefixed with safe ASCII chars.
pub fn is_wraith_rule_name(name: &str) -> bool {
    if !name.starts_with(WRAITH_RULE_PREFIX) || name.len() <= WRAITH_RULE_PREFIX.len() || name.len() > 64 {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn generate_rule_name() -> String {
    let mut b = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut b);
    format!("WRAITH-{}", hex::encode(b))
}

/// Build netsh advfirewall add rule argv for blocking a remote IP locally.
pub fn build_block_ip_args(name: &str, remote_ip: &str, dir: Direction) -> Result<Vec<String>> {
    if !is_wraith_rule_name(name) {
        return Err(WraithError::Refused(format!(
            "rule name '{}' is not a valid WRAITH-* rule",
            name
        )));
    }
    let ip: IpAddr = remote_ip
        .trim()
        .parse()
        .map_err(|_| WraithError::Validation(format!("invalid IP address '{}'", remote_ip)))?;
    if ip.is_loopback() {
        return Err(WraithError::Refused("refusing to block loopback address".into()));
    }
    Ok(vec![
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={}", name),
        format!("dir={}", dir.as_netsh()),
        "action=block".into(),
        format!("remoteip={}", ip),
        "enable=yes".into(),
    ])
}

/// Build netsh advfirewall delete rule argv.
pub fn build_delete_rule_args(name: &str) -> Result<Vec<String>> {
    if !is_wraith_rule_name(name) {
        return Err(WraithError::Refused(format!(
            "refusing to delete non-WRAITH rule '{}'",
            name
        )));
    }
    Ok(vec![
        "advfirewall".into(),
        "firewall".into(),
        "delete".into(),
        "rule".into(),
        format!("name={}", name),
    ])
}

/// Execute an approval-gated local IP block and record the rule for exact rollback.
pub fn block_ip(
    gate: &GateState,
    now: DateTime<Utc>,
    is_admin: bool,
    runner: &dyn CommandRunner,
    recorded_rules: &mut Vec<RecordedRule>,
    remote_ip: &str,
    dir: Direction,
) -> Result<RecordedRule> {
    let eff = gate.require_defense_ready(now, is_admin)?;
    let name = generate_rule_name();
    let args = build_block_ip_args(&name, remote_ip, dir)?;
    let out = runner.run("netsh", &args)?;
    if eff == GateMode::Armed && out.exit_code != 0 {
        return Err(WraithError::Refused(format!("netsh failed: {}", out.stderr)));
    }
    let rec = RecordedRule {
        name,
        direction: dir,
        target: remote_ip.to_string(),
        created_utc: now,
        simulated: eff == GateMode::DryRun,
    };
    recorded_rules.push(rec.clone());
    Ok(rec)
}

/// Roll back ALL recorded WRAITH-* rules and nothing else.
pub fn rollback_rules(
    runner: &dyn CommandRunner,
    recorded_rules: &mut Vec<RecordedRule>,
) -> Result<Vec<String>> {
    let mut removed = Vec::new();
    for rec in recorded_rules.iter() {
        let args = build_delete_rule_args(&rec.name)?;
        let out = runner.run("netsh", &args)?;
        if out.exit_code == 0 {
            removed.push(rec.name.clone());
        }
    }
    recorded_rules.clear();
    Ok(removed)
}

#[cfg(test)]
mod tests {
use super::*; use crate::gate::ARM_CONFIRM_PHRASE;


 fn armed()->GateState{let mut g=GateState::default();g.arm(Utc::now(),600,ARM_CONFIRM_PHRASE,true,"test").unwrap();g}


    #[test]
    fn firewall_disarmed_refuses_without_commands() {

 let r=MockRunner::new();let mut rules=vec![];
 assert!(block_ip(&GateState::default(),Utc::now(),true,&r,&mut rules,"203.0.113.5",Direction::Out).is_err());
 assert!(r.commands().is_empty());assert!(rules.is_empty());

    }

    #[test]
    fn firewall_requires_admin() {

 let r=MockRunner::new();let mut rules=vec![];
 assert!(block_ip(&armed(),Utc::now(),false,&r,&mut rules,"203.0.113.5",Direction::Out).is_err());
 assert!(r.commands().is_empty());

    }

    #[test]
    fn firewall_generates_exact_outbound_block() {

 let r=MockRunner::new();let mut rules=vec![];
 let rec=block_ip(&armed(),Utc::now(),true,&r,&mut rules,"203.0.113.5",Direction::Out).unwrap();
 assert_eq!(r.commands(),vec![vec!["netsh".to_string(),"advfirewall".into(),"firewall".into(),"add".into(),"rule".into(),format!("name={}",rec.name),"dir=out".into(),"action=block".into(),"remoteip=203.0.113.5".into(),"enable=yes".into()]]);
 assert!(rec.name.starts_with("WRAITH-"));assert!(!rec.simulated);

    }

    #[test]
    fn firewall_generates_inbound_ipv6_block() {

 let a=build_block_ip_args("WRAITH-12345678","2001:db8::1",Direction::In).unwrap();
 assert!(a.contains(&"dir=in".into()));assert!(a.contains(&"remoteip=2001:db8::1".into()));

    }

    #[test]
    fn firewall_refuses_loopback() {

 assert!(build_block_ip_args("WRAITH-12345678","127.0.0.1",Direction::Out).is_err());

    }

    #[test]
    fn firewall_refuses_invalid_address() {

 assert!(build_block_ip_args("WRAITH-12345678","203.0.113.5 enable=no",Direction::Out).is_err());

    }

    #[test]
    fn firewall_dryrun_marks_rule_simulated() {

 let mut g=GateState::default();g.set_dryrun(Utc::now(),"test");
 let r=MockRunner::new();let mut rules=vec![];
 let rec=block_ip(&g,Utc::now(),false,&r,&mut rules,"203.0.113.5",Direction::Out).unwrap();
 assert!(rec.simulated);

    }

    #[test]
    fn firewall_rollback_deletes_only_recorded_rules() {

 let r=MockRunner::new();let g=armed();let mut rules=vec![];
 let a=block_ip(&g,Utc::now(),true,&r,&mut rules,"203.0.113.5",Direction::Out).unwrap();
 let b=block_ip(&g,Utc::now(),true,&r,&mut rules,"203.0.113.6",Direction::In).unwrap();
 r.recorded.lock().unwrap().clear();
 let removed=rollback_rules(&r,&mut rules).unwrap();
 assert_eq!(removed,vec![a.name.clone(),b.name.clone()]);
 let expected:Vec<Vec<String>>=[a.name,b.name].iter().map(|n|vec!["netsh".into(),"advfirewall".into(),"firewall".into(),"delete".into(),"rule".into(),format!("name={}",n)]).collect();
 assert_eq!(r.commands(),expected);assert!(rules.is_empty());

    }

    #[test]
    fn firewall_rollback_refuses_non_wraith_rule() {

 assert!(build_delete_rule_args("Unrelated firewall rule").is_err());

    }

    #[test]
    fn firewall_empty_rollback_runs_no_commands() {

 let r=MockRunner::new();assert!(rollback_rules(&r,&mut vec![]).unwrap().is_empty());
 assert!(r.commands().is_empty());

    }
}
