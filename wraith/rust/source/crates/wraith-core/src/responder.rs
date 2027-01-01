//! Default-deny auto-response engine ("if <trigger> then <action>") with cooldown,
//! DRYRUN logging, encrypted undo stack, and single "Undo all WRAITH responses".
use crate::audit::AuditLog;
use crate::error::{Result, WraithError};
use crate::exfil::{kill_connection_and_block, rollback_kill_connection, KillConnectionUndo, TcpKiller};
use crate::firewall::{build_delete_rule_args, CommandRunner};
use crate::gate::{GateMode, GateState};
use crate::sentinel::{restore_media_app, ConsentStoreBackend, MediaBlockUndo};
use crate::shield::{engage_kill_switch, restore_from_kill_switch, ShieldActiveState};
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    CameraActive,
    MicActive,
    NewDestination,
    Beaconing,
    VolumeSpike,
    NewUsbDevice,
    NewNetworkAdapter,
    MitmAlarm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseAction {
    IsolateProcess,
    KillConnection,
    FlipKillSwitch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseRule {
    pub id: String,
    pub trigger: TriggerKind,
    pub action: ResponseAction,
    pub cooldown_secs: i64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ResponseContext {
    pub process_name: String,
    pub program_path: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UndoEntry {
    FirewallRule { name: String },
    KillConnection(KillConnectionUndo),
    MediaConsent(MediaBlockUndo),
    KillSwitch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseOutcome {
    NoMatchingRule,
    CooldownSkipped,
    DryRunLogged(String),
    Executed(String),
}

pub fn build_isolate_program_args(program_path: &str) -> Result<[(String, Vec<String>); 2]> {
    let trimmed = program_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(WraithError::Validation("invalid program path for isolation".into()));
    }
    let mut b = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut b);
    let tag = hex::encode(b);
    let out_name = format!("WRAITH-ISO-{}-OUT", tag);
    let in_name = format!("WRAITH-ISO-{}-IN", tag);
    let make = |name: &str, dir: &str| {
        vec![
            "advfirewall".into(),
            "firewall".into(),
            "add".into(),
            "rule".into(),
            format!("name={}", name),
            format!("dir={}", dir),
            "action=block".into(),
            format!("program={}", trimmed),
            "enable=yes".into(),
        ]
    };
    Ok([(out_name.clone(), make(&out_name, "out")), (in_name.clone(), make(&in_name, "in"))])
}

pub fn isolate_process(
    gate: &GateState,
    now: DateTime<Utc>,
    is_admin: bool,
    runner: &dyn CommandRunner,
    program_path: &str,
    undo_stack: &mut Vec<UndoEntry>,
    audit: Option<&AuditLog>,
) -> Result<Vec<String>> {
    let eff = gate.require_defense_ready(now, is_admin)?;
    let pair = build_isolate_program_args(program_path)?;
    let mut added = Vec::new();
    for (name, args) in &pair {
        if eff == GateMode::Armed {
            let out = runner.run("netsh", args)?;
            if out.exit_code != 0 {
                return Err(WraithError::Refused(format!("isolate netsh failed: {}", out.stderr)));
            }
            undo_stack.push(UndoEntry::FirewallRule { name: name.clone() });
        }
        added.push(name.clone());
    }
    if let Some(log) = audit {
        let _ = log.append(
            "responder",
            "isolate_process",
            if eff == GateMode::Armed { "armed_ok" } else { "dryrun_ok" },
            &format!("program={} rules={:?}", program_path, added),
        );
    }
    Ok(added)
}

#[derive(Debug, Default)]
pub struct AutoResponder {
    last_fired: BTreeMap<(String, String), DateTime<Utc>>,
}

impl AutoResponder {
    pub fn handle_trigger(
        &mut self,
        trigger: TriggerKind,
        ctx: &ResponseContext,
        rules: &[ResponseRule],
        gate: &GateState,
        now: DateTime<Utc>,
        is_admin: bool,
        runner: &dyn CommandRunner,
        killer: &dyn TcpKiller,
        shield_state: &mut ShieldActiveState,
        undo_stack: &mut Vec<UndoEntry>,
        audit: Option<&AuditLog>,
    ) -> Result<ResponseOutcome> {
        let Some(rule) = rules.iter().find(|r| r.enabled && r.trigger == trigger) else {
            return Ok(ResponseOutcome::NoMatchingRule);
        };

        let subject = if !ctx.program_path.is_empty() {
            ctx.program_path.clone()
        } else if !ctx.remote_ip.is_empty() {
            ctx.remote_ip.clone()
        } else {
            ctx.process_name.clone()
        };
        let key = (rule.id.clone(), subject);
        if let Some(&prev) = self.last_fired.get(&key) {
            if now - prev < Duration::seconds(rule.cooldown_secs.max(0)) {
                return Ok(ResponseOutcome::CooldownSkipped);
            }
        }

        let eff = gate.require_defense_ready(now, is_admin)?;
        if eff == GateMode::DryRun {
            let msg = format!(
                "DRYRUN rule '{}' ({:?} -> {:?}) target='{}'",
                rule.id, rule.trigger, rule.action, key.1
            );
            if let Some(log) = audit {
                let _ = log.append("responder", "dryrun", "simulated", &msg);
            }
            self.last_fired.insert(key, now);
            return Ok(ResponseOutcome::DryRunLogged(msg));
        }

        let summary = match rule.action {
            ResponseAction::IsolateProcess => {
                let added = isolate_process(gate, now, is_admin, runner, &ctx.program_path, undo_stack, audit)?;
                format!("isolated '{}' ({:?})", ctx.program_path, added)
            }
            ResponseAction::KillConnection => {
                let undo = kill_connection_and_block(
                    gate,
                    now,
                    is_admin,
                    killer,
                    runner,
                    &ctx.local_ip,
                    ctx.local_port,
                    &ctx.remote_ip,
                    ctx.remote_port,
                    audit,
                )?;
                let name = undo.block_rule_name.clone();
                undo_stack.push(UndoEntry::KillConnection(undo));
                format!("killed {}:{} and added {}", ctx.remote_ip, ctx.remote_port, name)
            }
            ResponseAction::FlipKillSwitch => {
                engage_kill_switch(gate, now, is_admin, &ctx.detail, runner, shield_state, audit)?;
                undo_stack.push(UndoEntry::KillSwitch);
                "engaged WRAITH kill-switch".into()
            }
        };
        self.last_fired.insert(key, now);
        Ok(ResponseOutcome::Executed(summary))
    }
}

pub fn undo_all_responses(
    runner: &dyn CommandRunner,
    consent_backend: &dyn ConsentStoreBackend,
    shield_state: &mut ShieldActiveState,
    undo_stack: &mut Vec<UndoEntry>,
    audit: Option<&AuditLog>,
) -> Result<usize> {
    let mut undone = 0usize;
    while let Some(entry) = undo_stack.pop() {
        match entry {
            UndoEntry::FirewallRule { name } => {
                let args = build_delete_rule_args(&name)?;
                let _ = runner.run("netsh", &args)?;
                undone += 1;
            }
            UndoEntry::KillConnection(kc) => {
                rollback_kill_connection(runner, &kc, audit)?;
                undone += 1;
            }
            UndoEntry::MediaConsent(mc) => {
                restore_media_app(consent_backend, &mc, audit)?;
                undone += 1;
            }
            UndoEntry::KillSwitch => {
                let _ = restore_from_kill_switch(runner, shield_state, audit)?;
                undone += 1;
            }
        }
    }
    if let Some(log) = audit {
        let _ = log.append("responder", "undo_all", "ok", &format!("undone={}", undone));
    }
    Ok(undone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exfil::MockTcpKiller;
    use crate::firewall::MockRunner;
    use crate::gate::ARM_CONFIRM_PHRASE;
    use crate::sentinel::{
        block_media_app, ConsentEntry, MediaDevice, MockConsentBackend, RegistryHive,
    };

    fn armed_gate(now: DateTime<Utc>) -> GateState {
        let mut g = GateState::default();
        g.arm(now, 600, ARM_CONFIRM_PHRASE, true, "test").unwrap();
        g
    }

    fn rule(trigger: TriggerKind, action: ResponseAction, cooldown: i64) -> ResponseRule {
        ResponseRule {
            id: "r1".into(),
            trigger,
            action,
            cooldown_secs: cooldown,
            enabled: true,
        }
    }

    fn sample_ctx() -> ResponseContext {
        ResponseContext {
            process_name: "spy.exe".into(),
            program_path: "C:\\Temp\\spy.exe".into(),
            local_ip: "192.168.1.5".into(),
            local_port: 50000,
            remote_ip: "203.0.113.9".into(),
            remote_port: 443,
            detail: "test trigger".into(),
        }
    }

    #[test]
    fn responder_default_deny_when_no_rule_matches() {
        let now = Utc::now();
        let mut resp = AutoResponder::default();
        let runner = MockRunner::new();
        let killer = MockTcpKiller::default();
        let mut shield = ShieldActiveState::default();
        let mut undo = Vec::new();

        let out = resp
            .handle_trigger(
                TriggerKind::CameraActive,
                &sample_ctx(),
                &[],
                &armed_gate(now),
                now,
                true,
                &runner,
                &killer,
                &mut shield,
                &mut undo,
                None,
            )
            .unwrap();
        assert_eq!(out, ResponseOutcome::NoMatchingRule);
        assert!(runner.commands().is_empty());
    }

    #[test]
    fn responder_refuses_when_disarmed() {
        let now = Utc::now();
        let mut resp = AutoResponder::default();
        let runner = MockRunner::new();
        let killer = MockTcpKiller::default();
        let mut shield = ShieldActiveState::default();
        let mut undo = Vec::new();
        let rules = [rule(TriggerKind::CameraActive, ResponseAction::IsolateProcess, 60)];

        let res = resp.handle_trigger(
            TriggerKind::CameraActive,
            &sample_ctx(),
            &rules,
            &GateState::default(),
            now,
            true,
            &runner,
            &killer,
            &mut shield,
            &mut undo,
            None,
        );
        assert!(res.is_err());
        assert!(runner.commands().is_empty());
    }

    #[test]
    fn responder_dryrun_logs_without_executing_commands() {
        let now = Utc::now();
        let mut gate = GateState::default();
        gate.set_dryrun(now, "test");
        let mut resp = AutoResponder::default();
        let runner = MockRunner::new();
        let killer = MockTcpKiller::default();
        let mut shield = ShieldActiveState::default();
        let mut undo = Vec::new();
        let rules = [rule(TriggerKind::Beaconing, ResponseAction::KillConnection, 60)];

        let out = resp
            .handle_trigger(
                TriggerKind::Beaconing,
                &sample_ctx(),
                &rules,
                &gate,
                now,
                false,
                &runner,
                &killer,
                &mut shield,
                &mut undo,
                None,
            )
            .unwrap();
        assert!(matches!(out, ResponseOutcome::DryRunLogged(_)));
        assert!(runner.commands().is_empty());
        assert!(killer.killed().is_empty());
    }

    #[test]
    fn responder_enforces_cooldown_to_prevent_flapping() {
        let now = Utc::now();
        let gate = armed_gate(now);
        let mut resp = AutoResponder::default();
        let runner = MockRunner::new();
        let killer = MockTcpKiller::default();
        let mut shield = ShieldActiveState::default();
        let mut undo = Vec::new();
        let rules = [rule(TriggerKind::CameraActive, ResponseAction::IsolateProcess, 60)];

        let first = resp
            .handle_trigger(
                TriggerKind::CameraActive, &sample_ctx(), &rules, &gate, now, true,
                &runner, &killer, &mut shield, &mut undo, None,
            ).unwrap();
        assert!(matches!(first, ResponseOutcome::Executed(_)));

        let second = resp
            .handle_trigger(
                TriggerKind::CameraActive, &sample_ctx(), &rules, &gate, now + Duration::seconds(30), true,
                &runner, &killer, &mut shield, &mut undo, None,
            ).unwrap();
        assert_eq!(second, ResponseOutcome::CooldownSkipped);
    }

    #[test]
    fn responder_isolate_and_undo_all_restores_every_action() {
        let now = Utc::now();
        let gate = armed_gate(now);
        let mut resp = AutoResponder::default();
        let runner = MockRunner::new();
        let killer = MockTcpKiller::default();
        let mut shield = ShieldActiveState::default();
        let mut undo = Vec::new();

        let r_iso = [rule(TriggerKind::CameraActive, ResponseAction::IsolateProcess, 10)];
        resp.handle_trigger(
            TriggerKind::CameraActive, &sample_ctx(), &r_iso, &gate, now, true,
            &runner, &killer, &mut shield, &mut undo, None,
        ).unwrap();

        let r_kc = [ResponseRule { id: "r2".into(), trigger: TriggerKind::Beaconing, action: ResponseAction::KillConnection, cooldown_secs: 10, enabled: true }];
        resp.handle_trigger(
            TriggerKind::Beaconing, &sample_ctx(), &r_kc, &gate, now, true,
            &runner, &killer, &mut shield, &mut undo, None,
        ).unwrap();

        let r_ks = [ResponseRule { id: "r3".into(), trigger: TriggerKind::MitmAlarm, action: ResponseAction::FlipKillSwitch, cooldown_secs: 10, enabled: true }];
        resp.handle_trigger(
            TriggerKind::MitmAlarm, &sample_ctx(), &r_ks, &gate, now, true,
            &runner, &killer, &mut shield, &mut undo, None,
        ).unwrap();

        let entry = ConsentEntry {
            hive: RegistryHive::Hkcu,
            device: MediaDevice::Microphone,
            subkey: "C:#Temp#spy.exe".into(),
            is_non_packaged: true,
            app_name: "spy.exe".into(),
            app_path: "C:\\Temp\\spy.exe".into(),
            value: Some("Allow".into()),
            last_used_start: 100,
            last_used_stop: 0,
        };
        let consent = MockConsentBackend::with_entries(vec![entry.clone()]);
        let mc_undo = block_media_app(&gate, now, true, &consent, &entry, None).unwrap();
        undo.push(UndoEntry::MediaConsent(mc_undo));

        assert_eq!(undo.len(), 5);
        assert!(shield.kill_switch_active);

        let count = undo_all_responses(&runner, &consent, &mut shield, &mut undo, None).unwrap();
        assert_eq!(count, 5);
        assert!(undo.is_empty());
        assert!(!shield.kill_switch_active);
        assert_eq!(
            consent.read_value(RegistryHive::Hkcu, MediaDevice::Microphone, true, "C:#Temp#spy.exe").as_deref(),
            Some("Allow")
        );
    }
}
