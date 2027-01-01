use chrono::Utc;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use wraith_core::ai::{
    default_models_dir, parse_and_validate_tool_call, scan_gguf_models, LocalModelEngine,
};
use wraith_core::error::{Result, WraithError};
use wraith_core::firewall::{
    block_ip, rollback_rules, CommandRunner, Direction, MockRunner, RealNetshRunner,
};
use wraith_core::gate::{is_process_admin, parse_duration_secs, require_admin_with, GateMode, ARM_CONFIRM_PHRASE};
use wraith_core::monitor::{capture_snapshot, diff_snapshots, run_self_check};
use wraith_core::shield::{
    apply_shield, assess_network_trust, engage_kill_switch, open_captive_portal_window,
    restore_from_kill_switch, rollback_shield, trust_network, DohResolver, NetworkCategory,
    WifiAuth, WlanInterfaceInfo, DEFAULT_CAPTIVE_PORTAL_SECS,
};
use wraith_core::signing::{
    generate_keypair, sign_release_dir,
};
use wraith_core::state::{default_data_dir, WraithStore};
use wraith_core::triage::triage_file;

pub const PINNED_PUBLIC_KEY_HEX: &str = include_str!("../pinned_release.pub");

fn runner_for(mode: GateMode) -> Box<dyn CommandRunner> {
    if cfg!(windows) && mode == GateMode::Armed {
        Box::new(RealNetshRunner)
    } else {
        Box::new(MockRunner::new())
    }
}

/// Classify commands before opening storage or reading or changing any state.
fn command_requires_admin(args: &[String]) -> bool {
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let sub = args.get(2).map(String::as_str).unwrap_or("");
    matches!(
        (cmd, sub),
        ("gate", "arm")
            | ("firewall", "block")
            | ("firewall", "apply")
            | ("firewall", "rollback")
            | ("shield", "trust")
            | ("shield", "resolver")
            | ("shield", "apply")
            | ("shield", "captive-portal")
            | ("shield", "kill")
            | ("shield", "restore")
            | ("shield", "rollback")
            | ("media", "deny")
            | ("media", "restore")
            | ("response", "isolate")
            | ("response", "kill-connection")
            | ("response", "undo")
    )
}

fn run_cli(args: &[String]) -> Result<String> {
    run_cli_with(args, &is_process_admin, &default_data_dir)
}

fn run_cli_with(
    args: &[String],
    admin_check: &dyn Fn() -> bool,
    data_dir: &dyn Fn() -> PathBuf,
) -> Result<String> {
    if args.len() < 2 {
        return Ok(usage().to_string());
    }
    let cmd = args[1].as_str();
    if command_requires_admin(args) {
        require_admin_with(admin_check)?;
    }
    let data_dir = data_dir();

    match cmd {
        "--help" | "-h" | "help" => Ok(usage().to_string()),
        "status" => {
            let store = WraithStore::open(&data_dir)?;
            let state = store.load_state()?;
            let now = Utc::now();
            let eff = state.gate.effective_mode(now);
            let sc = run_self_check(&data_dir)?;
            let summary = serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "gate_mode": eff,
                "armed_until_utc": state.gate.armed_until_utc,
                "shielded": state.shield_active.shielded,
                "kill_switch_active": state.shield_active.kill_switch_active,
                "doh_resolver": state.shield_config.resolver.label(),
                "trusted_networks": state.shield_config.trusted_networks.len(),
                "firewall_rules": state.firewall_rules.len(),
                "active_model": state.ai.active_model,
                "processes": sc.process_count,
            });
            Ok(serde_json::to_string_pretty(&summary)?)
        }
        "triage" => {
            let target = args
                .get(2)
                .ok_or_else(|| WraithError::Validation("usage: wraith triage <file>".into()))?;
            let rep = triage_file(Path::new(target), None)?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        "monitor" => {
            let sub = args.get(2).map(String::as_str).unwrap_or("selfcheck");
            let store = WraithStore::open(&data_dir)?;
            let mut state = store.load_state()?;
            match sub {
                "selfcheck" => Ok(serde_json::to_string_pretty(&run_self_check(&data_dir)?)?),
                "baseline" => {
                    let paths: Vec<PathBuf> = args[3..].iter().map(PathBuf::from).collect();
                    let refs: Vec<&Path> = paths.iter().map(|p| p.as_path()).collect();
                    let snap = capture_snapshot(&refs);
                    state.baseline = Some(snap.clone());
                    store.save_state(&state)?;
                    let _ = store.audit_log().append("monitor", "baseline", "ok", &format!("files={}", snap.files.len()));
                    Ok(serde_json::to_string_pretty(&snap)?)
                }
                "diff" => {
                    let base = state
                        .baseline
                        .as_ref()
                        .ok_or_else(|| WraithError::Validation("no baseline stored; run 'wraith monitor baseline <files...>' first".into()))?;
                    let paths: Vec<PathBuf> = base.files.keys().map(PathBuf::from).collect();
                    let refs: Vec<&Path> = paths.iter().map(|p| p.as_path()).collect();
                    let cur = capture_snapshot(&refs);
                    let findings = diff_snapshots(base, &cur);
                    Ok(serde_json::to_string_pretty(&findings)?)
                }
                _ => Err(WraithError::Validation("usage: wraith monitor <selfcheck|baseline|diff>".into())),
            }
        }
        "gate" => {
            let sub = args.get(2).map(String::as_str).unwrap_or("status");
            let store = WraithStore::open(&data_dir)?;
            let mut state = store.load_state()?;
            let now = Utc::now();
            match sub {
                "status" => Ok(serde_json::to_string_pretty(&state.gate)?),
                "disarm" => {
                    state.gate.disarm(now, "cli disarm");
                    store.save_state(&state)?;
                    let _ = store.audit_log().append("gate", "disarm", "ok", "disarmed via cli");
                    Ok("DISARMED".into())
                }
                "dryrun" => {
                    state.gate.set_dryrun(now, "cli dryrun");
                    store.save_state(&state)?;
                    let _ = store.audit_log().append("gate", "dryrun", "ok", "dryrun via cli");
                    Ok("DRYRUN".into())
                }
                "arm" => {
                    let dur = args.get(3).map(String::as_str).unwrap_or("30m");
                    let phrase = args.get(4).map(String::as_str).unwrap_or("");
                    let secs = parse_duration_secs(dur)?;
                    let admin = admin_check();
                    state.gate.arm(now, secs, phrase, admin, "cli arm")?;
                    store.save_state(&state)?;
                    let _ = store.audit_log().append("gate", "arm", "ok", &format!("duration={}s", secs));
                    Ok(format!("ARMED for {}s", secs))
                }
                _ => Err(WraithError::Validation(format!(
                    "usage: wraith gate <status|disarm|dryrun|arm <dur> \"{}\">",
                    ARM_CONFIRM_PHRASE
                ))),
            }
        }
        "firewall" => {
            let sub = args.get(2).map(String::as_str).unwrap_or("list");
            let store = WraithStore::open(&data_dir)?;
            let mut state = store.load_state()?;
            let now = Utc::now();
            let eff = state.gate.effective_mode(now);
            let runner = runner_for(eff);
            match sub {
                "list" => Ok(serde_json::to_string_pretty(&state.firewall_rules)?),
                "block" | "apply" => {
                    let ip = args.get(3).ok_or_else(|| WraithError::Validation("usage: wraith firewall block <ip> [in|out]".into()))?;
                    let dir = match args.get(4).map(String::as_str) {
                        Some("in") => Direction::In,
                        _ => Direction::Out,
                    };
                    let rec = block_ip(&state.gate, now, admin_check(), runner.as_ref(), &mut state.firewall_rules, ip, dir)?;
                    store.save_state(&state)?;
                    let _ = store.audit_log().append("firewall", "block", "ok", &format!("{} {}", rec.name, rec.target));
                    Ok(serde_json::to_string_pretty(&rec)?)
                }
                "rollback" => {
                    let removed = rollback_rules(runner.as_ref(), &mut state.firewall_rules)?;
                    store.save_state(&state)?;
                    let _ = store.audit_log().append("firewall", "rollback", "ok", &format!("removed={}", removed.len()));
                    Ok(serde_json::to_string_pretty(&removed)?)
                }
                _ => Err(WraithError::Validation("usage: wraith firewall <list|block|rollback>".into())),
            }
        }
        "shield" => {
            let sub = args.get(2).map(String::as_str).unwrap_or("status");
            let store = WraithStore::open(&data_dir)?;
            let mut state = store.load_state()?;
            let now = Utc::now();
            let eff = state.gate.effective_mode(now);
            let runner = runner_for(eff);
            let audit = store.audit_log();
            match sub {
                "status" => Ok(serde_json::to_string_pretty(&serde_json::json!({
                    "config": state.shield_config,
                    "active": state.shield_active,
                }))?),
                "trust" => {
                    let ssid = args.get(3).ok_or_else(|| WraithError::Validation("usage: wraith shield trust <ssid> <bssid>".into()))?;
                    let bssid = args.get(4).ok_or_else(|| WraithError::Validation("usage: wraith shield trust <ssid> <bssid>".into()))?;
                    trust_network(&mut state.shield_config, ssid, bssid, now);
                    store.save_state(&state)?;
                    let _ = audit.append("shield", "trust_network", "ok", &format!("ssid={} bssid={}", ssid, bssid));
                    Ok(format!("Trusted {} ({})", ssid, bssid))
                }
                "resolver" => {
                    let r = args.get(3).map(String::as_str).unwrap_or("quad9");
                    state.shield_config.resolver = match r.to_ascii_lowercase().as_str() {
                        "cloudflare" | "1.1.1.1" => DohResolver::Cloudflare,
                        _ => DohResolver::Quad9,
                    };
                    store.save_state(&state)?;
                    Ok(format!("Resolver set to {}", state.shield_config.resolver.label()))
                }
                "apply" => {
                    let iface = WlanInterfaceInfo {
                        interface_name: args.get(3).cloned().unwrap_or_else(|| "Wi-Fi".into()),
                        ssid: args.get(4).cloned().unwrap_or_else(|| "PublicWiFi".into()),
                        bssid: args.get(5).cloned().unwrap_or_else(|| "00:00:00:00:00:00".into()),
                        auth: WifiAuth::Open,
                        cipher: "None".into(),
                        category: NetworkCategory::Public,
                        gateway_ip: "192.168.1.1".into(),
                        local_subnet_cidr: "192.168.1.0/24".into(),
                        original_dns: Vec::new(),
                        dhcp_server: Some("192.168.1.1".into()),
                    };
                    let assess = assess_network_trust(&iface, &state.shield_config.trusted_networks);
                    if assess.trusted {
                        return Ok("Network is trusted; shield not required.".into());
                    }
                    let rules = apply_shield(
                        &state.gate,
                        now,
                        admin_check(),
                        &state.shield_config,
                        &iface,
                        false,
                        false,
                        runner.as_ref(),
                        &mut state.shield_active,
                        Some(&audit),
                    )?;
                    store.save_state(&state)?;
                    Ok(serde_json::to_string_pretty(&rules)?)
                }
                "captive-portal" => {
                    let secs = args
                        .get(3)
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(DEFAULT_CAPTIVE_PORTAL_SECS);
                    let until = open_captive_portal_window(
                        &state.gate,
                        now,
                        admin_check(),
                        secs,
                        runner.as_ref(),
                        &mut state.shield_active,
                        Some(&audit),
                    )?;
                    store.save_state(&state)?;
                    Ok(format!("Captive portal port 80 window open until {}", until.to_rfc3339()))
                }
                "kill" => {
                    let added = engage_kill_switch(
                        &state.gate,
                        now,
                        admin_check(),
                        "manual cli kill switch",
                        runner.as_ref(),
                        &mut state.shield_active,
                        Some(&audit),
                    )?;
                    store.save_state(&state)?;
                    Ok(serde_json::to_string_pretty(&added)?)
                }
                "restore" => {
                    let removed = restore_from_kill_switch(runner.as_ref(), &mut state.shield_active, Some(&audit))?;
                    store.save_state(&state)?;
                    Ok(serde_json::to_string_pretty(&removed)?)
                }
                "rollback" => {
                    let removed = rollback_shield(runner.as_ref(), &mut state.shield_active, Some(&audit))?;
                    store.save_state(&state)?;
                    Ok(serde_json::to_string_pretty(&removed)?)
                }
                _ => Err(WraithError::Validation("usage: wraith shield <status|trust|resolver|apply|captive-portal|kill|restore|rollback>".into())),
            }
        }
        "ai" => {
            let sub = args.get(2).map(String::as_str).unwrap_or("models");
            let store = WraithStore::open(&data_dir)?;
            let mut state = store.load_state()?;
            match sub {
                "models" => {
                    let dir = default_models_dir();
                    let models = scan_gguf_models(&dir)?;
                    Ok(serde_json::to_string_pretty(&models)?)
                }
                "switch" => {
                    let id = args.get(3).ok_or_else(|| WraithError::Validation("usage: wraith ai switch <general|qwen15b|model_id>".into()))?;
                    state.ai.active_model = if id == "fast" { "general".into() } else { id.clone() };
                    store.save_state(&state)?;
                    Ok(format!("Active model profile set to '{}'", state.ai.active_model))
                }
                "ask" => {
                    let prompt = args[3..].join(" ");
                    let mut engine = LocalModelEngine::new(state.ai.clone());
                    let raw = engine.query_loopback(&prompt, Utc::now())?;
                    let call = parse_and_validate_tool_call(&raw, Some(&store.audit_log()))?;
                    Ok(serde_json::to_string_pretty(&call)?)
                }
                _ => Err(WraithError::Validation("usage: wraith ai <models|switch|ask>".into())),
            }
        }
        "audit" => {
            let sub = args.get(2).map(String::as_str).unwrap_or("verify");
            let store = WraithStore::open(&data_dir)?;
            let log = store.audit_log();
            match sub {
                "verify" => {
                    let events = log.read_and_verify()?;
                    Ok(format!("AUDIT OK: {} verified hash-chained events", events.len()))
                }
                "tail" => {
                    let n = args.get(3).and_then(|s| s.parse::<usize>().ok()).unwrap_or(10);
                    Ok(serde_json::to_string_pretty(&log.tail(n)?)?)
                }
                _ => Err(WraithError::Validation("usage: wraith audit <verify|tail [n]>".into())),
            }
        }
        "media" => {
            use wraith_core::sentinel::{
                block_media_app, restore_media_app, ConsentStoreBackend, MediaDevice,
                RegistryHive, WindowsConsentBackend,
            };
            use wraith_core::responder::UndoEntry;
            let sub = args.get(2).map(String::as_str).unwrap_or("list");
            match sub {
                "list" => Ok(serde_json::to_string_pretty(&WindowsConsentBackend.snapshot())?),
                "deny" => {
                    let usage = || WraithError::Validation(
                        "usage: wraith media deny <webcam|microphone> <hkcu|hklm> <packaged|nonpackaged> <subkey>".into()
                    );
                    let device = match args.get(3).map(String::as_str) {
                        Some("webcam") => MediaDevice::Webcam,
                        Some("microphone") => MediaDevice::Microphone,
                        _ => return Err(usage()),
                    };
                    let hive = match args.get(4).map(String::as_str) {
                        Some("hkcu") => RegistryHive::Hkcu,
                        Some("hklm") => RegistryHive::Hklm,
                        _ => return Err(usage()),
                    };
                    let non_packaged = match args.get(5).map(String::as_str) {
                        Some("packaged") => false,
                        Some("nonpackaged") => true,
                        _ => return Err(usage()),
                    };
                    let subkey = args.get(6).ok_or_else(usage)?;
                    let store = WraithStore::open(&data_dir)?;
                    let mut state = store.load_state()?;
                    let entry = WindowsConsentBackend.snapshot().into_iter().find(|e| {
                        e.device == device && e.hive == hive
                            && e.is_non_packaged == non_packaged && &e.subkey == subkey
                    }).ok_or_else(|| WraithError::Validation("media entry not found; see 'wraith media list'".into()))?;
                    let now = Utc::now();
                    let mode = state.gate.effective_mode(now);
                    let audit = store.audit_log();
                    let undo = block_media_app(&state.gate, now, admin_check(), &WindowsConsentBackend, &entry, Some(&audit))?;
                    if mode == GateMode::Armed {
                        state.undo_stack.push(UndoEntry::MediaConsent(undo.clone()));
                        store.save_state(&state)?;
                        Ok(serde_json::to_string_pretty(&serde_json::json!({
                            "denied": entry.app_name,
                            "restore_index": state.undo_stack.len(),
                        }))?)
                    } else {
                        Ok(format!("DRYRUN: would deny {:?} for {}", device, entry.app_name))
                    }
                }
                "restore" => {
                    let index = args.get(3).and_then(|s| s.parse::<usize>().ok())
                        .filter(|n| *n > 0)
                        .ok_or_else(|| WraithError::Validation("usage: wraith media restore <index>".into()))?;
                    let store = WraithStore::open(&data_dir)?;
                    let mut state = store.load_state()?;
                    let Some(UndoEntry::MediaConsent(undo)) = state.undo_stack.get(index - 1).cloned() else {
                        return Err(WraithError::Validation("that undo entry is not a camera/microphone change".into()));
                    };
                    let audit = store.audit_log();
                    restore_media_app(&WindowsConsentBackend, &undo, Some(&audit))?;
                    state.undo_stack.remove(index - 1);
                    store.save_state(&state)?;
                    Ok("Camera/microphone consent restored.".into())
                }
                _ => Err(WraithError::Validation("usage: wraith media <list|deny ...|restore <index>>".into())),
            }
        }
        "response" => {
            use wraith_core::responder::{isolate_process, undo_all_responses, UndoEntry};
            let sub = args.get(2).map(String::as_str).unwrap_or("list");
            if !matches!(sub, "list" | "isolate" | "kill-connection" | "undo") {
                return Err(WraithError::Validation("usage: wraith response <list|isolate <program>|kill-connection ...|undo>".into()));
            }
            let store = WraithStore::open(&data_dir)?;
            let mut state = store.load_state()?;
            let now = Utc::now();
            let mode = state.gate.effective_mode(now);
            let audit = store.audit_log();
            match sub {
                "list" => Ok(serde_json::to_string_pretty(&serde_json::json!({
                    "rules": state.response_rules,
                    "undo": state.undo_stack,
                }))?),
                "isolate" => {
                    let program = args.get(3).ok_or_else(|| WraithError::Validation("usage: wraith response isolate <program>".into()))?;
                    let runner = runner_for(mode);
                    let before = state.undo_stack.len();
                    let result = isolate_process(&state.gate, now, admin_check(), runner.as_ref(), program, &mut state.undo_stack, Some(&audit));
                    if result.is_ok() || state.undo_stack.len() != before {
                        store.save_state(&state)?;
                    }
                    Ok(serde_json::to_string_pretty(&result?)?)
                }
                "kill-connection" => {
                    let usage = || WraithError::Validation(
                        "usage: wraith response kill-connection <local-ipv4> <local-port> <remote-ipv4> <remote-port>".into()
                    );
                    if args.len() != 7 {
                        return Err(usage());
                    }
                    let local_port = args[4].parse::<u16>().map_err(|_| usage())?;
                    let remote_port = args[6].parse::<u16>().map_err(|_| usage())?;
                    let runner = runner_for(mode);
                    let windows = wraith_core::exfil::WindowsTcpKiller;
                    let mock = wraith_core::exfil::MockTcpKiller::default();
                    let killer: &dyn wraith_core::exfil::TcpKiller =
                        if cfg!(windows) && mode == GateMode::Armed { &windows } else { &mock };
                    let undo = wraith_core::exfil::kill_connection_and_block(
                        &state.gate, now, admin_check(), killer, runner.as_ref(),
                        &args[3], local_port, &args[5], remote_port, Some(&audit),
                    )?;
                    if mode == GateMode::Armed {
                        state.undo_stack.push(UndoEntry::KillConnection(undo.clone()));
                        store.save_state(&state)?;
                    }
                    Ok(serde_json::to_string_pretty(&undo)?)
                }
                "undo" => {
                    let runner: Box<dyn CommandRunner> = if cfg!(windows) {
                        Box::new(RealNetshRunner)
                    } else {
                        Box::new(MockRunner::new())
                    };
                    let result = undo_all_responses(
                        runner.as_ref(),
                        &wraith_core::sentinel::WindowsConsentBackend,
                        &mut state.shield_active,
                        &mut state.undo_stack,
                        Some(&audit),
                    );
                    store.save_state(&state)?;
                    Ok(format!("Undid {} WRAITH response(s).", result?))
                }
                _ => unreachable!(),
            }
        }
        "keygen" => {
            let priv_p = args.get(2).ok_or_else(|| WraithError::Validation("usage: wraith keygen <priv_path> <pub_path>".into()))?;
            let pub_p = args.get(3).ok_or_else(|| WraithError::Validation("usage: wraith keygen <priv_path> <pub_path>".into()))?;
            let (_, pub_hex) = generate_keypair(Path::new(priv_p), Path::new(pub_p))?;
            Ok(format!("Generated Ed25519 keypair. Public key: {}", pub_hex))
        }
        "sign" => {
            if args.len() < 6 {
                return Err(WraithError::Validation(
                    "usage: wraith sign <release_dir> <priv_key_path> <manifest_out> <file1> [file2...]".into(),
                ));
            }
            let rel_dir = Path::new(&args[2]);
            let priv_key = Path::new(&args[3]);
            let manifest_out = Path::new(&args[4]);
            let files: Vec<&str> = args[5..].iter().map(String::as_str).collect();
            let manifest = sign_release_dir(rel_dir, &files, env!("CARGO_PKG_VERSION"), priv_key)?;
            fs::write(manifest_out, serde_json::to_string_pretty(&manifest)?)?;
            Ok(format!("Signed {} files -> {}", files.len(), manifest_out.display()))
        }
        "verify" => {
            let manifest_path = args
                .get(2)
                .ok_or_else(|| WraithError::Validation("usage: wraith verify <manifest.json> [pinned_pub_hex]".into()))?;
            let mp = Path::new(manifest_path);
            let pinned = args
                .get(3)
                .map(String::as_str)
                .unwrap_or_else(|| PINNED_PUBLIC_KEY_HEX.trim());
            let manifest = wraith_core::signing::verify_release_file(mp, pinned)?;
            Ok(format!(
                "VERIFIED OK: {} files matched Ed25519 signature + SHA-256 manifest",
                manifest.files.len()
            ))
        }
        _ => Err(WraithError::Validation(format!("unknown command '{}'\n{}", cmd, usage()))),
    }
}

fn usage() -> &'static str {
    "WRAITH (Rust Edition)\n\
     Commands:\n\
       wraith status\n\
       wraith triage <file>\n\
       wraith monitor <selfcheck|baseline <files...>|diff>\n\
       wraith gate <status|disarm|dryrun|arm <dur> <phrase>>\n\
       wraith firewall <list|block <ip> [in|out]|rollback>\n\
       wraith shield <status|trust <ssid> <bssid>|resolver <quad9|cloudflare>|apply|captive-portal [secs]|kill|restore|rollback>\n\
       wraith ai <models|switch <id>|ask <prompt>>\n\
       wraith audit <verify|tail [n]>\n\
       wraith media <list|deny <webcam|microphone> <hkcu|hklm> <packaged|nonpackaged> <subkey>|restore <index>>\n\
       wraith response <list|isolate <program>|kill-connection <local-ipv4> <local-port> <remote-ipv4> <remote-port>|undo>\n\
       wraith verify <manifest.json> [pinned_pub_hex]"
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match run_cli(&args) {
        Ok(out) => println!("{}", out),
        Err(e) => {
            eprintln!("error: {}", e);
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_help_and_status_work() {
        let help = run_cli(&["wraith".into(), "--help".into()]).unwrap();
        assert!(help.contains("WRAITH (Rust Edition)"));
    }

    const ADMIN_COMMANDS: &[&[&str]] = &[
        &["gate", "arm", "30m", ARM_CONFIRM_PHRASE],
        &["firewall", "block", "192.0.2.1"],
        &["firewall", "apply", "192.0.2.1"],
        &["firewall", "rollback"],
        &["shield", "apply"],
        &["shield", "rollback"],
        &["shield", "kill"],
        &["shield", "restore"],
        &["shield", "captive-portal"],
        &["shield", "trust", "test-ssid", "00:00:00:00:00:00"],
        &["shield", "resolver", "quad9"],
        &["media", "deny", "webcam", "hkcu", "nonpackaged", "C:#app.exe"],
        &["media", "deny", "microphone", "hkcu", "nonpackaged", "C:#app.exe"],
        &["media", "restore", "1"],
        &["response", "isolate", "C:\\app.exe"],
        &["response", "kill-connection", "192.0.2.2", "1234", "192.0.2.1", "443"],
        &["response", "undo"],
    ];

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static N: AtomicUsize = AtomicUsize::new(0);
            let p = env::temp_dir().join(format!(
                "wraith_cli_{}_{}_{}",
                std::process::id(),
                Utc::now().timestamp_nanos_opt().unwrap_or_default(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn argv(parts: &[&str]) -> Vec<String> {
        std::iter::once("wraith").chain(parts.iter().copied()).map(String::from).collect()
    }

    #[test]
    fn system_changing_commands_refuse_non_admin_before_touching_storage() {
        use std::cell::Cell;
        for command in ADMIN_COMMANDS {
            let args = argv(command);
            assert!(command_requires_admin(&args), "{:?}", command);
            let checks = Cell::new(0);
            let check = || { checks.set(checks.get() + 1); false };
            let err = run_cli_with(&args, &check, &|| panic!("storage accessed before admin check")).unwrap_err();
            assert!(matches!(err, WraithError::AdminRequired), "{:?}", command);
            assert_eq!(err.to_string(), "Run as administrator for this.");
            assert_eq!(checks.get(), 1);
        }
    }

    #[test]
    fn read_only_commands_work_without_admin() {
        let t = Temp::new();
        let data = t.0.join("data");
        let sample = t.0.join("sample.txt");
        fs::write(&sample, b"sample").unwrap();

        let release = t.0.join("release");
        fs::create_dir_all(&release).unwrap();
        fs::write(release.join("file.txt"), b"release").unwrap();
        let key = t.0.join("test.key");
        let (_, public) = generate_keypair(&key, &t.0.join("test.pub")).unwrap();
        let manifest = sign_release_dir(&release, &["file.txt"], "0.1.0", &key).unwrap();
        let manifest_path = release.join("release-manifest.json");
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();

        let store = WraithStore::open(&data).unwrap();
        let mut state = store.load_state().unwrap();
        state.baseline = Some(capture_snapshot(&[&sample]));
        store.save_state(&state).unwrap();
        let before = fs::read(store.state_path()).unwrap();

        let triage_args = ["triage", sample.to_str().unwrap()];
        let verify_args = ["verify", manifest_path.to_str().unwrap(), public.as_str()];
        let commands: Vec<&[&str]> = vec![
            &["help"], &["--help"], &["-h"],
            &["status"], &triage_args,
            &["monitor", "selfcheck"], &["monitor", "diff"],
            &["gate", "status"], &["gate"],
            &["firewall", "list"], &["firewall"],
            &["shield", "status"], &["shield"],
            &["ai", "models"], &["audit", "verify"], &["audit", "tail"],
            &["media", "list"], &["response", "list"],
            &verify_args,
        ];
        for command in commands {
            let args = argv(command);
            assert!(!command_requires_admin(&args), "{:?}", command);
            let result = run_cli_with(&args, &|| panic!("read-only command checked admin: {:?}", command), &|| data.clone());
            assert!(result.is_ok(), "{:?}: {:?}", command, result);
        }
        assert!(run_cli_with(&argv(&[]), &|| panic!("help checked admin"), &|| data.clone()).is_ok());
        assert!(!command_requires_admin(&argv(&["ai", "ask", "status"])));
        assert_eq!(fs::read(store.state_path()).unwrap(), before);
    }

    #[test]
    fn elevated_commands_still_require_confirmation_and_armed_gate() {
        use std::cell::Cell;
        let t = Temp::new();
        let data = t.0.join("data");
        // Use incomplete or disarmed commands so the elevated test cannot change the host.
        let checks = Cell::new(0);
        let admin = || { checks.set(checks.get() + 1); true };
        for command in ADMIN_COMMANDS {
            if command[0] == "response" && command[1] == "undo" {
                continue;
            }
            checks.set(0);
            let args = argv(&command[..2]);
            let result = run_cli_with(&args, &admin, &|| data.clone());
            assert!(checks.get() >= 1, "{:?}", command);
            assert!(!matches!(result, Err(WraithError::AdminRequired)), "{:?}", command);
        }
        let undone = run_cli_with(&argv(&["response", "undo"]), &admin, &|| data.clone());
        assert!(undone.is_ok(), "{:?}", undone);
        let bad = run_cli_with(&argv(&["gate", "arm", "30m", "wrong"]), &|| true, &|| data.clone());
        assert!(matches!(bad, Err(WraithError::Refused(m)) if m.contains("confirmation phrase mismatch")));
        let disarmed = run_cli_with(&argv(&["firewall", "block", "192.0.2.1"]), &|| true, &|| data.clone());
        assert!(matches!(disarmed, Err(WraithError::Refused(m)) if m.contains("DISARMED")));
        assert!(run_cli_with(&argv(&["gate", "arm", "30m", ARM_CONFIRM_PHRASE]), &|| true, &|| data.clone()).is_ok());
    }

    #[test]
    fn saved_armed_state_does_not_bypass_admin_check() {
        let t = Temp::new();
        let data = t.0.join("data");
        let store = WraithStore::open(&data).unwrap();
        let mut state = store.load_state().unwrap();
        state.gate.arm(Utc::now(), 600, ARM_CONFIRM_PHRASE, true, "test").unwrap();
        store.save_state(&state).unwrap();
        let before = fs::read(store.state_path()).unwrap();
        for command in ADMIN_COMMANDS {
            let result = run_cli_with(&argv(command), &|| false, &|| data.clone());
            assert!(matches!(result, Err(WraithError::AdminRequired)), "{:?}", command);
        }
        assert_eq!(fs::read(store.state_path()).unwrap(), before);
    }
}
