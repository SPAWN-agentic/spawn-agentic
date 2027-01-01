use crate::ai::AiSettings;
use crate::audit::AuditLog;
use crate::crypto::{load_encrypted_json, save_encrypted_json, LocalKeyStore};
use crate::error::Result;
use crate::firewall::RecordedRule;
use crate::gate::GateState;
use crate::monitor::HostSnapshot;
use crate::permissions::PermissionTable;
use crate::responder::{ResponseRule, UndoEntry};
use crate::shield::{ShieldActiveState, ShieldConfig};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppState {
    pub gate: GateState,
    pub permissions: PermissionTable,
    pub firewall_rules: Vec<RecordedRule>,
    pub shield_config: ShieldConfig,
    pub shield_active: ShieldActiveState,
    pub ai: AiSettings,
    pub baseline: Option<HostSnapshot>,
    #[serde(default)]
    pub response_rules: Vec<ResponseRule>,
    #[serde(default)]
    pub undo_stack: Vec<UndoEntry>,
}

pub struct WraithStore {
    pub data_dir: PathBuf,
    key: [u8; 32],
}

impl WraithStore {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = data_dir.as_ref().to_path_buf();
        let ks = LocalKeyStore::new(&dir);
        let key = ks.load_or_create_key()?;
        Ok(Self { data_dir: dir, key })
    }

    pub fn state_path(&self) -> PathBuf {
        self.data_dir.join("state.enc")
    }

    pub fn audit_log(&self) -> AuditLog {
        AuditLog::new(self.data_dir.join("audit.log.enc"), self.key)
    }

    pub fn load_state(&self) -> Result<AppState> {
        let p = self.state_path();
        if !p.exists() {
            return Ok(AppState::default());
        }
        load_encrypted_json(&self.key, &p)
    }

    pub fn save_state(&self, state: &AppState) -> Result<()> {
        save_encrypted_json(&self.key, &self.state_path(), state)
    }
}

pub fn default_data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("WRAITH_DATA_DIR") {
        if !d.trim().is_empty() {
            return PathBuf::from(d);
        }
    }
    if let Ok(up) = std::env::var("USERPROFILE") {
        return PathBuf::from(up).join(".wraith");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".wraith");
    }
    PathBuf::from(".wraith")
}
