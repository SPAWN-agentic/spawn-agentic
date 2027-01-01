use crate::error::{Result, WraithError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Default-deny permission table. Absence of a grant is denial.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PermissionTable {
    pub grants: BTreeMap<String, BTreeSet<String>>,
}

impl PermissionTable {
    pub fn grant(&mut self, module: &str, perm: &str) {
        self.grants
            .entry(module.to_string())
            .or_default()
            .insert(perm.to_string());
    }

    pub fn revoke(&mut self, module: &str, perm: &str) {
        if let Some(set) = self.grants.get_mut(module) {
            set.remove(perm);
        }
    }

    pub fn check(&self, module: &str, required: &[&str]) -> Result<()> {
        let granted = self.grants.get(module);
        for req in required {
            let ok = granted.map(|s| s.contains(*req)).unwrap_or(false);
            if !ok {
                return Err(WraithError::PermissionDenied(format!(
                    "module '{}' lacks required permission '{}'",
                    module, req
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
use super::*;

    #[test]
    fn permissions_default_deny() {

 assert!(PermissionTable::default().check("files",&["read_fs"]).is_err());

    }

    #[test]
    fn permissions_allow_granted_operation() {

 let mut p=PermissionTable::default(); p.grant("files","read_fs");
 assert!(p.check("files",&["read_fs"]).is_ok());

    }

    #[test]
    fn permissions_revoke_removes_access() {

 let mut p=PermissionTable::default(); p.grant("files","read_fs"); p.revoke("files","read_fs");
 assert!(p.check("files",&["read_fs"]).is_err());

    }

    #[test]
    fn permissions_do_not_transfer_between_modules() {

 let mut p=PermissionTable::default(); p.grant("files","read_fs");
 assert!(p.check("network",&["read_fs"]).is_err());

    }
}
