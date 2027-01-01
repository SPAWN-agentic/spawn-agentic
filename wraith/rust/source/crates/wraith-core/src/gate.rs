use crate::error::{Result, WraithError};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

pub const MAX_ARM_SECONDS: i64 = 24 * 60 * 60;
pub const ARM_CONFIRM_PHRASE: &str = "I AUTHORIZE WRAITH LOCAL DEFENSE";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GateMode {
    Disarmed,
    DryRun,
    Armed,
}

impl Default for GateMode {
    fn default() -> Self {
        Self::Disarmed
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateState {
    pub mode: GateMode,
    pub armed_until_utc: Option<DateTime<Utc>>,
    pub last_changed_utc: DateTime<Utc>,
    pub reason: String,
}

impl Default for GateState {
    fn default() -> Self {
        Self {
            mode: GateMode::Disarmed,
            armed_until_utc: None,
            last_changed_utc: Utc::now(),
            reason: "initial state".into(),
        }
    }
}

/// Parse durations like "2h", "30m", "45s", or "1h30m".
pub fn parse_duration_secs(text: &str) -> Result<i64> {
    let raw = text.trim().to_ascii_lowercase();
    if raw.is_empty() {
        return Err(WraithError::Validation("empty duration".into()));
    }
    let mut total: i64 = 0;
    let mut num = String::new();
    let mut seen_unit = false;
    for ch in raw.chars() {
        if ch.is_ascii_digit() {
            num.push(ch);
        } else {
            if num.is_empty() {
                return Err(WraithError::Validation(format!("invalid duration '{}'", text)));
            }
            let val: i64 = num
                .parse()
                .map_err(|_| WraithError::Validation(format!("duration overflow '{}'", text)))?;
            num.clear();
            let mult = match ch {
                'h' => 3600,
                'm' => 60,
                's' => 1,
                _ => return Err(WraithError::Validation(format!("invalid unit '{}' in duration", ch))),
            };
            total = total
                .checked_add(val * mult)
                .ok_or_else(|| WraithError::Validation("duration overflow".into()))?;
            seen_unit = true;
        }
    }
    if !num.is_empty() || !seen_unit || total <= 0 {
        return Err(WraithError::Validation(format!(
            "duration must look like 2h, 30m, or 45s (got '{}')",
            text
        )));
    }
    if total > MAX_ARM_SECONDS {
        return Err(WraithError::Validation(format!(
            "duration exceeds max 24h ({}s)",
            MAX_ARM_SECONDS
        )));
    }
    Ok(total)
}

impl GateState {
    /// Effective mode accounting for TTL expiry (expired ARMED falls back to DISARMED).
    pub fn effective_mode(&self, now: DateTime<Utc>) -> GateMode {
        match self.mode {
            GateMode::Armed => match self.armed_until_utc {
                Some(until) if now < until => GateMode::Armed,
                _ => GateMode::Disarmed,
            },
            other => other,
        }
    }

    pub fn disarm(&mut self, now: DateTime<Utc>, reason: &str) {
        self.mode = GateMode::Disarmed;
        self.armed_until_utc = None;
        self.last_changed_utc = now;
        self.reason = reason.to_string();
    }

    pub fn set_dryrun(&mut self, now: DateTime<Utc>, reason: &str) {
        self.mode = GateMode::DryRun;
        self.armed_until_utc = None;
        self.last_changed_utc = now;
        self.reason = reason.to_string();
    }

    /// Arm WRAITH for local defensive actions. Requires explicit confirmation phrase,
    /// administrator privileges, and bounded TTL (<= 24h). Never callable by AI.
    pub fn arm(
        &mut self,
        now: DateTime<Utc>,
        duration_secs: i64,
        confirmation_phrase: &str,
        is_admin: bool,
        reason: &str,
    ) -> Result<()> {
        if !is_admin {
            return Err(WraithError::Refused(
                "administrator privileges required to arm live defense".into(),
            ));
        }
        if confirmation_phrase.trim() != ARM_CONFIRM_PHRASE {
            return Err(WraithError::Refused(format!(
                "confirmation phrase mismatch (expected '{}')",
                ARM_CONFIRM_PHRASE
            )));
        }
        if duration_secs <= 0 || duration_secs > MAX_ARM_SECONDS {
            return Err(WraithError::Validation(format!(
                "arm duration must be between 1s and {}s",
                MAX_ARM_SECONDS
            )));
        }
        self.mode = GateMode::Armed;
        self.armed_until_utc = Some(now + Duration::seconds(duration_secs));
        self.last_changed_utc = now;
        self.reason = reason.to_string();
        Ok(())
    }

    /// Require that WRAITH is either ARMED (live) or DRYRUN (simulated) before running defense.
    pub fn require_defense_ready(&self, now: DateTime<Utc>, is_admin: bool) -> Result<GateMode> {
        let eff = self.effective_mode(now);
        match eff {
            GateMode::Disarmed => Err(WraithError::Refused(
                "WRAITH is DISARMED; arm or switch to DRYRUN first".into(),
            )),
            GateMode::DryRun => Ok(GateMode::DryRun),
            GateMode::Armed => {
                if !is_admin {
                    return Err(WraithError::Refused(
                        "WRAITH is ARMED but process lacks administrator privileges".into(),
                    ));
                }
                Ok(GateMode::Armed)
            }
        }
    }
}

pub const ADMIN_REQUIRED_MESSAGE: &str = "Run as administrator for this.";

/// Additional privilege check. Existing DISARMED/DRYRUN/ARMED gates remain unchanged.
pub fn require_admin_with(check: &dyn Fn() -> bool) -> Result<()> {
    if check() {
        Ok(())
    } else {
        Err(WraithError::AdminRequired)
    }
}

/// Real OS admin check.
#[cfg(windows)]
pub fn is_process_admin() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_process_admin() -> bool {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() == 0 }
}

#[cfg(test)]
mod tests {
use super::*;

    #[test]
    fn gate_defaults_to_disarmed() {

 let g=GateState::default(); let n=Utc::now();
 assert_eq!(g.effective_mode(n),GateMode::Disarmed);
 assert!(g.require_defense_ready(n,true).is_err());

    }

    #[test]
    fn gate_rejects_wrong_confirmation_phrase() {

 let mut g=GateState::default(); let n=Utc::now();
 assert!(g.arm(n,600,"wrong phrase",true,"test").is_err());
 assert_eq!(g.effective_mode(n),GateMode::Disarmed);

    }

    #[test]
    fn gate_rejects_arming_without_admin() {

 let mut g=GateState::default();
 assert!(g.arm(Utc::now(),600,ARM_CONFIRM_PHRASE,false,"test").is_err());

    }

    #[test]
    fn gate_arms_with_confirmation_and_admin() {

 let mut g=GateState::default(); let n=Utc::now();
 g.arm(n,600,ARM_CONFIRM_PHRASE,true,"test").unwrap();
 assert_eq!(g.require_defense_ready(n,true).unwrap(),GateMode::Armed);

    }

    #[test]
    fn gate_armed_mode_still_requires_admin() {

 let mut g=GateState::default(); let n=Utc::now();
 g.arm(n,600,ARM_CONFIRM_PHRASE,true,"test").unwrap();
 assert!(g.require_defense_ready(n,false).is_err());

    }

    #[test]
    fn gate_expires_after_ttl() {

 let mut g=GateState::default(); let n=Utc::now();
 g.arm(n,600,ARM_CONFIRM_PHRASE,true,"test").unwrap();
 assert_eq!(g.effective_mode(n+Duration::seconds(600)),GateMode::Disarmed);

    }

    #[test]
    fn gate_dryrun_does_not_require_admin() {

 let mut g=GateState::default(); let n=Utc::now(); g.set_dryrun(n,"test");
 assert_eq!(g.require_defense_ready(n,false).unwrap(),GateMode::DryRun);

    }

    #[test]
    fn gate_disarm_clears_armed_state() {

 let mut g=GateState::default(); let n=Utc::now();
 g.arm(n,600,ARM_CONFIRM_PHRASE,true,"test").unwrap(); g.disarm(n,"test");
 assert_eq!(g.effective_mode(n),GateMode::Disarmed); assert!(g.armed_until_utc.is_none());

    }

    #[test]
    fn gate_rejects_duration_over_24_hours() {

 let mut g=GateState::default();
 assert!(g.arm(Utc::now(),MAX_ARM_SECONDS+1,ARM_CONFIRM_PHRASE,true,"test").is_err());

    }

    #[test]
    fn duration_parses_combined_units() {

 assert_eq!(parse_duration_secs("1h30m15s").unwrap(),5415);

    }

    #[test]
    fn duration_rejects_invalid_or_excessive_values() {

 // malformed
 assert!(parse_duration_secs("abc").is_err());

    }

    #[test]
    fn duration_rejects_zero() {

 assert!(parse_duration_secs("0s").is_err());

    }

    #[test]
    fn duration_rejects_over_limit() {

 assert!(parse_duration_secs("25h").is_err());

    }
}
