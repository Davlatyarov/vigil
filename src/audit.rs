//! Windows file auditing: switching it on for the guarded folders and putting it back afterwards.

use crate::storage::write_atomic;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows_sys::core::GUID;
use windows_sys::Win32::Security::Authentication::Identity::{
    AuditFree, AuditQuerySystemPolicy, AUDIT_POLICY_INFORMATION,
};

/// "Object Access: File System"
const FILE_SYSTEM_AUDIT: &str = "{0CCE921D-69AE-11D9-BED3-505054503030}";
const FILE_SYSTEM_AUDIT_GUID: GUID = GUID::from_u128(0x0CCE921D_69AE_11D9_BED3_505054503030);
const POLICY_AUDIT_EVENT_SUCCESS: u32 = 1;

/// What has to be undone. Kept in a file, so that it survives a crash or a power loss.
#[derive(Default, Serialize, Deserialize)]
struct Undo {
    /// Auditing of file access was off before Vigil switched it on.
    policy_was_off: bool,
    dirs: Vec<PathBuf>,
}

pub struct AuditSwitch {
    file: PathBuf,
    undo: Undo,
}

impl AuditSwitch {
    /// Continues with the record of an earlier run if there is one: what Windows reports now
    /// would be our own setting then.
    pub fn open(base_dir: &Path) -> Self {
        let file = base_dir.join("audit-restore.toml");
        let undo = fs::read_to_string(&file).ok().and_then(|raw| toml::from_str(&raw).ok());
        Self { file, undo: undo.unwrap_or_default() }
    }

    fn save(&self) {
        if let Ok(text) = toml::to_string(&self.undo) {
            let _ = write_atomic(&self.file, &text);
        }
    }

    pub fn enable_policy(&mut self) -> bool {
        if file_audit_enabled() == Some(false) {
            self.undo.policy_was_off = true;
            // Before the change, not after it.
            self.save();
        }
        set_policy(true)
    }

    /// Returns for every folder whether Windows now logs reads in it.
    pub fn add_rules(&mut self, dirs: &[PathBuf]) -> Vec<bool> {
        let recorded = self.undo.dirs.clone();
        self.undo.dirs.extend(dirs.iter().filter(|d| !recorded.contains(d)).cloned());
        self.save();
        let results = change_rules(dirs, true);
        // Somebody else's rule was there already: not ours to remove later.
        let foreign: Vec<&PathBuf> = dirs
            .iter()
            .zip(&results)
            .filter(|(dir, result)| **result == RuleChange::AlreadyThere && !recorded.contains(dir))
            .map(|(dir, _)| dir)
            .collect();
        if !foreign.is_empty() {
            self.undo.dirs.retain(|d| !foreign.contains(&d));
            self.save();
        }
        results.iter().map(|result| *result != RuleChange::Failed).collect()
    }

    pub fn remove_rules(&mut self, dirs: &[PathBuf]) {
        // A deleted folder took its rule along.
        let present: Vec<PathBuf> = dirs.iter().filter(|d| d.exists()).cloned().collect();
        let done = change_rules(&present, false);
        let failed: Vec<&PathBuf> =
            present.iter().zip(done).filter(|(_, result)| *result == RuleChange::Failed).map(|(dir, _)| dir).collect();
        self.undo.dirs.retain(|d| !dirs.contains(d) || failed.contains(&d));
        self.save();
    }

    /// Puts everything back. What fails stays in the record for the next elevated start.
    pub fn restore(&mut self) {
        if !self.file.exists() {
            return;
        }
        let dirs = self.undo.dirs.clone();
        self.remove_rules(&dirs);
        if self.undo.policy_was_off && set_policy(false) {
            self.undo.policy_was_off = false;
            self.save();
        }
        if self.undo.dirs.is_empty() && !self.undo.policy_was_off {
            let _ = fs::remove_file(&self.file);
        }
    }
}

/// `None` without admin rights.
fn file_audit_enabled() -> Option<bool> {
    unsafe {
        let mut info: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
        if AuditQuerySystemPolicy(&FILE_SYSTEM_AUDIT_GUID, 1, &mut info) == 0 || info.is_null() {
            return None;
        }
        let on = (*info).AuditingInformation & POLICY_AUDIT_EVENT_SUCCESS != 0;
        AuditFree(info as *const _);
        Some(on)
    }
}

fn set_policy(on: bool) -> bool {
    Command::new("auditpol.exe")
        .creation_flags(0x0800_0000)
        .args(["/set", &format!("/subcategory:{FILE_SYSTEM_AUDIT}")])
        .arg(if on { "/success:enable" } else { "/success:disable" })
        .output()
        .is_ok_and(|out| out.status.success())
}

#[derive(Clone, Copy, PartialEq)]
enum RuleChange {
    Done,
    AlreadyThere,
    Failed,
}

/// Adds or removes "log every read by anyone", leaving other rules and permissions alone.
fn change_rules(dirs: &[PathBuf], add: bool) -> Vec<RuleChange> {
    if dirs.is_empty() {
        return Vec::new();
    }
    let list: Vec<String> =
        dirs.iter().map(|d| format!("'{}'", d.to_string_lossy().replace('\'', "''"))).collect();
    let change = if add {
        "$had = @($acl.GetAuditRules($true, $false, $sid.GetType()) | Where-Object { \
         $_.IdentityReference -eq $sid -and ($_.AuditFlags -band 1) -and \
         ($_.FileSystemRights -band 1) -and $_.InheritanceFlags -eq 3 -and $_.PropagationFlags -eq 0 }).Count; \
         if ($had) { 'had'; continue }; $acl.AddAuditRule($rule)"
    } else {
        "[void]$acl.RemoveAuditRule($rule)"
    };
    let script = format!(
        "$ErrorActionPreference = 'Stop'; \
         $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0'); \
         $rule = New-Object System.Security.AccessControl.FileSystemAuditRule($sid, 'ReadData', 'ContainerInherit,ObjectInherit', 'None', 'Success'); \
         foreach ($p in @({})) {{ try {{ \
         $acl = [System.IO.Directory]::GetAccessControl($p, 'Audit'); \
         {change}; \
         [System.IO.Directory]::SetAccessControl($p, $acl); 'ok' }} catch {{ 'fail' }} }}",
        list.join(",")
    );
    let output = Command::new("powershell.exe")
        .creation_flags(0x0800_0000)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        .unwrap_or_default();
    let mut lines = output.lines().map(|line| match line.trim() {
        "ok" => RuleChange::Done,
        "had" => RuleChange::AlreadyThere,
        _ => RuleChange::Failed,
    });
    dirs.iter().map(|_| lines.next().unwrap_or(RuleChange::Failed)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_count(dir: &Path) -> String {
        let script = format!(
            "@([System.IO.Directory]::GetAccessControl('{}', 'Audit').GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier])).Count",
            dir.to_string_lossy().replace('\'', "''")
        );
        let out = Command::new("powershell.exe")
            .creation_flags(0x0800_0000)
            .args(["-NoProfile", "-Command", &script])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    #[ignore = "needs admin rights; briefly changes the audit policy and puts it back"]
    fn auditing_is_put_back_after_a_restart() {
        let dir = std::env::temp_dir().join(format!("vigil-audit-{}", std::process::id()));
        let guarded = dir.join("it's guarded");
        fs::create_dir_all(&guarded).unwrap();
        let before = file_audit_enabled().expect("run as administrator");

        let mut audit = AuditSwitch::open(&dir);
        assert!(audit.enable_policy());
        assert_eq!(audit.add_rules(&[guarded.clone()]), [true]);
        assert_eq!(file_audit_enabled(), Some(true));
        assert_eq!(rule_count(&guarded), "1");

        // As if Vigil had crashed here: a new run must still know the original state.
        let mut audit = AuditSwitch::open(&dir);
        assert!(audit.enable_policy());
        audit.restore();
        assert_eq!(file_audit_enabled(), Some(before));
        assert_eq!(rule_count(&guarded), "0");
        assert!(!dir.join("audit-restore.toml").exists());

        // A rule that was there before Vigil stays.
        assert!(change_rules(&[guarded.clone()], true) == [RuleChange::Done]);
        let mut audit = AuditSwitch::open(&dir);
        assert_eq!(audit.add_rules(&[guarded.clone()]), [true]);
        audit.restore();
        assert_eq!(rule_count(&guarded), "1");
        fs::remove_dir_all(&dir).unwrap();
    }
}
