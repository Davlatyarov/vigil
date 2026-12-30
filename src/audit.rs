//! Windows file auditing: switching it on for the guarded folders and putting it back afterwards.

use crate::sacl::{self, Added};
use crate::storage::write_atomic;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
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
    /// Folders, and single files of browsers.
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
        let file = crate::folders::data(base_dir).join(crate::folders::AUDIT);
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
        let results: Vec<_> = dirs.iter().map(|dir| sacl::add_rule(dir)).collect();
        // Somebody else's rule was there already: not ours to remove later.
        let foreign = |dir: &PathBuf| {
            !recorded.contains(dir)
                && dirs.iter().zip(&results).any(|(d, r)| d == dir && matches!(r, Ok(Added::AlreadyThere)))
        };
        self.undo.dirs.retain(|dir| !foreign(dir));
        self.save();
        results.iter().map(|result| result.is_ok()).collect()
    }

    pub fn remove_rules(&mut self, dirs: &[PathBuf]) {
        // A deleted folder took its rule along.
        let failed: Vec<&PathBuf> =
            dirs.iter().filter(|dir| dir.exists() && sacl::remove_rule(dir).is_err()).collect();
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

/// Makes sure that each of these files still has its own rule; a file that the program replaced has
/// lost it.
pub fn cover_single_files(files: &[PathBuf]) -> bool {
    files.iter().fold(true, |all, file| all & (sacl::add_rule(file).is_ok() || !file.exists()))
}

/// Makes sure that each of these folders has its rule and that everything in it follows.
pub fn cover_folders(dirs: &[PathBuf]) -> bool {
    fn files_in(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            match entry.file_type() {
                Ok(kind) if kind.is_dir() && depth > 0 => files_in(&entry.path(), depth - 1, out),
                Ok(kind) if kind.is_file() => out.push(entry.path()),
                _ => {}
            }
        }
    }
    dirs.iter().fold(true, |all, dir| {
        let mut files = Vec::new();
        files_in(dir, 4, &mut files);
        all & ((sacl::add_rule(dir).is_ok() && cover_files(dir, &files)) || !dir.exists())
    })
}

/// Makes sure that reads of these files in `dir` are logged, including files and subfolders that do
/// not take over the rule by themselves.
pub fn cover_files(dir: &Path, files: &[PathBuf]) -> bool {
    let mut seen: HashSet<&Path> = HashSet::new();
    let mut all = true;
    for file in files {
        let mut chain: Vec<&Path> =
            file.ancestors().take_while(|p| *p != dir && p.starts_with(dir)).collect();
        chain.reverse();
        for path in chain {
            if seen.insert(path) && !sacl::ensure_covered(path).unwrap_or(false) {
                // Files come and go; one that is gone needs no cover.
                all &= !path.exists();
            }
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs admin rights; briefly changes the audit policy and puts it back"]
    fn auditing_is_put_back_after_a_restart() {
        let dir = std::env::temp_dir().join(format!("vigil-audit-{}", std::process::id()));
        let guarded = dir.join("it's guarded");
        let file = guarded.join("sub").join("key");
        fs::create_dir_all(guarded.join("sub")).unwrap();
        fs::write(&file, "a").unwrap();
        let before = file_audit_enabled().expect("run as administrator");
        assert!(sacl::enable_privilege());

        let mut audit = AuditSwitch::open(&dir);
        assert!(audit.enable_policy());
        assert_eq!(audit.add_rules(&[guarded.clone()]), [true]);
        assert_eq!(file_audit_enabled(), Some(true));
        assert!(cover_files(&guarded, &[file.clone()]));
        assert!(sacl::read(&file).unwrap().contains(";WD)"));

        // As if Vigil had crashed here: a new run must still know the original state.
        let mut audit = AuditSwitch::open(&dir);
        assert!(audit.enable_policy());
        audit.restore();
        assert_eq!(file_audit_enabled(), Some(before));
        for path in [&guarded, &file] {
            assert!(!sacl::read(path).unwrap().contains('('), "{path:?}");
        }
        assert!(!crate::folders::data(&dir).join(crate::folders::AUDIT).exists());

        // A rule for one file only.
        let mut audit = AuditSwitch::open(&dir);
        assert_eq!(audit.add_rules(&[file.clone()]), [true]);
        assert!(sacl::read(&file).unwrap().contains("(AU;SA;CC;;;WD)"));
        assert!(!sacl::read(&guarded).unwrap().contains('('));
        fs::remove_file(&file).unwrap();
        fs::write(&file, "b").unwrap();
        assert!(cover_single_files(&[file.clone()]));
        assert!(sacl::read(&file).unwrap().contains("(AU;SA;CC;;;WD)"));
        AuditSwitch::open(&dir).restore();
        assert!(!sacl::read(&file).unwrap().contains('('));

        // A rule that was there before Vigil stays.
        assert_eq!(sacl::add_rule(&guarded).unwrap(), Added::New);
        let mut audit = AuditSwitch::open(&dir);
        assert_eq!(audit.add_rules(&[guarded.clone()]), [true]);
        audit.restore();
        assert!(sacl::read(&guarded).unwrap().contains(";WD)"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
