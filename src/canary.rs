use crate::config::GuardConfig;
use crate::decoys::{self, Homes};
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Clone, Default)]
pub struct WatchedTargets {
    pub canary_root: PathBuf,
    /// Decoy files, and the folders they lie in.
    pub canary_files: Vec<PathBuf>,
    pub canary_dirs: Vec<PathBuf>,
    pub protected_groups: Vec<(PathBuf, Vec<PathBuf>)>,
}

impl WatchedTargets {
    /// The decoy that the built-in test opens.
    pub fn test_decoy(&self) -> Option<&PathBuf> {
        self.canary_files
            .iter()
            .find(|file| file.ends_with("key_datas"))
            .or_else(|| self.canary_files.first())
    }
}

/// Brings the decoys on disk in line with the settings and collects everything to be watched.
pub fn deploy_and_collect_targets(cfg: &GuardConfig, base_dir: &Path) -> Result<WatchedTargets> {
    let main = cfg.resolved_canary_dir(base_dir);
    fs::create_dir_all(&main)
        .with_context(|| format!("Не удалось создать папку ловушек: {}", main.display()))?;
    let canary_root = clean_win_path(&main);
    let deployed = decoys::deploy(cfg, &Homes::of_this_user(canary_root.clone()))
        .context("Не удалось создать ловушки")?;
    Ok(WatchedTargets {
        canary_root,
        canary_files: deployed.files,
        canary_dirs: deployed.dirs,
        protected_groups: collect_protected_groups(cfg),
    })
}

/// Every file makes each check about 0.2 ms longer. If there are more, files in the folder itself
/// go first (Telegram keeps its keys there, and they are old), then the newest ones.
const MAX_FILES_PER_FOLDER: usize = 128;

/// How many more levels lie below the file, when it was changed, where it is.
type FoundFile = (usize, SystemTime, PathBuf);

/// Sensitive files that exist right now in the guarded program folders. Programs such as Discord
/// keep replacing theirs, so this list has to be refreshed regularly.
pub fn collect_protected_groups(cfg: &GuardConfig) -> Vec<(PathBuf, Vec<PathBuf>)> {
    let mut groups = Vec::new();
    for rule in cfg.protected_apps.iter().filter(|r| r.enabled && r.directory.exists()) {
        let dir = clean_win_path(&rule.directory);
        let mut found = Vec::new();
        collect_shallow_files(&dir, &mut found, 2);
        if found.len() > MAX_FILES_PER_FOLDER {
            found.sort_by(|a, b| (b.0, b.1).cmp(&(a.0, a.1)));
            found.truncate(MAX_FILES_PER_FOLDER);
        }
        let mut files: Vec<PathBuf> = found.into_iter().map(|(_, _, path)| path).collect();
        files.sort();
        if !files.is_empty() {
            groups.push((dir, files));
        }
    }
    groups
}

/// Returns `true` if `path` is a sensitive session/credential file (NOT a directory, cache, emoji, temp, or lock file).
/// This prevents false positives when legitimate file managers (e.g. `rustyfiles`, `Everything`, `WizTree`)
/// list directories or scan non-sensitive cache folders.
pub fn is_sensitive_protected_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let full_low = path.to_string_lossy().to_lowercase();
    for noisy_segment in [
        "\\user_data\\",
        "\\cache\\",
        "\\emoji\\",
        "\\temp\\",
        "\\webview\\",
        "\\dumps\\",
        "\\crash",
        "\\logs\\",
        "\\gpucache\\",
        "\\code cache\\",
        "\\dawncache\\",
        "\\shadercache\\",
    ] {
        if full_low.contains(noisy_segment) {
            return false;
        }
    }
    if let Some(fname) = path.file_name().map(|n| n.to_string_lossy().to_lowercase()) {
        if fname == "lock"
            || fname == "lockfile"
            || fname.ends_with(".tmp")
            || fname.ends_with(".lock")
            || fname.ends_with(".old")
            || fname == "working"
        {
            return false;
        }
    }
    true
}

/// `dir` must already be a clean path.
fn collect_shallow_files(dir: &Path, out: &mut Vec<FoundFile>, max_depth: usize) {
    if max_depth == 0 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let path = entry.path();
        if meta.is_dir() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if !matches!(
                name.as_str(),
                "user_data"
                    | "cache"
                    | "emoji"
                    | "temp"
                    | "webview"
                    | "dumps"
                    | "logs"
                    | "gpucache"
                    | "code cache"
            ) {
                collect_shallow_files(&path, out, max_depth - 1);
            }
        } else if is_sensitive_protected_file(&path) {
            out.push((max_depth, meta.modified().unwrap_or(SystemTime::UNIX_EPOCH), path));
        }
    }
}

pub fn clean_win_path(path: &Path) -> PathBuf {
    match fs::canonicalize(path) {
        Ok(canon) => PathBuf::from(canon.to_string_lossy().trim_start_matches(r"\\?\")),
        Err(_) => path.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProtectedAppRule;

    #[test]
    fn new_files_are_picked_up_and_the_important_ones_are_kept() {
        // Not the temp folder: files under "\\Temp\\" count as harmless.
        let dir = std::env::current_exe()
            .unwrap()
            .with_file_name(format!("guarded-{}", std::process::id()));
        fs::create_dir_all(dir.join("sub")).unwrap();
        let mut cfg = GuardConfig::bare_for_tests();
        cfg.protected_apps.push(ProtectedAppRule {
            name: "App".into(),
            category: "Игры".into(),
            enabled: true,
            is_custom: true,
            directory: dir.clone(),
            allowed_executables: vec![],
        });
        assert!(collect_protected_groups(&cfg).is_empty());

        fs::write(dir.join("000003.log"), "a").unwrap();
        fs::write(dir.join("sub").join("key"), "a").unwrap();
        fs::write(dir.join("LOCK"), "").unwrap();
        assert_eq!(collect_protected_groups(&cfg)[0].1.len(), 2);

        let old = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        for i in 0..MAX_FILES_PER_FOLDER {
            let file = fs::File::create(dir.join("sub").join(format!("a{i}"))).unwrap();
            file.set_modified(old).unwrap();
        }
        fs::write(dir.join("sub").join("zz-new"), "a").unwrap();
        fs::File::options().write(true).open(dir.join("000003.log")).unwrap().set_modified(old).unwrap();
        let files = &collect_protected_groups(&cfg)[0].1;
        assert_eq!(files.len(), MAX_FILES_PER_FOLDER);
        assert!(files.iter().any(|f| f.ends_with("zz-new")));
        assert!(files.iter().any(|f| f.ends_with("000003.log")));
        fs::remove_dir_all(&dir).unwrap();
    }
}
