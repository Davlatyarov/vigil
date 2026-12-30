//! Where Vigil keeps its files. Beside the program there are only two folders: `Data` for the
//! settings, the journal and what Vigil has to remember, and `Logs`. Up to 2.13 everything lay
//! next to the program under other names.

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DATA: &str = "Data";
pub const LOGS: &str = "Logs";
pub const SETTINGS: &str = "settings.toml";
pub const JOURNAL: &str = r"Data\journal.toml";
pub const LOG: &str = r"Logs\vigil.log";
pub const MARKER: &str = "admin-autostart.txt";
pub const AUDIT: &str = "audit-restore.toml";

pub const OLD_SETTINGS: &str = "config.toml";
pub const OLD_JOURNAL: &str = "incidents.toml";
pub const OLD_LOG: &str = "canary_incidents.log";

/// Former and present place. Backups have the same names with something after a dot.
const MOVED: [(&str, &str); 6] = [
    (OLD_SETTINGS, r"Data\settings.toml"),
    (crate::ledger::FILE_NAME, r"Data\decoys.toml"),
    (OLD_JOURNAL, JOURNAL),
    (AUDIT, r"Data\audit-restore.toml"),
    (MARKER, r"Data\admin-autostart.txt"),
    (OLD_LOG, LOG),
];
/// Written anew when needed.
const DROPPED: [&str; 3] = [crate::report::LINK, crate::update::TRIED, crate::update::DOWNLOADED];

pub fn data(base_dir: &Path) -> PathBuf {
    base_dir.join(DATA)
}

pub fn settings(base_dir: &Path) -> PathBuf {
    data(base_dir).join(SETTINGS)
}

/// Vigil has been used from this folder, in this version or an earlier one.
pub fn is_in_use(base_dir: &Path) -> bool {
    settings(base_dir).exists() || base_dir.join(OLD_SETTINGS).exists()
}

/// Creates the folders and brings files of an earlier version there. Only while no other copy uses
/// them. An error means that settings or decoys would be lost if Vigil went on.
pub fn tidy(base_dir: &Path) -> Result<()> {
    for folder in [DATA, LOGS] {
        let folder = base_dir.join(folder);
        fs::create_dir_all(&folder).with_context(|| format!("Нет доступа к {}", folder.display()))?;
    }
    for entry in fs::read_dir(base_dir)?.flatten().filter(|entry| entry.path().is_file()) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if DROPPED.contains(&name.as_str()) {
            let _ = fs::remove_file(entry.path());
            continue;
        }
        let place = MOVED.iter().find_map(|(old, new)| {
            let rest = name.strip_prefix(old)?;
            (rest.is_empty() || rest.starts_with('.')).then(|| base_dir.join(format!("{new}{rest}")))
        });
        if let Some(place) = place {
            bring(&entry.path(), &place).with_context(|| format!("Не удалось перенести {}", entry.path().display()))?;
        }
    }
    Ok(())
}

/// If both are there, an earlier version was used in between: what was written last counts.
fn bring(old: &Path, new: &Path) -> std::io::Result<()> {
    let written = |path: &Path| path.metadata().and_then(|meta| meta.modified()).ok();
    if new.exists() && written(new) >= written(old) {
        return fs::remove_file(old);
    }
    let mut result = fs::rename(old, new);
    for _ in 0..10 {
        if result.is_ok() {
            break;
        }
        // An antivirus or indexer may hold the file for a moment.
        std::thread::sleep(Duration::from_millis(100));
        result = fs::rename(old, new);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_of_an_earlier_version_are_brought_along() {
        let dir = std::env::temp_dir().join(format!("vigil-folders-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert!(!is_in_use(&dir));
        for name in [
            "Vigil.exe", "mine.txt", "config.toml", "config.toml.bak", "decoys.toml", "incidents.toml",
            "canary_incidents.log", "audit-restore.toml", "admin-autostart.txt", "report.url", "update-tried.txt",
        ] {
            fs::write(dir.join(name), name).unwrap();
        }
        assert!(is_in_use(&dir));
        for _ in 0..2 {
            tidy(&dir).unwrap();
            let list = |dir: &Path| {
                let mut names: Vec<_> =
                    fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
                names.sort();
                names
            };
            assert_eq!(list(&dir), ["Data", "Logs", "Vigil.exe", "mine.txt"]);
            assert_eq!(list(&dir.join(LOGS)), ["vigil.log"]);
            assert_eq!(
                list(&data(&dir)),
                ["admin-autostart.txt", "audit-restore.toml", "decoys.toml", "journal.toml", "settings.toml", "settings.toml.bak"]
            );
            assert_eq!(fs::read_to_string(settings(&dir)).unwrap(), "config.toml");
        }

        // An earlier version was installed again for a while.
        std::thread::sleep(Duration::from_millis(30));
        fs::write(dir.join("config.toml"), "newer").unwrap();
        tidy(&dir).unwrap();
        assert_eq!(fs::read_to_string(settings(&dir)).unwrap(), "newer");
        assert!(!dir.join("config.toml").exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
