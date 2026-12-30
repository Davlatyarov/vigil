//! Saving files so that a crash or power loss cannot leave them half-written.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(suffix);
    PathBuf::from(name)
}

/// Writes a neighbouring file first and then swaps it in: readers see the old text or the new one.
pub fn write_atomic(path: &Path, text: &str) -> io::Result<()> {
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder)?;
    }
    let tmp = with_suffix(path, ".tmp");
    let mut file = File::create(&tmp)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    let mut result = fs::rename(&tmp, path);
    for _ in 0..5 {
        if result.is_ok() {
            return result;
        }
        // An antivirus or indexer may hold the old file for a moment.
        std::thread::sleep(Duration::from_millis(40));
        result = fs::rename(&tmp, path);
    }
    let _ = fs::remove_file(&tmp);
    result
}

/// Renames an unreadable file so that it is neither used nor overwritten.
pub fn set_aside_broken(path: &Path) -> Option<PathBuf> {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let target = with_suffix(path, &format!(".broken-{secs}"));
    fs::rename(path, &target).ok().map(|()| target)
}
