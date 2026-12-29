//! Which decoys Vigil has put where. Without this a changed decoy could not be told from a file
//! of the user, and changing one would be enough to switch it off.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const FILE_NAME: &str = "decoys.toml";

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Ledger {
    /// Files the user has claimed: no decoy goes there again.
    #[serde(default)]
    kept: Vec<PathBuf>,
    /// Folders that turned out to belong to a real program.
    #[serde(default)]
    given_up: Vec<PathBuf>,
    #[serde(default)]
    placed: Vec<Entry>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Entry {
    path: PathBuf,
    size: u64,
    /// Seconds since 1970; decoys have no fractions.
    date: u64,
}

fn same(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Ledger {
    pub fn is_placed(&self, path: &Path) -> bool {
        self.placed.iter().any(|e| same(&e.path, path))
    }

    pub fn all_placed(&self) -> Vec<PathBuf> {
        self.placed.iter().map(|e| e.path.clone()).collect()
    }

    pub fn is_kept(&self, path: &Path) -> bool {
        self.kept.iter().any(|p| same(p, path))
    }

    /// Whether the file is still what was put there, maybe by an earlier version of Vigil.
    pub fn is_as_placed(&self, path: &Path) -> bool {
        self.placed.iter().filter(|e| same(&e.path, path)).any(|e| {
            fs::symlink_metadata(path).is_ok_and(|meta| {
                meta.is_file() && meta.len() == e.size && meta.modified().is_ok_and(|at| seconds(at) == e.date)
            })
        })
    }

    pub fn put(&mut self, path: &Path, size: u64, modified: SystemTime) {
        let entry = Entry { path: path.to_path_buf(), size, date: seconds(modified) };
        if !self.placed.contains(&entry) {
            self.forget(path);
            self.placed.push(entry);
        }
    }

    pub fn forget(&mut self, path: &Path) {
        self.placed.retain(|e| !same(&e.path, path));
    }

    pub fn is_given_up(&self, folder: &Path) -> bool {
        self.given_up.iter().any(|p| same(p, folder))
    }

    pub fn give_up(&mut self, folder: &Path) {
        if !self.is_given_up(folder) {
            self.given_up.push(folder.to_path_buf());
        }
    }

    /// The program is gone again.
    pub fn reclaim(&mut self, folder: &Path) {
        self.given_up.retain(|p| !same(p, folder));
    }

    pub fn keep(&mut self, path: &Path) {
        self.forget(path);
        if !self.is_kept(path) {
            self.kept.push(path.to_path_buf());
        }
    }
}

/// Read once and then kept here, so that it also works where it cannot be saved.
static CURRENT: Mutex<Option<(PathBuf, Ledger)>> = Mutex::new(None);

/// Lets `work` use the list stored in `file`, one caller at a time, and saves what it changes.
pub fn with<T>(file: &Path, work: impl FnOnce(&mut Ledger) -> T) -> T {
    let mut current = CURRENT.lock().unwrap_or_else(|e| e.into_inner());
    if !current.as_ref().is_some_and(|(of, _)| of == file) {
        let stored = fs::read_to_string(file).ok().and_then(|text| toml::from_str(&text).ok());
        *current = Some((file.to_path_buf(), stored.unwrap_or_default()));
    }
    let (_, ledger) = current.as_mut().unwrap();
    let before = ledger.clone();
    let result = work(ledger);
    if *ledger != before {
        if let Ok(text) = toml::to_string(ledger) {
            let _ = crate::storage::write_atomic(file, &text);
        }
    }
    result
}
