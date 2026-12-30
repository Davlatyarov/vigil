//! Which decoys Vigil has put where. Without this a changed decoy could not be told from a file
//! of the user, and changing one would be enough to switch it off.

use crate::storage::{with_suffix, write_atomic};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const FILE_NAME: &str = "decoys.toml";

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Ledger {
    /// Everything about the decoys is drawn from this. Only administrators can read it, so nobody
    /// can work out where they are, although the program is no secret.
    #[serde(default)]
    secret: String,
    /// Where the main decoys are.
    #[serde(default)]
    main: PathBuf,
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
    /// Seconds since 1970, without the fraction.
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

    /// Remembers the main folder and returns the one before, if it was another.
    pub fn move_main(&mut self, to: &Path) -> Option<PathBuf> {
        let before = std::mem::replace(&mut self.main, to.to_path_buf());
        (!before.as_os_str().is_empty() && !same(&before, to)).then_some(before)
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
        let read = |file: &Path| fs::read_to_string(file).ok().and_then(|text| toml::from_str(&text).ok());
        let stored = read(file).or_else(|| read(&with_suffix(file, ".bak")));
        *current = Some((file.to_path_buf(), stored.unwrap_or_default()));
    }
    let (_, ledger) = current.as_mut().unwrap();
    let before = ledger.clone();
    let result = work(ledger);
    if *ledger != before {
        let _ = save(ledger, file);
    }
    result
}

/// Without the list nobody would find the decoys again, so there is a second copy.
fn save(ledger: &Ledger, file: &Path) -> io::Result<()> {
    let text = toml::to_string(ledger).map_err(io::Error::other)?;
    write_atomic(file, &text)?;
    write_atomic(&with_suffix(file, ".bak"), &text)
}

/// What the decoys of this computer are drawn from; made up when it is needed first. `None` if it
/// cannot be kept: the decoys would be others at every start.
pub fn secret(file: &Path) -> Option<String> {
    with(file, |ledger| {
        if ledger.secret.is_empty() {
            let new = Ledger { secret: random_secret()?, ..ledger.clone() };
            save(&new, file).ok()?;
            *ledger = new;
        }
        Some(ledger.secret.clone())
    })
}

pub fn random_secret() -> Option<String> {
    use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let mut bytes = [0u8; 16];
    let status = unsafe {
        BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), bytes.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
    };
    (status == 0).then(|| bytes.iter().map(|b| format!("{b:02x}")).collect())
}
