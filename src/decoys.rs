//! Decoy files: what is in them, where they lie, and putting them there without touching
//! anything that belongs to somebody else.
//!
//! Everything is made up, but differs from computer to computer and stays the same on one
//! computer. A decoy is recognised by its size and modification date alone. Its content is never
//! read back: a second Vigil doing that would be caught by the first one.

use crate::autostart::current_user_sid;
use crate::canary::clean_win_path;
use crate::config::GuardConfig;
use crate::ledger::{self, Ledger};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Name of the main decoy folder up to version 2.0, and up to version 2.5.
pub const OLD_MAIN_DIR: &str = "canary_decoys";
pub const MAIN_DIR: &str = "Backups";

/// Files of earlier versions, which said openly that they were decoys: path and size.
const OLD_MAIN_FILES: [(&str, u64); 8] = [
    (r"wallets\wallet_keystore_backup.json", 233),
    (r"wallets\recovery_phrase_notes.txt", 117),
    (r"wallets\exodus_seed_export.txt", 86),
    (r"credentials\saved_accounts_backup.csv", 185),
    (r"credentials\session_tokens_backup.txt", 86),
    (r"credentials\production_keys.env", 73),
    (r"Telegram_Profile_Decoy\tdata\key_datas", 52),
    (r"Telegram_Profile_Decoy\tdata\D877F783D5D3EF8Cs", 52),
];
const OLD_DOCUMENT_FILES: [(&str, u64); 2] =
    [("seed_recovery_backup.txt", 85), ("accounts_export.csv", 77)];

/// A made-up profile next to the real ones of a browser.
const BROWSER_PROFILES: [(Place, &str); 7] = [
    (Place::Local, r"Google\Chrome\User Data\Backup Profile"),
    (Place::Local, r"Yandex\YandexBrowser\User Data\Backup Profile"),
    (Place::Local, r"Microsoft\Edge\User Data\Backup Profile"),
    (Place::Local, r"BraveSoftware\Brave-Browser\User Data\Backup Profile"),
    (Place::Roaming, r"Opera Software\Opera Stable\Backup Profile"),
    (Place::Roaming, r"Opera Software\Opera GX Stable\Backup Profile"),
    (Place::Roaming, FIREFOX_PROFILE),
];
const FIREFOX_PROFILE: &str = r"Mozilla\Firefox\Profiles\Backup Profile";

fn is_browser_profile(root: &str) -> bool {
    BROWSER_PROFILES.iter().any(|(_, profile)| *profile == root)
}

/// What the programs are called that own the other folders among programs.
const OWNERS: [(&str, &[&str]); 7] = [
    ("Ethereum", &["ethereum", "geth", "mist"]),
    ("Zcash", &["zcash"]),
    ("Bytecoin", &["bytecoin"]),
    ("com.liberty.jaxx", &["jaxx"]),
    ("Kotatogram Desktop", &["kotatogram"]),
    ("7Star", &["7star"]),
    ("Torch", &["torch"]),
];

/// One large file in each folder that stands before those of the user. Small ones are read within a
/// moment, and a thief would be at the real files before it is frozen.
const LARGE_FILES: [(&str, &str); 4] = [
    ("", r"Wallets\coins.dat"),
    ("Wallets", "password_list.txt"),
    (DOCUMENTS_ROOT, "coins.dat"),
    ("Ledger Backup", "vault.kdbx"),
];

const BROWSER_DB: &[u8] = include_bytes!("../assets/browser_logins.db");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Group {
    Wallet,
    Credentials,
    Telegram,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Place {
    /// Vigil's own folder.
    Main,
    Documents,
    Desktop,
    Downloads,
    /// Folders of programs that thieves look for but hardly anybody still uses. Popular ones
    /// (Exodus, Electrum) are left out: a decoy would get in the way if they are installed later.
    Roaming,
    Local,
}

struct Decoy {
    group: Group,
    place: Place,
    /// Folder that belongs to this decoy as a whole, and the file in it, as they were called up to
    /// version 2.5. The root is empty for the main folder. Content and date depend on these names.
    root: &'static str,
    file: String,
    /// What the file is called on this computer, and what else it may be called there.
    name: String,
    other_names: Vec<String>,
    content: Vec<u8>,
    /// Bytes of filling after the content: a thief busy with a large decoy gets less far.
    filling: u64,
    /// The same up to version 2.5, when it was equal on all computers.
    former_filling: u64,
    modified: SystemTime,
}

/// Where the decoys go; replaceable in tests.
#[derive(Clone)]
pub struct Homes {
    pub main: PathBuf,
    pub documents: Option<PathBuf>,
    pub desktop: Option<PathBuf>,
    pub downloads: Option<PathBuf>,
    pub roaming: Option<PathBuf>,
    pub local: Option<PathBuf>,
}

impl Homes {
    pub fn of_this_user(main: PathBuf) -> Self {
        let var = |name| std::env::var_os(name).map(PathBuf::from);
        // Moved into a cloud folder they are missing here. The decoys do not follow: they would be
        // uploaded and turn up on the user's other computers.
        let in_home = |name| var("USERPROFILE").map(|home| home.join(name)).filter(|dir| dir.is_dir());
        Self {
            main,
            documents: in_home("Documents"),
            desktop: in_home("Desktop"),
            downloads: in_home("Downloads"),
            roaming: var("APPDATA"),
            local: var("LOCALAPPDATA"),
        }
    }

    fn get(&self, place: Place) -> Option<&PathBuf> {
        match place {
            Place::Main => Some(&self.main),
            Place::Documents => self.documents.as_ref(),
            Place::Desktop => self.desktop.as_ref(),
            Place::Downloads => self.downloads.as_ref(),
            Place::Roaming => self.roaming.as_ref(),
            Place::Local => self.local.as_ref(),
        }
    }
}

/// Decoy files in place and the folders they lie in.
#[derive(Default)]
pub struct Deployed {
    pub files: Vec<PathBuf>,
    pub dirs: Vec<PathBuf>,
    pub among_programs: Vec<ProgramFolder>,
    /// Decoys that somebody has changed. They stay decoys until the user claims them.
    pub changed: Vec<PathBuf>,
}

/// A decoy as it was put there.
#[derive(Clone)]
struct Placed {
    path: PathBuf,
    size: u64,
    modified: SystemTime,
}

impl Placed {
    fn is_unchanged(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|meta| {
            meta.is_file()
                && meta.len() == self.size
                && meta.modified().is_ok_and(|at| at == self.modified)
        })
    }
}

/// A folder where a program would keep its data, holding only decoys so far.
#[derive(Clone)]
pub struct ProgramFolder {
    root: PathBuf,
    owners: &'static [&'static str],
    decoys: Vec<Placed>,
}

/// The folder of this decoy, if `exe` is the program it is meant for and has moved in. Then it may
/// read what it finds there. A foreign file alone proves nothing: a thief can put one there, too.
pub fn folder_owned_by<'a>(folders: &'a [ProgramFolder], decoy: &Path, exe: &str) -> Option<&'a Path> {
    // Programs may spell the path in capitals of their own.
    let key = |path: &Path| path.to_string_lossy().to_lowercase();
    let decoy = key(decoy);
    folders
        .iter()
        .find(|folder| folder.decoys.iter().any(|d| key(&d.path) == decoy))
        .filter(|folder| {
            let exe = exe.to_lowercase();
            let name = exe.rsplit('\\').next().unwrap_or("");
            folder.owners.iter().any(|owner| name.contains(owner))
                && !only_ours(&folder.root, &folder.decoys, &|_| true)
        })
        .map(|folder| folder.root.as_path())
}

/// Leaves a folder to the program it belongs to; the decoys go with the next deployment.
pub fn give_up(ledger_file: &Path, folder: &Path) {
    ledger::with(ledger_file, |ledger| ledger.give_up(folder));
}

/// Brings the decoys on disk in line with the settings. `ledger_file` remembers where they are.
pub fn deploy(cfg: &GuardConfig, homes: &Homes, ledger_file: &Path) -> io::Result<Deployed> {
    let former = current_user_sid().unwrap_or_default();
    let seed = ledger::secret(ledger_file).unwrap_or_else(|| former.clone());
    ledger::with(ledger_file, |ledger| {
        if let Some(before) = ledger.move_main(&clean_win_path(&homes.main)) {
            clear_listed(&before, ledger);
        }
        if seed != former {
            remove_predictable(homes, &former);
        }
        deploy_with(cfg, homes, &seed, ledger)
    })
}

/// Up to version 2.11 the decoys were drawn from the number of the Windows user, which every
/// program can ask for.
fn remove_predictable(homes: &Homes, sid: &str) {
    for decoy in all_decoys(sid) {
        let Some(home) = homes.get(decoy.place) else {
            continue;
        };
        for name in root_names(sid, decoy.place, decoy.root) {
            // The main folder itself stays, even if it is empty for a moment.
            let first = if name.is_empty() { decoy.name.split('\\').next().unwrap_or("") } else { &name };
            remove_if_ours(&decoy.placed_in(&home.join(&name)), &home.join(first));
        }
        let first = if decoy.root.is_empty() { decoy.file.split('\\').next().unwrap_or("") } else { decoy.root };
        remove_if_ours(&decoy.formerly_in(&home.join(decoy.root)), &home.join(first));
    }
}

/// Removes the decoys in `dir` that are on the list, unless somebody has changed them.
fn clear_listed(dir: &Path, ledger: &mut Ledger) {
    for path in ledger.all_placed().into_iter().filter(|path| path.starts_with(dir)) {
        if ledger.is_as_placed(&path) {
            if fs::remove_file(&path).is_err() {
                continue;
            }
            remove_empty_dirs(&path, dir);
        }
        ledger.forget(&path);
    }
}

/// What the user says about a changed decoy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer {
    /// It is the user's file: it gets another name, and a new decoy takes its place.
    MineRename,
    /// It is the user's file and stays as it is; a new decoy goes next to it.
    MineKeep,
    /// It is not: the file goes to the recycle bin and the decoy comes back.
    Restore,
}

/// Carries out the answer; the decoys have to be deployed again afterwards. Returns where the
/// user's file is now.
pub fn answer(ledger_file: &Path, path: &Path, answer: Answer) -> io::Result<Option<PathBuf>> {
    ledger::with(ledger_file, |ledger| {
        if !ledger.is_placed(path) || !fs::symlink_metadata(path)?.is_file() {
            return Err(io::ErrorKind::NotFound.into());
        }
        let now_at = match answer {
            Answer::MineRename => {
                let free = free_name(path);
                rename_only(path, &free)?;
                Some(free)
            }
            Answer::MineKeep => {
                ledger.keep(path);
                Some(path.to_path_buf())
            }
            Answer::Restore => {
                recycle(path)?;
                None
            }
        };
        ledger.forget(path);
        Ok(now_at)
    })
}

/// `notes.txt` becomes `notes (мой).txt`.
fn free_name(path: &Path) -> PathBuf {
    let part = |part: Option<&std::ffi::OsStr>| part.map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let (stem, extension) = (part(path.file_stem()), part(path.extension()));
    let dot = if extension.is_empty() { "" } else { "." };
    (1..)
        .map(|n| crate::lang::t(&if n == 1 { "мой".to_string() } else { format!("мой {n}") }).into_owned())
        .map(|mark| path.with_file_name(format!("{stem} ({mark}){dot}{extension}")))
        .find(|new| fs::symlink_metadata(new).is_err())
        .unwrap()
}

/// Unlike `fs::rename`, fails if there is a file with the new name.
fn rename_only(from: &Path, to: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
    let wide = |path: &Path| crate::state::wide_null(&path.to_string_lossy());
    if unsafe { MoveFileExW(wide(from).as_ptr(), wide(to).as_ptr(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn recycle(path: &Path) -> io::Result<()> {
    use windows_sys::Win32::UI::Shell::{
        SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FO_DELETE, SHFILEOPSTRUCTW,
    };
    // A list of files, so it ends with two zeros.
    let mut from = crate::state::wide_null(&path.to_string_lossy());
    from.push(0);
    let mut operation: SHFILEOPSTRUCTW = unsafe { std::mem::zeroed() };
    operation.wFunc = FO_DELETE;
    operation.pFrom = from.as_ptr();
    operation.fFlags = (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT) as _;
    let failed = unsafe { SHFileOperationW(&mut operation) } != 0 || operation.fAnyOperationsAborted != 0;
    if failed || fs::symlink_metadata(path).is_ok() {
        return Err(io::Error::other("файл не удалось убрать в корзину"));
    }
    Ok(())
}

fn deploy_with(cfg: &GuardConfig, homes: &Homes, seed: &str, ledger: &mut Ledger) -> io::Result<Deployed> {
    remove_old_decoys(homes);
    let mut decoys = all_decoys(seed);
    // Places where the user keeps a file are left; if there is another name, the decoy takes it.
    decoys.retain_mut(|decoy| {
        let Some(home) = homes.get(decoy.place) else {
            return true;
        };
        let roots = root_names(seed, decoy.place, decoy.root);
        let is_kept =
            |name: &String| roots.iter().any(|root| ledger.is_kept(&clean_win_path(&home.join(root).join(name))));
        while is_kept(&decoy.name) {
            if decoy.other_names.is_empty() {
                return false;
            }
            decoy.name = decoy.other_names.remove(0);
        }
        true
    });
    // Everywhere the same names, up to version 2.5.
    for decoy in &decoys {
        if let Some(home) = homes.get(decoy.place) {
            let root = home.join(decoy.root);
            if decoy.name != decoy.file || !root_names(seed, decoy.place, decoy.root).iter().any(|n| n == decoy.root) {
                remove_if_ours(&decoy.formerly_in(&root), &root);
            }
        }
    }
    remove_renamed(homes, seed, &decoys, ledger);
    let mut deployed = Deployed::default();

    let mut roots: Vec<(Place, &str)> = Vec::new();
    for decoy in &decoys {
        if !roots.contains(&(decoy.place, decoy.root)) {
            roots.push((decoy.place, decoy.root));
        }
    }
    for (place, root_name) in roots {
        let Some(home) = homes.get(place) else {
            continue;
        };
        let here: Vec<&Decoy> =
            decoys.iter().filter(|d| d.place == place && d.root == root_name).collect();
        let roots: Vec<PathBuf> = root_names(seed, place, root_name)
            .iter()
            .map(|name| if name.is_empty() { home.clone() } else { home.join(name) })
            .collect();
        let Some(root) = choose_root(&roots, &here, ledger) else {
            continue; // The user has folders with all of these names.
        };
        let place_on = match place {
            Place::Main => true,
            Place::Documents | Place::Desktop | Place::Downloads => cfg.deploy_documents_baits,
            Place::Roaming | Place::Local => cfg.decoys_among_programs,
        };
        // Only where the browser is there and its rule lets it into its own folders.
        let place_on = place_on
            && (!is_browser_profile(root_name)
                || cfg.protected_apps.iter().any(|rule| {
                    rule.enabled && rule.is_browser() && rule.directory.is_dir()
                        && root.parent().is_some_and(|dir| clean_win_path(dir) == clean_win_path(&rule.directory))
                }));
        let folder = clean_win_path(&root);
        if fs::symlink_metadata(&root).is_err() {
            ledger.reclaim(&folder);
        }
        // Somebody else's before we came, or handed over since. Files that turn up beside decoys do
        // not change that: anybody can put them there.
        let been_here = here.iter().any(|d| ledger.is_placed(&clean_win_path(&root.join(&d.name))));
        let taken = matches!(place, Place::Roaming | Place::Local)
            && (ledger.is_given_up(&folder)
                || !been_here
                    && !only_ours(&root, &here.iter().map(|d| d.placed_in(&root)).collect::<Vec<_>>(), &|_| false));

        let is_new = fs::symlink_metadata(&root).is_err();
        let mut placed = Vec::new();
        for decoy in here {
            let path = root.join(&decoy.name);
            let group_on = match decoy.group {
                Group::Wallet => cfg.decoy_wallets,
                Group::Credentials => cfg.decoy_credentials,
                Group::Telegram => cfg.decoy_telegram,
            };
            if !(place_on && group_on) || taken {
                remove_if_ours(&decoy.placed_in(&root), &root);
                ledger.forget(&clean_win_path(&path));
                continue;
            }
            let known = clean_win_path(&path);
            // Put there by a version with other content.
            if !decoy.placed_in(&root).is_unchanged() && ledger.is_as_placed(&known) {
                let _ = fs::remove_file(&path);
            }
            let mut changed = false;
            if !decoy.placed_in(&root).is_unchanged() {
                changed = fs::symlink_metadata(&path).is_ok();
                if changed && !ledger.is_placed(&known) {
                    continue; // Was there before us: the user keeps something there.
                }
                if !changed {
                    let written = write_decoy(&path, decoy);
                    if place == Place::Main {
                        written?;
                    } else if written.is_err() {
                        continue;
                    }
                }
            }
            // After writing, because only now the whole path exists.
            let path = clean_win_path(&path);
            if changed {
                deployed.changed.push(path.clone());
            } else {
                let Placed { size, modified, .. } = decoy.placed_in(&root);
                ledger.put(&path, size, modified);
            }
            deployed.files.push(path.clone());
            placed.push(Placed { path, ..decoy.placed_in(&root) });
        }
        if !placed.is_empty() {
            if is_new && matches!(place, Place::Documents | Place::Desktop | Place::Downloads) {
                hide(&root);
            }
            let root = clean_win_path(&root);
            deployed.dirs.push(root.clone());
            if matches!(place, Place::Roaming | Place::Local) {
                let owners = OWNERS.iter().find(|(name, _)| *name == root_name).map_or(&[][..], |(_, owners)| owners);
                deployed.among_programs.push(ProgramFolder { root, owners, decoys: placed });
            }
        }
    }
    Ok(deployed)
}

impl Decoy {
    fn placed_in(&self, root: &Path) -> Placed {
        Placed { path: root.join(&self.name), size: self.content.len() as u64 + self.filling, modified: self.modified }
    }

    /// The same under its name up to version 2.5.
    fn formerly_in(&self, root: &Path) -> Placed {
        let size = self.content.len() as u64 + self.former_filling;
        Placed { path: root.join(&self.file), size, ..self.placed_in(root) }
    }
}

/// The folder that already has decoys of ours, or else the first name that is still free. A folder
/// the user made is never used, whatever it is called.
fn choose_root(roots: &[PathBuf], decoys: &[&Decoy], ledger: &Ledger) -> Option<PathBuf> {
    if let [only] = roots {
        return Some(only.clone());
    }
    let has_ours = |root: &&PathBuf| {
        decoys.iter().map(|d| d.placed_in(root)).any(|d| {
            d.is_unchanged() || ledger.is_placed(&clean_win_path(&d.path)) && fs::symlink_metadata(&d.path).is_ok()
        })
    };
    let is_free = |root: &&PathBuf| fs::symlink_metadata(root).is_err();
    roots.iter().find(has_ours).or_else(|| roots.iter().find(is_free)).cloned()
}

/// Whether `root` is missing or holds nothing but our decoys, changed ones included if `was_ours`
/// knows them.
fn only_ours(root: &Path, decoys: &[Placed], was_ours: &dyn Fn(&Path) -> bool) -> bool {
    fn check(dir: &Path, decoys: &[Placed], was_ours: &dyn Fn(&Path) -> bool) -> bool {
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        let mut empty = true;
        for entry in entries {
            empty = false;
            let Ok(entry) = entry else {
                return false;
            };
            let path = entry.path();
            let fine = match entry.file_type() {
                Ok(kind) if kind.is_dir() => check(&path, decoys, was_ours),
                Ok(_) => decoys.iter().any(|d| d.path == path && (d.is_unchanged() || was_ours(&path))),
                Err(_) => false,
            };
            if !fine {
                return false;
            }
        }
        // We leave no empty folders behind, so an empty one is somebody else's.
        !empty
    }
    fs::symlink_metadata(root).is_err() || check(root, decoys, was_ours)
}

/// Out of the user's way. Programs that search folders find it all the same.
pub fn hide(dir: &Path) {
    use windows_sys::Win32::Storage::FileSystem::{SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN};
    unsafe {
        SetFileAttributesW(crate::state::wide_null(&dir.to_string_lossy()).as_ptr(), FILE_ATTRIBUTE_HIDDEN);
    }
}

/// Where the main decoys went up to version 2.5.
pub fn former_main_dir() -> PathBuf {
    std::env::var_os("USERPROFILE").map(PathBuf::from).unwrap_or_default().join(MAIN_DIR)
}

fn main_dirs(seed: &str) -> Vec<PathBuf> {
    let former = former_main_dir();
    first_in_line(&MAIN_NAMES, seed, "main folder").iter().map(|name| former.with_file_name(name)).collect()
}

/// Where the main decoys went up to version 2.11: every program could work it out.
pub fn predictable_main_dirs() -> Vec<PathBuf> {
    current_user_sid().map(|sid| main_dirs(&sid)).unwrap_or_default()
}

/// Where the main decoys go: into the user's own folder, where thieves look. Another one each time.
pub fn default_main_dir() -> PathBuf {
    let predictable = predictable_main_dirs();
    (0..20)
        .filter_map(|_| ledger::random_secret())
        .flat_map(|seed| main_dirs(&seed))
        .find(|dir| !predictable.contains(dir) && fs::symlink_metadata(dir).is_err())
        .unwrap_or_else(former_main_dir)
}

/// Takes the main decoys out of a folder that is no longer used for them.
pub fn withdraw_main(dir: &Path, ledger_file: &Path) {
    ledger::with(ledger_file, |ledger| clear_listed(&clean_win_path(dir), ledger));
    let seed = current_user_sid().unwrap_or_default();
    for decoy in all_decoys(&seed).iter().filter(|d| d.place == Place::Main) {
        remove_if_ours(&decoy.placed_in(dir), dir);
        remove_if_ours(&decoy.formerly_in(dir), dir);
    }
}

fn write_decoy(path: &Path, decoy: &Decoy) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // Never touches an existing file or link: it may be the user's, and Vigil may run as administrator.
    let mut file = File::options().write(true).create_new(true).open(path)?;
    let done = write_filled(&mut file, decoy).and_then(|()| file.set_modified(decoy.modified));
    if done.is_err() {
        // Half a decoy would later pass for a file of the user.
        drop(file);
        let _ = fs::remove_file(path);
    }
    done
}

/// Lines of a login and a password each.
fn as_text(random: &[u8]) -> Vec<u8> {
    let char = |b: &u8| ALNUM.as_bytes()[*b as usize % ALNUM.len()];
    let line = |part: &[u8]| {
        let (login, password) = part.split_at(part.len() / 2);
        let login: Vec<u8> = login.iter().map(|b| LOWER.as_bytes()[*b as usize % LOWER.len()]).collect();
        [&login[..], b"@gmail.com:", &password.iter().map(char).collect::<Vec<u8>>(), b"\r\n"].concat()
    };
    random.chunks(22).flat_map(line).collect()
}

fn write_filled(file: &mut File, decoy: &Decoy) -> io::Result<()> {
    file.write_all(&decoy.content)?;
    let mut left = decoy.filling;
    if left > 0 {
        // Drawn from what differs between computers, so that it cannot be searched for.
        let seed = decoy.modified.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let block = Random::simple(&seed.to_string(), &decoy.file).bytes(1 << 16);
        let block = if decoy.file.ends_with(".txt") { as_text(&block) } else { block };
        while left > 0 {
            let part = left.min(block.len() as u64);
            file.write_all(&block[..part as usize])?;
            left -= part;
        }
    }
    Ok(())
}

fn remove_if_ours(decoy: &Placed, root: &Path) {
    if decoy.is_unchanged() && fs::remove_file(&decoy.path).is_ok() {
        remove_empty_dirs(&decoy.path, root);
    }
}

/// Removes the folders from `file` up to and including `root`, as long as they are empty.
fn remove_empty_dirs(file: &Path, root: &Path) {
    for dir in file.ancestors().skip(1).take_while(|dir| dir.starts_with(root)) {
        if fs::remove_dir(dir).is_err() {
            break;
        }
    }
}

/// Decoys that another version called differently. They would no longer be watched. One that was
/// changed stays where it is: it may be the user's.
fn remove_renamed(homes: &Homes, seed: &str, decoys: &[Decoy], ledger: &mut Ledger) {
    let lower = |path: &Path| path.to_string_lossy().to_lowercase();
    let mut in_use = std::collections::HashSet::new();
    let mut places = Vec::new();
    for decoy in decoys {
        let Some(home) = homes.get(decoy.place) else {
            continue;
        };
        for root in root_names(seed, decoy.place, decoy.root) {
            in_use.insert(lower(&clean_win_path(&home.join(root).join(&decoy.name))));
        }
        let home = clean_win_path(home);
        if !places.contains(&home) {
            places.push(home);
        }
    }
    for path in ledger.all_placed() {
        // The innermost place, as the main folder may lie in one of the others.
        let home = places.iter().filter(|home| path.starts_with(home)).max_by_key(|home| home.as_os_str().len());
        let Some(home) = home.filter(|_| !in_use.contains(&lower(&path))) else {
            continue;
        };
        if ledger.is_as_placed(&path) {
            if fs::remove_file(&path).is_err() {
                continue; // Next time.
            }
            if let Some(first) = path.strip_prefix(home).ok().and_then(|rest| rest.components().next()) {
                remove_empty_dirs(&path, &home.join(first));
            }
        }
        ledger.forget(&path);
    }
}

fn remove_old_decoys(homes: &Homes) {
    let mut places = Vec::new();
    if homes.main.file_name().is_some_and(|name| name == MAIN_DIR) {
        places.push((homes.main.with_file_name(OLD_MAIN_DIR), &OLD_MAIN_FILES[..]));
    }
    if let Some(documents) = &homes.documents {
        places.push((documents.join(DOCUMENTS_ROOT), &OLD_DOCUMENT_FILES[..]));
    }
    for (root, files) in places {
        for (file, size) in files {
            let path = root.join(file);
            let old = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && m.len() == *size);
            if old && fs::remove_file(&path).is_ok() {
                remove_empty_dirs(&path, &root);
            }
        }
    }
}

/// What the journal says about a touched decoy.
pub fn category(path: &Path) -> &'static str {
    let lower = path.to_string_lossy().to_lowercase();
    if lower.contains(r"\tdata\") {
        "Ловушка: Telegram"
    } else if [r"\user data\", r"\opera software\", r"\mozilla\firefox\"].iter().any(|dir| lower.contains(dir)) {
        "Ловушка: пароли браузера"
    } else if CREDENTIAL_WORDS.iter().any(|word| lower.rsplit('\\').next().unwrap_or("").contains(word)) {
        "Ловушка: пароли и токены"
    } else {
        "Ловушка: криптокошелёк"
    }
}

// ============================================================================
// NAMES
// ============================================================================

/// Names put together from two parts, a different one on every computer. Known names would let a
/// thief step around the decoys. All of them have to attract one, so they stay close to what
/// people really call such files.
struct Names(&'static [&'static str], &'static [&'static str]);

const YEARS: &[&str] = &["", " 2021", " 2022", " 2023", " 2024", " 2025", " old", "_old", " copy", " (1)"];
const TAILS: &[&str] =
    &["", " backup", "_backup", " old", "_old", " copy", " 2022", " 2023", " 2024", "_export", " new", "-1"];

const MAIN_NAMES: Names = Names(
    &["Backup", "Old laptop", "Old PC", "Private", "Important", "Crypto", "Archive", "Personal", "USB", "Flash drive", "Safe", "Phone backup"],
    YEARS,
);
/// All come before `Default`: thieves mostly go through the folders in the order Windows lists
/// them. None is a folder that browsers make themselves.
const PROFILE_NAMES: Names = Names(
    &["Backup", "Archive", "Copy", "Account", "Browser", "Auto Backup", "Clone", "Business"],
    &[" Profile 1", " Profile 2", " Profile 3", " Default", " Data", " User", " 2023", " 2024", " 2025"],
);

/// Windows lists folders by name, and thieves go through them in that order. These come before
/// digits, letters and `.ssh`, and people do use them to keep a folder on top.
const ON_TOP: [&str; 6] = ["!", "! ", "!!", "#", "# ", "$ "];

fn first_in_line(names: &Names, seed: &str, label: &str) -> Vec<String> {
    let mut r = Random::new(seed, &format!("top of {label}"));
    names.some(seed, label, 4).iter().map(|name| format!("{}{name}", ON_TOP[r.below(ON_TOP.len())])).collect()
}

/// Files whose names say that there are passwords in them; no wallet decoy is called so.
const CREDENTIAL_WORDS: [&str; 5] = ["pass", "login", "account", "token", ".env"];
const PASSWORD_FILES: Names =
    Names(&["pass list", "logins", "my accounts", "my passwords", "saved logins", "web accounts", "all passwords"], TAILS);

impl Names {
    fn pick(&self, seed: &str, label: &str) -> String {
        self.some(seed, label, 1).remove(0)
    }

    fn some(&self, seed: &str, label: &str, count: usize) -> Vec<String> {
        let mut r = Random::new(seed, &format!("name of {label}"));
        let mut names = Vec::new();
        while names.len() < count {
            let name = format!("{}{}", self.0[r.below(self.0.len())], self.1[r.below(self.1.len())]);
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }

    fn contains(&self, name: &str) -> bool {
        self.0.iter().any(|first| name.strip_prefix(first).is_some_and(|rest| self.1.contains(&rest)))
    }
}

/// Whether a profile folder of a browser has a name that we give to made-up ones.
pub fn is_profile_name(name: &str) -> bool {
    PROFILE_NAMES.contains(name) || name == "Backup Profile"
}

/// What a folder of decoys may be called on this computer, the best name first.
fn root_names(seed: &str, place: Place, root: &str) -> Vec<String> {
    if is_browser_profile(root) {
        let dir = Path::new(root).parent().unwrap_or(Path::new(""));
        let name = if root == FIREFOX_PROFILE {
            // As Firefox names them; most of its own begin with a letter and come later.
            let mut r = Random::new(seed, root);
            format!("{}{}.default-release", r.below(3), r.text(LOWER, 7))
        } else {
            PROFILE_NAMES.pick(seed, root)
        };
        return vec![dir.join(name).to_string_lossy().into_owned()];
    }
    let names = match place {
        Place::Documents => Names(&["Crypto", "Wallet", "Seeds", "Keys", "Finance", "Private", "Investments", "Coins"], YEARS),
        Place::Desktop => Names(&["Crypto", "Keys", "My wallets", "Important", "Private", "Access", "Money", "Coins"], YEARS),
        Place::Downloads => Names(&["Ledger", "Trezor", "MetaMask", "Wallet", "Keystore", "Phantom", "Crypto"], TAILS),
        // The names of real programs are what thieves look for.
        Place::Main | Place::Roaming | Place::Local => return vec![root.to_string()],
    };
    first_in_line(&names, seed, root)
}

/// What a decoy is called on this computer, and further names in case the user keeps a file there.
fn file_names(seed: &str, place: Place, root: &str, file: &str) -> Vec<String> {
    let phrases = |first| Names(first, TAILS);
    // Lumma, for one, takes text files only if they are called *seed*, *pass*, *ledger* or *wallet*.
    let names = match (place, file.rsplit('\\').next().unwrap_or(file)) {
        (Place::Main | Place::Documents | Place::Desktop | Place::Downloads, name) => match name {
            "metamask_keystore.json" => phrases(&["metamask", "wallet", "eth wallet", "keystore", "ethereum", "eth key"]),
            "exodus_seed.txt" => phrases(&["exodus seed", "exodus wallet", "my exodus wallet", "exodus wallet words"]),
            "recovery_phrase.txt" => phrases(&["ledger", "ledger seed", "seed words", "ledger words", "wallet recovery", "ledger phrase"]),
            "seed_recovery_backup.txt" => phrases(&["metamask wallet", "phantom wallet", "seed", "wallet phrase", "seed words", "metamask seed"]),
            "seed phrase.txt" => phrases(&["seed", "trust wallet", "tonkeeper seed", "wallet", "seed words", "wallet seed"]),
            "session_tokens.txt" => phrases(&["tokens", "api tokens", "github token", "discord token", "access tokens"]),
            "production.env" => phrases(&["prod", "server", "backend", "api", "deploy"]),
            "passwords.txt" => phrases(&["pass", "my passwords", "site passwords", "pass mail", "game passwords"]),
            "password_list.txt" => phrases(&["all passwords", "passwords export", "password base", "pass list"]),
            "passwords.csv" | "accounts_export.csv" | "chrome_passwords.csv" | "vault.kdbx" => PASSWORD_FILES,
            "coins.dat" => phrases(&["wallet", "bitcoin wallet", "btc wallet", "my wallet", "bitcoin core", "btc"]),
            _ => return vec![file.to_string()],
        },
        _ => return vec![file.to_string()],
    };
    let (_, extension) = file.rsplit_once('.').unwrap_or((file, "txt"));
    let names = names.some(seed, &format!("{place:?}/{root}/{file}"), 4);
    let mut names: Vec<String> = names.iter().map(|name| format!("{name}.{extension}")).collect();
    let Some((folder, _)) = file.rsplit_once('\\') else {
        return names;
    };
    let folders = if folder == "Wallets" {
        Names(&["Crypto", "Wallet", "My wallets", "Coins", "Crypto wallets", "Keys", "Cold wallet"], YEARS)
    } else {
        Names(&["Logins", "Accounts", "Access", "Web accounts", "Sites", "Work"], YEARS)
    };
    let folder = folders.pick(seed, folder);
    names.iter_mut().for_each(|name| *name = format!(r"{folder}\{name}"));
    names
}

// ============================================================================
// CONTENT
// ============================================================================

const DOCUMENTS_ROOT: &str = "Wallet_Backups_Vault";
const HEX: &str = "0123456789abcdef";
const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz0123456789";

/// Words that real recovery phrases are made of.
const WORDS: [&str; 64] = [
    "army", "banana", "bicycle", "blanket", "bridge", "cabbage", "canyon", "captain", "castle",
    "cereal", "cherry", "clever", "coconut", "copper", "cradle", "crystal", "dentist", "diamond",
    "dolphin", "donkey", "elephant", "fabric", "famous", "flower", "fossil", "galaxy", "garlic",
    "giraffe", "guitar", "hamster", "harvest", "hockey", "island", "ivory", "jacket", "jungle",
    "kangaroo", "kitchen", "ladder", "lemon", "library", "lobster", "magnet", "mosquito",
    "mushroom", "napkin", "nephew", "ocean", "orchard", "oyster", "panther", "pepper", "planet",
    "pottery", "puzzle", "rabbit", "ribbon", "salmon", "spider", "tornado", "trumpet", "velvet",
    "village", "zebra",
];

/// The same numbers every time for the same seed and label.
struct Random(u64);

impl Random {
    /// Whoever has read one decoy can work out its number, but not the seed or another number.
    fn new(seed: &str, label: &str) -> Self {
        if seed.starts_with("S-1-") {
            return Self::simple(seed, label);
        }
        let hash = crate::update::sha256(format!("{seed}\0{label}").as_bytes());
        Self(u64::from_le_bytes(hash[..8].try_into().unwrap()))
    }

    /// Can be turned back into the seed. For the decoys up to version 2.11, and for filling.
    fn simple(seed: &str, label: &str) -> Self {
        let bytes = seed.bytes().chain([0]).chain(label.bytes());
        Self(bytes.fold(0xcbf2_9ce4_8422_2325, |hash, b| {
            (hash ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
        }))
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn text(&mut self, alphabet: &str, len: usize) -> String {
        (0..len).map(|_| alphabet.as_bytes()[self.below(alphabet.len())] as char).collect()
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    fn phrase(&mut self) -> String {
        let mut words = Vec::new();
        while words.len() < 12 {
            let word = WORDS[self.below(WORDS.len())];
            if !words.contains(&word) {
                words.push(word);
            }
        }
        words.join(" ")
    }

    /// Some whole second between 2024-01-01 and mid-2026.
    fn date(&mut self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_704_067_200 + self.next() % 78_000_000)
    }
}

fn base64(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            let char = CHARS[(n >> (18 - 6 * i) & 63) as usize] as char;
            out.push(if i <= chunk.len() { char } else { '=' });
        }
    }
    out
}

fn keystore(r: &mut Random, address: &str) -> String {
    format!(
        r#"{{"address":"{address}","crypto":{{"cipher":"aes-128-ctr","ciphertext":"{}","cipherparams":{{"iv":"{}"}},"kdf":"scrypt","kdfparams":{{"dklen":32,"n":262144,"p":1,"r":8,"salt":"{}"}},"mac":"{}"}},"id":"{}-{}-4{}-a{}-{}","version":3}}"#,
        r.text(HEX, 64),
        r.text(HEX, 32),
        r.text(HEX, 64),
        r.text(HEX, 64),
        r.text(HEX, 8),
        r.text(HEX, 4),
        r.text(HEX, 3),
        r.text(HEX, 3),
        r.text(HEX, 12),
    )
}

/// The made-up owner of all accounts: 12 characters, like the gaps in the browser file.
fn owner(seed: &str) -> String {
    Random::new(seed, "owner").text(LOWER, 12)
}

fn password_table(r: &mut Random, owner: &str, sites: &[&str]) -> String {
    let mut out = String::from("name,url,username,password\r\n");
    for site in sites {
        let len = 11 + r.below(6);
        out += &format!("{site},https://{site}/login,{owner}@gmail.com,{}\r\n", r.text(ALNUM, len));
    }
    out
}

/// Telegram's file format: mark, program version, encrypted data, checksum.
fn telegram_file(r: &mut Random, len: usize) -> Vec<u8> {
    let mut out = b"TDF$".to_vec();
    out.extend(5_010_003u32.to_le_bytes());
    out.extend(r.bytes(len + 16));
    out
}

/// Bitcoin-style `wallet.dat`: a Berkeley DB file.
fn wallet_dat(r: &mut Random) -> Vec<u8> {
    let mut out = vec![0u8; 12];
    out.extend([0x62, 0x31, 0x05, 0x00, 0x09, 0, 0, 0, 0x00, 0x10, 0, 0, 0x00, 0x09, 0, 0]);
    out.resize(4096, 0);
    out.extend(r.bytes(4096 * 7));
    out
}

/// A KeePass database: mark, file version 4.0, header, and all else encrypted.
fn password_vault(r: &mut Random) -> Vec<u8> {
    let mut out = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\0\0\x04\0".to_vec();
    // AES, packed, then the random numbers that the encryption starts from.
    out.extend(b"\x02\x10\0\0\0\x31\xc1\xf2\xe6\xbf\x71\x43\x50\xbe\x58\x05\x21\x6a\xfc\x5a\xff");
    out.extend(b"\x03\x04\0\0\0\x01\0\0\0\x04\x20\0\0\0");
    out.extend(r.bytes(32));
    out.extend(b"\x07\x10\0\0\0");
    out.extend(r.bytes(16 + 4_096));
    out
}

fn browser_logins(r: &mut Random, owner: &str) -> Vec<u8> {
    let mut out = BROWSER_DB.to_vec();
    // Names also stand in the index of the database, so they must be the same everywhere.
    let gap = b"~~~~~~~~~~~~@gmail.com";
    for at in 0..out.len() - gap.len() {
        if out[at..].starts_with(gap) {
            out[at..at + owner.len()].copy_from_slice(owner.as_bytes());
        }
    }
    for byte in out.iter_mut().filter(|b| **b == b'~') {
        *byte = r.next() as u8;
    }
    out
}

/// Firefox encrypts names and passwords alike.
fn firefox_logins(r: &mut Random) -> Vec<u8> {
    let sites = ["https://accounts.google.com", "https://github.com", "https://www.binance.com", "https://discord.com"];
    let logins: Vec<String> = sites
        .iter()
        .enumerate()
        .map(|(i, site)| {
            let secret = |r: &mut Random, len| {
                let mut data = b"\x30\x42\x04\x10\xf8\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\x30\x14\x06\x08\x2a\x86\x48\x86\xf7\x0d\x03\x07\x04\x08".to_vec();
                data.extend(r.bytes(len));
                base64(&data)
            };
            let (name, password) = (secret(r, 34), secret(r, 26));
            format!(
                r#"{{"id":{},"hostname":"{site}","httpRealm":null,"formSubmitURL":"{site}","usernameField":"","passwordField":"","encryptedUsername":"{name}","encryptedPassword":"{password}","guid":"{{{}-{}-4{}-a{}-{}}}","encType":1}}"#,
                i + 1, r.text(HEX, 8), r.text(HEX, 4), r.text(HEX, 3), r.text(HEX, 3), r.text(HEX, 12),
            )
        })
        .collect();
    format!(r#"{{"nextId":{},"logins":[{}],"version":3}}"#, logins.len() + 1, logins.join(",")).into_bytes()
}

fn all_decoys(seed: &str) -> Vec<Decoy> {
    use Group::*;
    use Place::*;
    let owner = owner(seed);
    let mut list = Vec::new();
    let mut fillings: Vec<(&str, &str, u64, u64)> = Vec::new();
    let mut add = |group, place, root: &'static str, file: &str, make: &dyn Fn(&mut Random) -> Vec<u8>| {
        let mut r = Random::new(seed, &format!("{root}/{file}"));
        let (mut modified, content) = (r.date(), make(&mut r));
        // Few real files are dated to the full second. Up to version 2.11 all decoys were.
        if !seed.starts_with("S-1-") {
            let part = Random::new(seed, &format!("fraction of {root}/{file}")).below(10_000_000);
            modified += Duration::from_nanos(100 * part as u64);
        }
        let mut other_names = file_names(seed, place, root, file);
        let name = other_names.remove(0);
        list.push(Decoy { group, place, root, file: file.to_string(), name, other_names, content, filling: 0, former_filling: 0, modified });
    };

    add(Wallet, Main, "", r"Wallets\metamask_keystore.json", &|r| {
        let address = r.text(HEX, 40);
        keystore(r, &address).into_bytes()
    });
    add(Wallet, Main, "", r"Wallets\recovery_phrase.txt", &|r| {
        format!("Ledger\r\n{}\r\n\r\nTrust Wallet\r\n{}\r\n", r.phrase(), r.phrase()).into_bytes()
    });
    add(Wallet, Main, "", r"Wallets\exodus_seed.txt", &|r| {
        format!("exodus 12 words\r\n{}\r\npass: {}\r\n", r.phrase(), r.text(ALNUM, 13)).into_bytes()
    });
    add(Credentials, Main, "", r"Passwords\passwords.csv", &|r| {
        password_table(r, &owner, &["accounts.google.com", "github.com", "www.binance.com", "www.paypal.com", "discord.com"])
            .into_bytes()
    });
    add(Credentials, Main, "", r"Passwords\session_tokens.txt", &|r| {
        format!(
            "github ghp_{}\r\ndiscord {}.{}.{}\r\n",
            r.text(ALNUM, 36),
            r.text(ALNUM, 26),
            r.text(ALNUM, 6),
            r.text(ALNUM, 38)
        )
        .into_bytes()
    });
    add(Credentials, Main, "", r"Passwords\production.env", &|r| {
        format!(
            "NODE_ENV=production\nDATABASE_URL=postgres://app:{}@10.0.4.17:5432/main\nJWT_SECRET={}\nSTRIPE_SECRET_KEY=sk_live_{}\n",
            r.text(ALNUM, 20),
            r.text(HEX, 64),
            r.text(ALNUM, 24)
        )
        .into_bytes()
    });
    add(Telegram, Main, "", r"Telegram Desktop\tdata\key_datas", &|r| telegram_file(r, 364));
    add(Telegram, Main, "", r"Telegram Desktop\tdata\D877F783D5D3EF8Cs", &|r| telegram_file(r, 1_260));

    add(Wallet, Documents, DOCUMENTS_ROOT, "seed_recovery_backup.txt", &|r| {
        format!("MetaMask\r\n{}\r\n\r\nPhantom\r\n{}\r\n", r.phrase(), r.phrase()).into_bytes()
    });
    add(Credentials, Documents, DOCUMENTS_ROOT, "accounts_export.csv", &|r| {
        password_table(r, &owner, &["mail.google.com", "www.bybit.com", "store.steampowered.com", "www.instagram.com"])
            .into_bytes()
    });

    add(Wallet, Desktop, "Wallets", "seed phrase.txt", &|r| {
        format!("Trust Wallet\r\n{}\r\n\r\nTonkeeper\r\n{}\r\n", r.phrase(), r.phrase()).into_bytes()
    });
    add(Credentials, Desktop, "Wallets", "passwords.txt", &|r| {
        ["gmail", "binance", "steam", "discord"]
            .map(|site| format!("{site}  {owner}@gmail.com  {}\r\n", r.text(ALNUM, 14)))
            .concat()
            .into_bytes()
    });
    add(Wallet, Downloads, "Ledger Backup", "recovery_phrase.txt", &|r| {
        format!("Ledger Nano\r\n{}\r\n", r.phrase()).into_bytes()
    });
    add(Credentials, Downloads, "Ledger Backup", "chrome_passwords.csv", &|r| {
        password_table(r, &owner, &["accounts.google.com", "www.okx.com", "www.facebook.com", "vk.com"]).into_bytes()
    });

    for (root, file) in LARGE_FILES {
        let (group, place, make): (_, _, fn(&mut Random) -> Vec<u8>) = match root {
            "" => (Wallet, Main, wallet_dat),
            DOCUMENTS_ROOT => (Wallet, Documents, wallet_dat),
            "Wallets" => (Credentials, Desktop, |r| as_text(&r.bytes(220))),
            _ => (Credentials, Downloads, password_vault),
        };
        add(group, place, root, file, &make);
        fillings.push((root, file, 5, 0));
    }

    let address = Random::new(seed, "ethereum address").text(HEX, 40);
    let name = format!(r"keystore\UTC--2024-05-17T18-42-09.417203600Z--{address}");
    add(Wallet, Roaming, "Ethereum", &name, &|r| keystore(r, &address).into_bytes());
    add(Wallet, Roaming, "Zcash", "wallet.dat", &wallet_dat);
    add(Wallet, Roaming, "Bytecoin", "main.wallet", &|r| r.bytes(1_317));
    add(Wallet, Roaming, "com.liberty.jaxx", r"IndexedDB\file__0.indexeddb.leveldb\000003.log", &|r| {
        r.bytes(6_842)
    });
    add(Telegram, Roaming, "Kotatogram Desktop", r"tdata\key_datas", &|r| telegram_file(r, 364));
    add(Telegram, Roaming, "Kotatogram Desktop", r"tdata\D877F783D5D3EF8Cs", &|r| telegram_file(r, 1_148));

    let local_state = |r: &mut Random| {
        let mut key = b"DPAPI\x01\x00\x00\x00".to_vec();
        key.extend(r.bytes(254));
        format!(r#"{{"os_crypt":{{"encrypted_key":"{}"}},"profile":{{"last_used":"Default"}}}}"#, base64(&key))
            .into_bytes()
    };
    for root in ["7Star", "Torch"] {
        let base = if root == "7Star" { r"7Star\User Data" } else { "User Data" };
        add(Credentials, Local, root, &format!(r"{base}\Local State"), &local_state);
        add(Credentials, Local, root, &format!(r"{base}\Default\Login Data"), &|r| browser_logins(r, &owner));
    }

    for (place, root) in BROWSER_PROFILES {
        if root == FIREFOX_PROFILE {
            add(Credentials, place, root, "logins.json", &|r| firefox_logins(r));
            for (file, megabytes) in [("key4.db", 1), ("cookies.sqlite", 4)] {
                add(Credentials, place, root, file, &|r| browser_logins(r, &owner));
                fillings.push((root, file, megabytes, 0));
            }
            continue;
        }
        let passwords = if root.starts_with("Yandex") { "Ya Passman Data" } else { "Login Data" };
        for (file, megabytes, former) in [(passwords, 4, 6), (r"Network\Cookies", 8, 12), ("Web Data", 4, 6)] {
            add(Credentials, place, root, file, &|r| browser_logins(r, &owner));
            fillings.push((root, file, megabytes, former));
        }
    }
    for (root, file, megabytes, former) in fillings {
        for decoy in list.iter_mut().filter(|d| d.root == root && d.file == file) {
            // Up to twice as much, in whole pages like a real database.
            let pages = megabytes * 256;
            let more = Random::new(seed, &format!("size of {root}/{file}")).below(pages as usize);
            decoy.filling = (pages + more as u64) * 4096;
            decoy.former_filling = former << 20;
        }
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(name: &str) -> (PathBuf, Homes, GuardConfig) {
        let base = std::env::temp_dir().join(format!("vigil-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let base = clean_win_path(&base);
        let home = |dir: &str| {
            fs::create_dir_all(base.join(dir)).unwrap();
            Some(base.join(dir))
        };
        let homes = Homes {
            main: base.join(MAIN_DIR),
            documents: home("Documents"),
            desktop: home("Desktop"),
            downloads: home("Downloads"),
            roaming: home("Roaming"),
            local: home("Local"),
        };
        let mut cfg = GuardConfig::bare_for_tests();
        cfg.deploy_documents_baits = true;
        (base, homes, cfg)
    }

    #[test]
    fn content_is_stable_here_different_elsewhere_and_gives_nothing_away() {
        let (a, again, other) = (all_decoys("A"), all_decoys("A"), all_decoys("B"));
        for ((x, y), z) in a.iter().zip(&again).zip(&other) {
            assert!(x.content == y.content && x.modified == y.modified && x.file == y.file);
            assert_ne!(x.content, z.content, "{}", x.file);
            let text = format!("{}/{}/{}/{}", x.root, x.file, x.name, String::from_utf8_lossy(&x.content));
            let text = text.to_lowercase();
            for word in ["canary", "decoy", "tripwire", "synthetic", "honey", "placeholder", "vigil"] {
                assert!(!text.contains(word), "{word} in {}", x.file);
            }
            assert!(!x.file.ends_with("Login Data") || !text.contains("~~~"));
        }
        assert_eq!(base64(b"any carnal pleas"), "YW55IGNhcm5hbCBwbGVhcw==");
    }

    /// SHA-256 of "A", a zero byte and "B", taken from another program.
    #[test]
    fn numbers_come_from_a_hash_that_cannot_be_turned_back() {
        let expected = [0x76, 0xfe, 0x39, 0x25, 0xc7, 0x16, 0x73, 0x17];
        assert_eq!(Random::new("A", "B").0.to_le_bytes(), expected);
        assert_ne!(Random::new("A", "B").0, Random::simple("A", "B").0);
        assert_eq!(Random::new("S-1-5", "B").0, Random::simple("S-1-5", "B").0);
    }

    /// As if Vigil had never been here before.
    fn deploy_seeded(cfg: &GuardConfig, homes: &Homes, seed: &str) -> io::Result<Deployed> {
        deploy_with(cfg, homes, seed, &mut Ledger::default())
    }

    #[test]
    fn a_changed_decoy_stays_one_until_the_user_claims_it() {
        let (base, homes, cfg) = setup("changed");
        let file = base.join(ledger::FILE_NAME);
        let deploy = || deploy(&cfg, &homes, &file).unwrap();
        let first = deploy();
        assert!(first.changed.is_empty() && file.exists());

        // All of them at once, as a thief would do it: by a byte, or only by the date.
        for (i, path) in first.files.iter().enumerate() {
            let mut f = File::options().append(true).open(path).unwrap();
            if i % 2 == 0 {
                f.write_all(b"x").unwrap();
            } else {
                f.set_modified(SystemTime::now()).unwrap();
            }
        }
        let second = deploy();
        assert_eq!(second.files, first.files);
        assert_eq!((second.changed.len(), &second.dirs), (first.files.len(), &first.dirs));
        let in_program = first.files.iter().find(|f| f.ends_with(r"Zcash\wallet.dat")).unwrap();
        assert!(folder_owned_by(&second.among_programs, in_program, r"c:\x\zcashd.exe").is_none());

        let desktop = homes.desktop.clone().unwrap();
        // One with other text, and one of which only the date is different.
        let is_longer = |f: &&PathBuf| fs::read(f).unwrap().ends_with(b"x");
        let (longer, dated): (Vec<_>, Vec<_>) =
            second.changed.iter().filter(|f| f.starts_with(&desktop)).partition(is_longer);
        let (a, b) = (longer[0].clone(), dated[0].clone());
        let text = fs::read(&a).unwrap();
        // Claimed with a new name: it moves, and the decoy is back in its old place.
        let moved = answer(&file, &a, Answer::MineRename).unwrap().unwrap();
        assert!(moved.to_string_lossy().contains(" (мой)."), "{moved:?}");
        assert_eq!(fs::read(&moved).unwrap(), text);
        let third = deploy();
        assert!(third.files.contains(&a) && !third.changed.contains(&a) && !third.files.contains(&moved));
        assert_ne!(fs::read(&a).unwrap(), text);

        // Claimed without one: it stays, is not watched, and a decoy stands next to it.
        let text = fs::read(&b).unwrap();
        assert_eq!(answer(&file, &b, Answer::MineKeep).unwrap(), Some(b.clone()));
        let fourth = deploy();
        assert!(!fourth.files.contains(&b) && !fourth.changed.contains(&b));
        assert_eq!(fourth.files.len(), first.files.len());
        assert_eq!(fs::read(&b).unwrap(), text);
        assert_eq!(deploy().files, fourth.files);

        // Only what is a changed decoy can be answered for.
        assert!(answer(&file, &moved, Answer::Restore).is_err() && moved.exists());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_decoy_with_older_content_is_replaced_without_asking() {
        let (base, homes, cfg) = setup("update");
        let path = main_decoy(&homes, "A", "exodus_seed.txt");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "of an earlier version").unwrap();
        let at = UNIX_EPOCH + Duration::from_secs(1_710_000_000);
        File::options().append(true).open(&path).unwrap().set_modified(at).unwrap();
        let mut ledger = Ledger::default();
        ledger.put(&clean_win_path(&path), 21, at);
        let deployed = deploy_with(&cfg, &homes, "A", &mut ledger).unwrap();
        assert!(deployed.changed.is_empty() && deployed.files.contains(&path));
        assert_ne!(fs::read(&path).unwrap(), b"of an earlier version");
        fs::remove_dir_all(&base).unwrap();
    }

    fn all_files(dir: &Path) -> Vec<PathBuf> {
        let entries = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path());
        entries.flat_map(|p| if p.is_dir() { all_files(&p) } else { vec![p] }).collect()
    }

    #[test]
    fn nobody_can_work_out_where_the_decoys_are() {
        let (a, homes_a, cfg) = setup("secret-a");
        let (b, homes_b, _) = setup("secret-b");
        let (list_a, list_b) = (a.join(ledger::FILE_NAME), b.join(ledger::FILE_NAME));
        let first = deploy(&cfg, &homes_a, &list_a).unwrap().files;
        let other = deploy(&cfg, &homes_b, &list_b).unwrap().files;
        let personal = |base: &Path, files: &[PathBuf]| -> Vec<PathBuf> {
            let inside = files.iter().filter_map(|f| f.strip_prefix(base).ok());
            inside.filter(|f| ["Documents", "Desktop", "Downloads"].iter().any(|d| f.starts_with(d))).map(Path::to_path_buf).collect()
        };
        assert_ne!(personal(&a, &first), personal(&b, &other));
        let sid = current_user_sid().unwrap();
        let by_sid: Vec<_> = all_decoys(&sid).iter().map(|d| d.modified).collect();
        assert!(first.iter().chain(&other).all(|f| !by_sid.contains(&fs::metadata(f).unwrap().modified().unwrap())));

        // The list is damaged: the second copy knows the same decoys.
        fs::write(&list_a, "damaged").unwrap();
        deploy(&cfg, &homes_b, &list_b).unwrap(); // So that it is read again.
        let again = deploy(&cfg, &homes_a, &list_a).unwrap();
        assert!(again.files == first && again.changed.is_empty());
        assert_eq!(ledger::secret(&list_a).unwrap().len(), 32);
        for base in [a, b] {
            fs::remove_dir_all(&base).unwrap();
        }
    }

    #[test]
    fn predictable_decoys_make_way_for_secret_ones() {
        let (base, homes, cfg) = setup("predictable");
        let list = base.join(ledger::FILE_NAME);
        let sid = current_user_sid().unwrap();
        // With the list that belongs to them, and without it.
        for listed in [true, false] {
            let _ = fs::remove_file(&list);
            let _ = fs::remove_file(base.join("decoys.toml.bak"));
            ledger::with(&base.join("another"), |_| ());
            let old = if listed {
                ledger::with(&list, |ledger| deploy_with(&cfg, &homes, &sid, ledger)).unwrap()
            } else {
                deploy_seeded(&cfg, &homes, &sid).unwrap()
            };
            let mine = homes.desktop.clone().unwrap().join("mine.txt");
            fs::write(&mine, "the user's own").unwrap();
            let new = deploy(&cfg, &homes, &list).unwrap();
            assert!(new.changed.is_empty() && new.files.len() == old.files.len());
            let ours = |f: &PathBuf| *f != mine && !f.to_string_lossy().contains("decoys.toml");
            let mut left: Vec<_> = all_files(&base).into_iter().filter(ours).collect();
            let mut files = new.files.clone();
            left.sort();
            files.sort();
            assert_eq!(left, files, "listed: {listed}");
            assert!(mine.exists());

            // Another main folder: the decoys move, and nothing stays behind.
            let moved = Homes { main: base.join("Elsewhere"), ..homes.clone() };
            deploy(&cfg, &moved, &list).unwrap();
            assert!(!homes.main.exists());
            for file in all_files(&base) {
                fs::remove_file(file).unwrap();
            }
        }
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    #[ignore = "puts one small file into the recycle bin"]
    fn a_changed_decoy_can_be_put_back() {
        let (base, homes, cfg) = setup("back");
        let file = base.join(ledger::FILE_NAME);
        let path = deploy(&cfg, &homes, &file).unwrap().files[0].clone();
        let before = fs::read(&path).unwrap();
        fs::write(&path, "x").unwrap();
        assert_eq!(answer(&file, &path, Answer::Restore).unwrap(), None);
        assert!(!path.exists());
        assert!(deploy(&cfg, &homes, &file).unwrap().changed.is_empty());
        assert_eq!(fs::read(&path).unwrap(), before);
        fs::remove_dir_all(&base).unwrap();
    }

    fn main_decoy(homes: &Homes, seed: &str, former: &str) -> PathBuf {
        let decoys = all_decoys(seed);
        let decoy = decoys.iter().find(|d| d.place == Place::Main && d.file.ends_with(&format!(r"\{former}")));
        homes.main.join(&decoy.unwrap().name)
    }

    #[test]
    fn names_differ_between_computers_and_fit_their_content() {
        let mut desktops = std::collections::HashSet::new();
        let mut sizes = std::collections::HashSet::new();
        let personal = [Place::Main, Place::Documents, Place::Desktop, Place::Downloads];
        for i in 0..300 {
            let seed = format!("S-1-5-21-{i}");
            let mut paths = std::collections::HashSet::new();
            for decoy in all_decoys(&seed) {
                let roots = root_names(&seed, decoy.place, decoy.root);
                assert_eq!(roots, root_names(&seed, decoy.place, decoy.root));
                let path = Path::new(r"C:\x").join(&roots[0]).join(&decoy.name);
                assert!(paths.insert((decoy.place as u8, path.to_string_lossy().to_lowercase())), "twice: {path:?}");
                if personal.contains(&decoy.place) && decoy.group != Group::Telegram {
                    assert_ne!(decoy.name, decoy.file);
                    assert!(decoy.place == Place::Main || !roots.iter().any(|name| name == decoy.root));
                }
                let expected = match decoy.group {
                    Group::Wallet => "Ловушка: криптокошелёк",
                    Group::Telegram => "Ловушка: Telegram",
                    Group::Credentials if matches!(decoy.place, Place::Local | Place::Roaming) => "Ловушка: пароли браузера",
                    Group::Credentials => "Ловушка: пароли и токены",
                };
                assert_eq!(category(&path), expected, "{path:?}");
                if is_browser_profile(decoy.root) {
                    let name = Path::new(&roots[0]).file_name().unwrap().to_string_lossy().into_owned();
                    assert!((is_profile_name(&name) || decoy.root == FIREFOX_PROFILE) && *name < *"Default", "{name}");
                }
                if matches!(decoy.place, Place::Documents | Place::Desktop | Place::Downloads) {
                    assert!(roots.iter().all(|name| **name < *".ssh"), "{roots:?}");
                }
                if decoy.former_filling == 12 << 20 {
                    sizes.insert(decoy.filling);
                }
                if decoy.place == Place::Desktop {
                    desktops.insert(roots[0].clone());
                }
            }
        }
        assert!(desktops.len() > 50 && sizes.len() > 300, "{} {}", desktops.len(), sizes.len());
        assert!(["Default", "Profile 1", "Guest Profile", "BrowserMetrics"].iter().all(|n| !is_profile_name(n)));
    }

    #[test]
    fn the_first_folders_hold_something_large() {
        for seed in ["A", "B", "C"] {
            let decoys = all_decoys(seed);
            for place in [Place::Main, Place::Desktop, Place::Documents, Place::Downloads] {
                let large: Vec<_> = decoys.iter().filter(|d| d.place == place && d.filling > 0).collect();
                assert_eq!(large.len(), 1, "{place:?}");
                assert!((5 << 20..10 << 20).contains(&large[0].filling));
                let expected = if matches!(place, Place::Main | Place::Documents) { "Ловушка: криптокошелёк" } else { "Ловушка: пароли и токены" };
                assert_eq!(category(Path::new(&large[0].name)), expected, "{}", large[0].name);
                assert!(large[0].name.contains('.'));
            }
            let masks = ["seed", "pass", "ledger", "wallet"];
            for d in decoys.iter().filter(|d| d.name.ends_with(".txt") && d.file != r"Passwords\session_tokens.txt") {
                assert!(masks.iter().any(|mask| d.name.rsplit('\\').next().unwrap().contains(mask)), "{}", d.name);
            }
        }
    }

    /// An update adds the large files to the folders that the version before has made.
    #[test]
    fn a_large_file_joins_the_decoys_already_there() {
        let (base, homes, cfg) = setup("large");
        deploy_seeded(&cfg, &homes, "A").unwrap();
        let folder = homes.desktop.clone().unwrap().join(&root_names("A", Place::Desktop, "Wallets")[0]);
        let decoys = all_decoys("A");
        let large = decoys.iter().find(|d| d.place == Place::Desktop && d.filling > 0).unwrap();
        fs::remove_file(folder.join(&large.name)).unwrap();
        deploy_seeded(&cfg, &homes, "A").unwrap();
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 3);
        assert!(large.placed_in(&folder).is_unchanged());
        assert_eq!(fs::read_dir(homes.desktop.as_ref().unwrap()).unwrap().count(), 1);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn decoys_with_names_of_another_version_are_cleared_away() {
        let (base, homes, cfg) = setup("names");
        let mut ledger = Ledger::default();
        let first = deploy_with(&cfg, &homes, "A", &mut ledger).unwrap();
        let at = UNIX_EPOCH + Duration::from_secs(1_710_000_000);
        let desktop = homes.desktop.clone().unwrap();
        let place = |path: PathBuf, ledger: &mut Ledger| {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "decoy").unwrap();
            File::options().append(true).open(&path).unwrap().set_modified(at).unwrap();
            ledger.put(&clean_win_path(&path), 5, at);
            path
        };
        let alone = place(desktop.join(r"!Old name\mnemonic.txt"), &mut ledger);
        let beside = place(first.files[0].with_file_name("former.txt"), &mut ledger);
        let elsewhere = place(base.join(r"Other\former.txt"), &mut ledger);
        let changed = place(desktop.join(r"!Changed\former.txt"), &mut ledger);
        let missing = place(desktop.join(r"!Changed\missing.txt"), &mut ledger);
        fs::write(&changed, "the user's own").unwrap();
        fs::remove_file(&missing).unwrap();
        let mine = place(desktop.join(r"!Mixed\former.txt"), &mut ledger).with_file_name("mine.txt");
        fs::write(&mine, "the user's own").unwrap();

        let second = deploy_with(&cfg, &homes, "A", &mut ledger).unwrap();
        assert_eq!(second.files, first.files);
        assert!(second.files.iter().all(|file| file.exists()) && second.changed.is_empty());
        assert!(!alone.parent().unwrap().exists() && !beside.exists());
        assert!(elsewhere.exists() && changed.exists() && mine.exists());
        assert_eq!(fs::read_dir(mine.parent().unwrap()).unwrap().count(), 1);
        assert!(!ledger.is_placed(&alone) && !ledger.is_placed(&changed) && !ledger.is_placed(&missing));
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn names_used_everywhere_before_are_given_up() {
        let (base, homes, cfg) = setup("renamed");
        let mut old = Vec::new();
        let there_before = |d: &&Decoy| !matches!(d.place, Place::Roaming | Place::Local) && d.filling == 0;
        for decoy in all_decoys("A").iter().filter(there_before) {
            let path = homes.get(decoy.place).unwrap().join(decoy.root).join(&decoy.file);
            let same = Decoy { content: decoy.content.clone(), file: decoy.file.clone(), name: decoy.name.clone(), other_names: Vec::new(), ..*decoy };
            write_decoy(&path, &same).unwrap();
            old.push((decoy.group, path));
        }
        let mine = homes.desktop.clone().unwrap().join(r"Wallets\mine.txt");
        fs::write(&mine, "the user's own").unwrap();
        let deployed = deploy_seeded(&cfg, &homes, "A").unwrap();
        assert!(old.iter().all(|(group, path)| path.exists() == (*group == Group::Telegram)));
        assert!(mine.exists() && !homes.downloads.as_ref().unwrap().join("Ledger Backup").exists());
        assert!(deployed.files.iter().all(|file| file.exists()));
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_folder_the_user_already_has_is_not_used() {
        let (base, homes, mut cfg) = setup("taken");
        let desktop = homes.desktop.clone().unwrap();
        let names = root_names("A", Place::Desktop, "Wallets");
        fs::create_dir_all(desktop.join(&names[0])).unwrap();
        fs::write(desktop.join(&names[0]).join("mine.txt"), "the user's own").unwrap();
        let on_desktop = |d: &Deployed| d.dirs.iter().filter(|dir| dir.starts_with(&desktop)).cloned().collect::<Vec<_>>();
        let first = deploy_seeded(&cfg, &homes, "A").unwrap();
        assert_eq!(on_desktop(&first), [desktop.join(&names[1])]);
        // Even if the first name becomes free, the decoys stay where they are and none is lost.
        fs::remove_dir_all(desktop.join(&names[0])).unwrap();
        assert_eq!(deploy_seeded(&cfg, &homes, "A").unwrap().files, first.files);
        cfg.deploy_documents_baits = false;
        deploy_seeded(&cfg, &homes, "A").unwrap();
        assert_eq!(fs::read_dir(&desktop).unwrap().count(), 0);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn decoys_come_and_go_with_the_settings() {
        let (base, homes, mut cfg) = setup("decoys");
        let first = deploy_seeded(&cfg, &homes, "A").unwrap();
        let elsewhere = |d: &&Decoy| !is_browser_profile(d.root);
        assert_eq!(first.files.len(), all_decoys("A").iter().filter(elsewhere).count());
        assert!(first.files.iter().all(|file| file.is_file()));
        assert_eq!(first.dirs.len(), 11);
        for home in [&homes.documents, &homes.desktop, &homes.downloads] {
            use std::os::windows::fs::MetadataExt;
            let folder = fs::read_dir(home.as_ref().unwrap()).unwrap().flatten().next().unwrap();
            assert!(folder.metadata().unwrap().file_attributes() & 2 != 0, "hidden");
        }
        // The next start finds them again and changes nothing.
        assert_eq!(deploy_seeded(&cfg, &homes, "A").unwrap().files, first.files);

        cfg.decoys_among_programs = false;
        cfg.deploy_documents_baits = false;
        let less = deploy_seeded(&cfg, &homes, "A").unwrap();
        assert_eq!(less.dirs, [clean_win_path(&homes.main)]);
        for home in [&homes.documents, &homes.desktop, &homes.downloads, &homes.roaming, &homes.local] {
            assert_eq!(fs::read_dir(home.as_ref().unwrap()).unwrap().count(), 0);
        }
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn folders_of_real_programs_are_left_alone() {
        let (base, homes, cfg) = setup("real");
        let roaming = homes.roaming.clone().unwrap();
        // There before us, even with a file of the same name.
        fs::create_dir_all(roaming.join("Zcash")).unwrap();
        fs::write(roaming.join("Zcash").join("wallet.dat"), "real").unwrap();
        fs::create_dir_all(roaming.join("Bytecoin")).unwrap();
        let mut ledger = Ledger::default();
        let deployed = deploy_with(&cfg, &homes, "A", &mut ledger).unwrap();
        assert_eq!(fs::read(roaming.join("Zcash").join("wallet.dat")).unwrap(), b"real");
        assert!(!deployed.dirs.contains(&roaming.join("Zcash")));
        assert_eq!(fs::read_dir(roaming.join("Bytecoin")).unwrap().count(), 0);

        // Installed later: our file goes, theirs stays and is not watched.
        assert!(deployed.dirs.contains(&roaming.join("Ethereum")));
        let decoy_in = |name: &str| {
            deployed.files.iter().find(|f| f.starts_with(roaming.join(name))).unwrap().clone()
        };
        let (wallet, jaxx) = (decoy_in("Ethereum"), decoy_in("com.liberty.jaxx"));
        let owner = |decoy: &Path, exe: &str| folder_owned_by(&deployed.among_programs, decoy, exe).map(Path::to_path_buf);
        let geth = r"C:\Program Files\Geth\geth.exe";
        assert!(owner(&wallet, geth).is_none(), "nobody has moved in");
        fs::write(roaming.join("Ethereum").join("geth.ipc"), "real").unwrap();
        // Noticed at once, not only at the next look.
        assert_eq!(owner(&wallet, geth), Some(roaming.join("Ethereum")));
        assert!(owner(Path::new(&wallet.to_string_lossy().to_uppercase()), geth).is_some());
        assert!(owner(&wallet, r"C:\Geth\thief.exe").is_none() && owner(&jaxx, geth).is_none());
        assert!(owner(&main_decoy(&homes, "A", "exodus_seed.txt"), geth).is_none());
        // The file alone does not switch the decoy off: a thief may have put it there.
        let deployed = deploy_with(&cfg, &homes, "A", &mut ledger).unwrap();
        assert!(deployed.files.contains(&wallet));
        ledger.give_up(&roaming.join("Ethereum"));
        let deployed = deploy_with(&cfg, &homes, "A", &mut ledger).unwrap();
        assert!(!deployed.dirs.contains(&roaming.join("Ethereum")));
        let left: Vec<_> = fs::read_dir(roaming.join("Ethereum")).unwrap().flatten().collect();
        assert_eq!(left.len(), 1);
        // Uninstalled: the place is free for a decoy again.
        fs::remove_dir_all(roaming.join("Ethereum")).unwrap();
        assert!(deploy_with(&cfg, &homes, "A", &mut ledger).unwrap().files.contains(&wallet));
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_made_up_profile_stands_before_the_real_ones() {
        let (base, homes, mut cfg) = setup("profile");
        let data = homes.local.clone().unwrap().join(r"Google\Chrome\User Data");
        for dir in [r"Default\Network", r"Profile 1\Network"] {
            fs::create_dir_all(data.join(dir)).unwrap();
            fs::write(data.join(dir).join("Cookies"), "real").unwrap();
        }
        let profile = homes.local.clone().unwrap().join(&root_names("A", Place::Local, BROWSER_PROFILES[0].1)[0]);
        assert_eq!(profile.parent(), Some(data.as_path()));
        // From version 2.5, with the same name and size everywhere.
        let old = data.join("Backup Profile");
        for decoy in all_decoys("A").into_iter().filter(|d| d.root == BROWSER_PROFILES[0].1) {
            write_decoy(&old.join(&decoy.file), &Decoy { filling: decoy.former_filling, ..decoy }).unwrap();
        }
        // Without a rule that lets the browser in, nothing is put there.
        deploy_seeded(&cfg, &homes, "A").unwrap();
        assert!(!profile.exists() && !old.exists());
        cfg.protected_apps.push(crate::config::ProtectedAppRule {
            name: "Chrome".into(),
            category: crate::config::BROWSERS.into(),
            enabled: true,
            is_custom: false,
            directory: data.clone(),
            allowed_executables: vec![r"c:\program files\google\chrome\application\chrome.exe".into()],
        });
        let deployed = deploy_seeded(&cfg, &homes, "A").unwrap();
        let ours: Vec<_> = deployed.files.iter().filter(|f| f.starts_with(&profile)).collect();
        assert_eq!(ours.len(), 3);
        assert!(!homes.local.as_ref().unwrap().join("Yandex").exists());
        assert!((8..17).contains(&(fs::metadata(profile.join(r"Network\Cookies")).unwrap().len() >> 20)));
        let first = fs::read_dir(&data).unwrap().flatten().next().unwrap();
        assert_eq!(first.path(), profile);
        assert_eq!(deploy_seeded(&cfg, &homes, "A").unwrap().files, deployed.files);
        // The real files are listed as such, the made-up ones are not.
        let groups = crate::canary::collect_browser_groups(&cfg);
        assert_eq!(groups[0].1.len(), 2, "{groups:?}");
        assert!(cfg.is_process_allowed(
            r"c:\program files\google\chrome\application\chrome.exe",
            &profile.join("Login Data")
        ));
        cfg.protected_apps[0].enabled = false;
        deploy_seeded(&cfg, &homes, "A").unwrap();
        assert!(!profile.exists() && data.join(r"Default\Network\Cookies").exists());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_folder_no_longer_used_is_cleared_of_decoys_only() {
        let (base, homes, cfg) = setup("moved");
        let seed = current_user_sid().unwrap_or_default();
        deploy_seeded(&cfg, &homes, &seed).unwrap();
        let mine = main_decoy(&homes, &seed, "exodus_seed.txt").with_file_name("mine.txt");
        fs::write(&mine, "the user's own").unwrap();
        withdraw_main(&homes.main, &base.join(ledger::FILE_NAME));
        assert_eq!(fs::read_dir(&homes.main).unwrap().count(), 1);
        assert_eq!(fs::read_dir(mine.parent().unwrap()).unwrap().count(), 1);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn files_of_the_user_are_never_replaced() {
        let (base, homes, cfg) = setup("own");
        let mine = main_decoy(&homes, "A", "passwords.csv");
        fs::create_dir_all(mine.parent().unwrap()).unwrap();
        fs::write(&mine, "the user's own").unwrap();
        let first = deploy_seeded(&cfg, &homes, "A").unwrap();
        // Written into a decoy later on.
        let edited = main_decoy(&homes, "A", "recovery_phrase.txt");
        assert!(first.files.contains(&edited));
        fs::write(&edited, "real words").unwrap();
        let gone = main_decoy(&homes, "A", "exodus_seed.txt");
        fs::remove_file(&gone).unwrap();

        let again = deploy_seeded(&cfg, &homes, "A").unwrap();
        assert_eq!(fs::read(&mine).unwrap(), b"the user's own");
        assert_eq!(fs::read(&edited).unwrap(), b"real words");
        assert!(!again.files.contains(&mine) && !again.files.contains(&edited));
        assert!(again.files.contains(&gone), "a deleted decoy comes back");
        // Switching the decoys off leaves them alone too.
        let mut off = cfg.clone();
        (off.decoy_wallets, off.decoy_credentials) = (false, false);
        deploy_seeded(&off, &homes, "A").unwrap();
        assert!(mine.exists() && edited.exists() && !gone.exists());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn decoys_of_earlier_versions_are_replaced() {
        let (base, homes, cfg) = setup("old");
        let old = homes.main.with_file_name(OLD_MAIN_DIR);
        let docs = homes.documents.clone().unwrap().join(DOCUMENTS_ROOT);
        for (dir, files) in [(&old, &OLD_MAIN_FILES[..]), (&docs, &OLD_DOCUMENT_FILES[..])] {
            for (file, size) in files {
                fs::create_dir_all(dir.join(file).parent().unwrap()).unwrap();
                fs::write(dir.join(file), vec![b'x'; *size as usize]).unwrap();
            }
        }
        fs::write(docs.join("mine.txt"), "the user's own").unwrap();
        let deployed = deploy_seeded(&cfg, &homes, "A").unwrap();
        assert!(!old.exists());
        assert!(!deployed.files.iter().any(|file| file.starts_with(&docs)));
        assert_eq!(fs::read_dir(&docs).unwrap().count(), 1);
        assert_eq!(fs::read(docs.join("mine.txt")).unwrap(), b"the user's own");
        fs::remove_dir_all(&base).unwrap();
    }
}
