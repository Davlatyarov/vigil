use crate::config::GuardConfig;
use crate::decoys::{self, Homes};
use crate::ledger;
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
    pub among_programs: Vec<decoys::ProgramFolder>,
    /// Decoys that somebody has changed; the user has to say what they are.
    pub changed_decoys: Vec<PathBuf>,
    pub protected_groups: Vec<(PathBuf, Vec<PathBuf>)>,
    pub browser_groups: Vec<(PathBuf, Vec<PathBuf>)>,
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
    if !main.exists() {
        fs::create_dir_all(&main)
            .with_context(|| format!("Не удалось создать папку ловушек: {}", main.display()))?;
        decoys::hide(&main);
    }
    let canary_root = clean_win_path(&main);
    // Up to version 2.4 they lay next to the program, where no thief looks, and in 2.5 in a folder
    // with the same name everywhere, and in one that could be worked out up to 2.11.
    let list = crate::folders::data(base_dir).join(ledger::FILE_NAME);
    let former = [base_dir.join(decoys::MAIN_DIR), decoys::former_main_dir()];
    for former in former.into_iter().chain(decoys::predictable_main_dirs()) {
        if former.is_dir() && clean_win_path(&former) != canary_root {
            decoys::withdraw_main(&former, &list);
        }
    }
    let deployed = decoys::deploy(cfg, &Homes::of_this_user(canary_root.clone()), &list)
        .context("Не удалось создать ловушки")?;
    Ok(WatchedTargets {
        canary_root,
        canary_files: deployed.files,
        canary_dirs: deployed.dirs,
        among_programs: deployed.among_programs,
        changed_decoys: deployed.changed,
        protected_groups: collect_protected_groups(cfg),
        browser_groups: collect_browser_groups(cfg),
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
    let apps = cfg.protected_apps.iter().filter(|r| !r.is_browser());
    for rule in apps.filter(|r| r.enabled && r.directory.exists()) {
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

pub fn collect_browser_groups(cfg: &GuardConfig) -> Vec<(PathBuf, Vec<PathBuf>)> {
    cfg.protected_apps
        .iter()
        .filter(|r| r.is_browser() && r.enabled && r.directory.exists())
        .map(|r| {
            let dir = clean_win_path(&r.directory);
            let files = collect_browser_secrets(&dir);
            (dir, files)
        })
        .filter(|(_, files)| !files.is_empty())
        .collect()
}

/// Files of browsers with passwords, cookies, cards and login tokens. "Local State" and
/// "Preferences" are left out: harmless programs read them to list the profiles.
const BROWSER_SECRETS: [&str; 23] = [
    "Login Data",
    "Login Data For Account",
    "Cookies",
    "Extension Cookies",
    "Web Data",
    "Account Web Data",
    "Ya Passman Data",
    "Ya Passman Data For Account",
    "Ya Credit Cards",
    "Ya Credit Cards For Account",
    "Ya Autofill Data",
    "Ya Autofill Data For Account",
    "Device Bound Sessions",
    "trusted_vault.pb",
    // Firefox
    "logins.json",
    "logins-backup.json",
    "key4.db",
    "key3.db",
    "cookies.sqlite",
    "formhistory.sqlite",
    // Addresses, cards and passports, now and in earlier versions.
    "autofill.db",
    "autofill-profiles.json",
    "storage-sync-v2.sqlite",
];

pub fn is_browser_secret(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| BROWSER_SECRETS.iter().any(|secret| name.eq_ignore_ascii_case(secret)))
}

/// Where browser extensions keep their data: wallets their encrypted keys, password managers their
/// vault. All extensions are covered, so that no list of wallets has to be kept up to date.
const EXTENSION_DATA: &str = "Local Extension Settings";
const EXTENSION_DATABASES: &str = "IndexedDB";
const EXTENSION_DATABASE_PREFIX: &str = "chrome-extension_";
/// The same for Firefox, now and in earlier versions.
const FIREFOX_DATABASES: &str = r"storage\default";
const FIREFOX_DATABASE_PREFIX: &str = "moz-extension+++";
const FIREFOX_EXTENSION_DATA: &str = "browser-extension-data";
/// The wallet built into Brave.
const BRAVE_WALLET: &str = "BraveWallet";

/// Whether `path` is a file in one of the folders above, other than a mere log or lock.
pub fn is_extension_data(path: &Path) -> bool {
    let low = path.to_string_lossy().to_lowercase();
    let inside = [
        r"\local extension settings\",
        r"\indexeddb\chrome-extension_",
        r"\storage\default\moz-extension+++",
        r"\browser-extension-data\",
        r"\bravewallet\",
    ]
    .iter()
    .any(|part| low.contains(part));
    let name = low.rsplit('\\').next().unwrap_or("");
    inside && !matches!(name, "lock" | "log" | "log.old" | ".metadata-v2") && !path.is_dir()
}

/// Files with secrets, and whole folders of extensions. Every profile is a folder in `dir`; with
/// Opera, `dir` can be a profile itself.
fn collect_browser_secrets(dir: &Path) -> Vec<PathBuf> {
    let subdirs = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path());
    let mut files = Vec::new();
    for profile in std::iter::once(dir.to_path_buf()).chain(subdirs) {
        let network = profile.join("Network");
        // The last one is what every profile of Firefox has, and a made-up one has not.
        if !network.exists() && !profile.join("Preferences").exists() && !profile.join("prefs.js").exists() {
            continue;
        }
        if profile.file_name().is_some_and(|name| decoys::is_profile_name(&name.to_string_lossy())) && !profile.join("Preferences").exists() {
            continue; // Watched as a decoy.
        }
        for place in [&profile, &network] {
            let entries = fs::read_dir(place).into_iter().flatten().flatten();
            files.extend(entries.map(|e| e.path()).filter(|p| is_browser_secret(p) && p.is_file()));
        }
        files.extend([EXTENSION_DATA, FIREFOX_EXTENSION_DATA, BRAVE_WALLET].map(|name| profile.join(name)).into_iter().filter(|p| p.is_dir()));
        for (place, prefix) in
            [(EXTENSION_DATABASES, EXTENSION_DATABASE_PREFIX), (FIREFOX_DATABASES, FIREFOX_DATABASE_PREFIX)]
        {
            let databases = fs::read_dir(profile.join(place)).into_iter().flatten().flatten();
            files.extend(
                databases
                    .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
                    .map(|e| e.path())
                    .filter(|p| p.is_dir()),
            );
        }
    }
    files.sort();
    files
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
    fn secrets_of_all_browser_profiles_are_found() {
        let dir = std::env::temp_dir().join(format!("vigil-browser-{}", std::process::id()));
        let data = dir.join("User Data");
        for file in [
            r"Local State",
            r"Default\Preferences",
            r"Default\Login Data",
            r"Default\History",
            r"Default\Network\Cookies",
            r"Default\Network\TransportSecurity",
            r"Profile 7\Preferences",
            r"Profile 7\Ya Passman Data",
            r"ShaderCache\Cookies",
            r"2x.default\key4.db",
            r"ab.default\key4.db",
            r"ab.default\prefs.js",
            r"ab.default\storage\default\moz-extension+++1-2^userContextId=4294967295\idb\1.sqlite",
            r"ab.default\storage\default\https+++example.com\idb\1.sqlite",
            r"ab.default\browser-extension-data\a@b\storage.js",
            r"Default\Local Extension Settings\abc\000003.log",
            r"Default\IndexedDB\chrome-extension_abc_0.indexeddb.leveldb\000003.log",
            r"Default\IndexedDB\https_example.com_0.indexeddb.leveldb\000003.log",
        ] {
            let path = data.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "a").unwrap();
        }
        let mut cfg = GuardConfig::bare_for_tests();
        cfg.protected_apps.push(ProtectedAppRule {
            name: "Browser".into(),
            category: "Браузеры".into(),
            enabled: true,
            is_custom: false,
            directory: data.clone(),
            allowed_executables: vec![],
        });
        assert!(collect_protected_groups(&cfg).is_empty());
        let groups = collect_browser_groups(&cfg);
        let clean = clean_win_path(&data);
        let found: Vec<_> =
            groups[0].1.iter().map(|f| f.strip_prefix(&clean).unwrap().to_str().unwrap()).collect();
        assert_eq!(
            found,
            [
                r"Default\IndexedDB\chrome-extension_abc_0.indexeddb.leveldb",
                r"Default\Local Extension Settings",
                r"Default\Login Data",
                r"Default\Network\Cookies",
                r"Profile 7\Ya Passman Data",
                r"ab.default\browser-extension-data",
                r"ab.default\key4.db",
                r"ab.default\storage\default\moz-extension+++1-2^userContextId=4294967295"
            ]
        );
        let wallet = data.join(r"Default\Local Extension Settings\abc");
        assert!(is_extension_data(&wallet.join("000003.log")));
        assert!(!is_extension_data(&wallet.join("LOG")));
        let firefox = data.join(r"ab.default\storage\default");
        assert!(is_extension_data(&firefox.join(r"moz-extension+++1-2^userContextId=4294967295\idb\1.sqlite")));
        assert!(!is_extension_data(&firefox.join(r"https+++example.com\idb\1.sqlite")));
        assert!(!is_extension_data(&wallet));
        assert!(is_extension_data(&data.join(r"Default\BraveWallet\Brave Wallet Storage\000003.log")));
        assert!(is_browser_secret(&data.join(r"ab.default\autofill.db")));
        assert!(!is_extension_data(&data.join(r"Default\IndexedDB\https_example.com_0.indexeddb.leveldb\000003.log")));
        fs::remove_dir_all(&dir).unwrap();
    }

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
