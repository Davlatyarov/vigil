use crate::decoys::{default_main_dir, former_main_dir, predictable_main_dirs, MAIN_DIR, OLD_MAIN_DIR};
use crate::folders;
use crate::lang::Lang;
use crate::storage::{set_aside_broken, with_suffix, write_atomic};
use crate::signature::{self, Signature};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResponseMode {
    Alert,
    Suspend,
    Terminate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectedAppRule {
    pub name: String,
    #[serde(default = "default_category")]
    pub category: String,
    pub enabled: bool,
    #[serde(default)]
    pub is_custom: bool,
    pub directory: PathBuf,
    pub allowed_executables: Vec<String>,
}

pub const BROWSERS: &str = "Браузеры";

/// Antivirus programs read everything. All of these folders are closed to ordinary programs.
const SECURITY_PROGRAMS: [&str; 11] = [
    r"c:\program files\windows defender\",
    r"c:\program files\kaspersky lab\",
    r"c:\program files (x86)\kaspersky lab\",
    r"c:\program files\eset\",
    r"c:\program files\drweb\",
    r"c:\program files\common files\doctor web\",
    r"c:\program files\avast software\",
    r"c:\program files\avg\",
    r"c:\program files\bitdefender\",
    r"c:\program files\malwarebytes\",
    r"c:\program files\norton\",
];

impl ProtectedAppRule {
    /// Browsers keep thousands of files in their folder, and other programs look into it for
    /// harmless reasons. Only the files with secrets are guarded there.
    pub fn is_browser(&self) -> bool {
        self.category == BROWSERS && !self.is_custom
    }
}

/// Rules for browsers once covered no more than the cookies of the first profile. Returns the
/// folder with all profiles if `dir` is such an old one.
fn browser_data_dir(dir: &Path) -> Option<PathBuf> {
    let low = normalize_path_key(dir);
    if low.ends_with(r"\user data\default\network") {
        dir.ancestors().nth(2).map(Path::to_path_buf)
    } else if low.ends_with(r"\opera stable\network") || low.ends_with(r"\opera gx stable\network") {
        dir.parent().map(Path::to_path_buf)
    } else {
        None
    }
}

fn default_category() -> String {
    "Приложения".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardConfig {
    #[serde(default = "default_true")]
    pub protection_enabled: bool,
    pub response_mode: ResponseMode,
    /// Freeze instead of terminate when a real program folder (not a decoy) is touched:
    /// legitimate software reads those too, and a frozen process can be resumed.
    #[serde(default = "default_true")]
    pub freeze_in_protected_apps: bool,
    pub canary_dir: PathBuf,
    pub poll_interval_ms: u64,
    #[serde(default = "default_true")]
    pub use_kernel_audit_when_elevated: bool,
    /// Stop a program while it is still opening a decoy (see `instant`).
    #[serde(default = "default_true")]
    pub instant_freeze: bool,
    #[serde(default = "default_true")]
    pub enable_notifications: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    /// Without it the icon next to the clock comes only for as long as a notification.
    #[serde(default = "default_true")]
    pub show_tray_icon: bool,

    #[serde(default = "default_true")]
    pub anti_clipper_enabled: bool,
    #[serde(default = "default_true")]
    pub decoy_wallets: bool,
    #[serde(default = "default_true")]
    pub decoy_credentials: bool,
    #[serde(default = "default_true")]
    pub decoy_telegram: bool,
    #[serde(default)]
    pub deploy_documents_baits: bool,
    /// Decoys in the folders of old wallets and browsers, where thieves look first.
    #[serde(default = "default_true")]
    pub decoys_among_programs: bool,

    pub log_file: PathBuf,
    #[serde(default = "default_incidents_file")]
    pub incidents_file: PathBuf,

    pub trusted_system_paths: Vec<String>,
    #[serde(default)]
    pub user_exclusions: Vec<String>,
    /// Folders and programs the user deleted from the lists. The automatic search at start skips
    /// them; pressing the search button brings them back.
    #[serde(default)]
    pub removed_by_user: Vec<String>,
    /// Settings from before 2.11 have none: everything was Russian then.
    #[serde(default = "russian")]
    pub language: Lang,
    /// Look for new versions when the window is opened and install them.
    #[serde(default = "default_true")]
    pub auto_update: bool,
    /// Where to look instead of the usual place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_url: Option<String>,
    /// The page that explains Vigil after the installation.
    #[serde(default = "default_true")]
    pub welcome_shown: bool,
    /// What the user has been told and need not hear again.
    #[serde(default)]
    pub told: Vec<String>,
    /// Set when the settings file was unreadable; shown to the user once.
    #[serde(skip)]
    pub load_warning: Option<String>,
    pub protected_apps: Vec<ProtectedAppRule>,
    /// Who signed the allowed programs, by entry. Nothing is noted for places that only
    /// administrators can write to; an empty list means the program has no signature.
    #[serde(default)]
    pub publishers: BTreeMap<String, Vec<String>>,
}

fn russian() -> Lang {
    Lang::Ru
}

fn default_true() -> bool {
    true
}

fn default_incidents_file() -> PathBuf {
    PathBuf::from(folders::JOURNAL)
}

impl Default for GuardConfig {
    fn default() -> Self {
        let mut cfg = Self {
            protection_enabled: true,
            // A frozen program can be brought back if Vigil was wrong.
            response_mode: ResponseMode::Suspend,
            freeze_in_protected_apps: true,
            canary_dir: default_main_dir(),
            poll_interval_ms: 150,
            use_kernel_audit_when_elevated: true,
            instant_freeze: true,
            enable_notifications: true,
            minimize_to_tray: true,
            show_tray_icon: true,
            anti_clipper_enabled: true,
            decoy_wallets: true,
            decoy_credentials: true,
            decoy_telegram: true,
            deploy_documents_baits: true,
            decoys_among_programs: true,
            log_file: PathBuf::from(folders::LOG),
            incidents_file: default_incidents_file(),
            trusted_system_paths: vec![
                "c:\\windows\\explorer.exe".to_string(),
                "c:\\windows\\system32\\searchprotocolhost.exe".to_string(),
                "c:\\windows\\system32\\searchindexer.exe".to_string(),
                "c:\\windows\\system32\\svchost.exe".to_string(),
                "c:\\windows\\system32\\wbem\\wmiprvse.exe".to_string(),
                "c:\\programdata\\microsoft\\windows defender\\platform\\".to_string(),
            ],
            user_exclusions: Vec::new(),
            removed_by_user: Vec::new(),
            language: Lang::of_windows(),
            auto_update: true,
            update_url: None,
            welcome_shown: true,
            told: Vec::new(),
            load_warning: None,
            protected_apps: Vec::new(),
            publishers: BTreeMap::new(),
        };
        cfg.scan_and_sync_installed_apps();
        cfg
    }
}

impl GuardConfig {
    /// Automatically discovers installed applications on ANY Windows 10/11 PC:
    /// - All Telegram Desktop copies (main AppData + portable/second Telegram copies on C:, D:, E:, etc.)
    /// - Discord, Signal, Viber
    /// - Steam (`config` session & inventory tokens)
    /// - Crypto Wallets (Exodus, Electrum, Atomic Wallet, Ledger Live)
    /// - Password/FTP tools & Keys (Bitwarden, FileZilla, `.ssh`)
    /// - Browsers (Chrome, Yandex Browser, Brave, Opera GX, Opera, Edge, Firefox)
    /// Returns the number of newly added rules.
    pub fn scan_and_sync_installed_apps(&mut self) -> usize {
        let mut added_count = 0;

        let appdata =
            std::env::var("APPDATA").unwrap_or_else(|_| "C:\\Users\\Default\\AppData\\Roaming".to_string());
        let local_appdata =
            std::env::var("LOCALAPPDATA").unwrap_or_else(|_| "C:\\Users\\Default\\AppData\\Local".to_string());
        let user_profile =
            std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".to_string());

        let appdata_p = PathBuf::from(&appdata);
        let local_p = PathBuf::from(&local_appdata);
        let profile_p = PathBuf::from(&user_profile);
        let local_low = local_appdata.to_lowercase();

        // --------------------------------------------------------------------
        // 1. Discover all Telegram Desktop executables & portable `tdata` copies
        // --------------------------------------------------------------------
        let mut discovered_tg_exes: Vec<PathBuf> = Vec::new();
        for reg_key in [
            r"HKCU\Software\Classes\tdesktop.tg\DefaultIcon",
            r"HKCU\Software\Classes\tg\DefaultIcon",
        ] {
            if let Some(p) = detect_exe_from_registry(reg_key) {
                push_unique_path(&mut discovered_tg_exes, p);
            }
        }

        // Scan common portable locations across drives C..H (`<Drive>:\Telegram*`, `<Drive>:\Programs\Telegram*`, Desktop/Downloads)
        for drive_letter in ['C', 'D', 'E', 'F', 'G'] {
            let root = PathBuf::from(format!("{drive_letter}:\\"));
            if !root.exists() {
                continue;
            }
            for base in [
                root.clone(),
                root.join("Programs"),
                root.join("Program Files"),
                root.join("Soft"),
            ] {
                collect_telegram_exes_in_parent(&base, &mut discovered_tg_exes);
            }
        }
        collect_telegram_exes_in_parent(&profile_p.join("Desktop"), &mut discovered_tg_exes);
        collect_telegram_exes_in_parent(&profile_p.join("Downloads"), &mut discovered_tg_exes);

        // Build global Telegram executable allowlist for main `%APPDATA%\Telegram Desktop\tdata`
        let main_tg_tdata = appdata_p.join("Telegram Desktop").join("tdata");
        let mut main_tg_allowed = vec![
            appdata_p
                .join("Telegram Desktop")
                .join("Telegram.exe")
                .to_string_lossy()
                .to_lowercase(),
            local_p
                .join("Telegram Desktop")
                .join("Telegram.exe")
                .to_string_lossy()
                .to_lowercase(),
            "c:\\program files\\telegram desktop\\telegram.exe".to_string(),
            "c:\\program files\\windowsapps\\telegrammessengerllp.telegramdesktop_*".to_string(),
        ];
        // Anybody can put a Telegram.exe into the places searched above, so trust in the main
        // session takes more than the name.
        for tg_exe in &discovered_tg_exes {
            if !self.lets_in(&main_tg_tdata, tg_exe) && is_telegram(tg_exe) {
                add_exe_and_updater(tg_exe, &mut main_tg_allowed);
            }
        }

        if main_tg_tdata.exists() {
            if self.upsert_discovered_rule(
                "Telegram Desktop (Основной AppData)",
                "Мессенджеры",
                main_tg_tdata.clone(),
                main_tg_allowed,
                true,
            ) {
                added_count += 1;
            }
        }

        // Add SEPARATE rules for every portable/secondary Telegram that has its own local `tdata` (e.g. D:\Programs\Telegram Desktop\tdata)!
        let main_tdata_norm = normalize_path_key(&main_tg_tdata);
        for tg_exe in &discovered_tg_exes {
            if let Some(tg_dir) = tg_exe.parent() {
                let portable_tdata = tg_dir.join("tdata");
                if portable_tdata.exists()
                    && normalize_path_key(&portable_tdata) != main_tdata_norm
                {
                    // A new folder is taken as it is. Later only the real Telegram may join it.
                    let known = self.has_rule_for(&portable_tdata);
                    let mut local_allowed = Vec::new();
                    if !known || (!self.lets_in(&portable_tdata, tg_exe) && is_telegram(tg_exe)) {
                        add_exe_and_updater(tg_exe, &mut local_allowed);
                    }
                    let label = format!("Telegram Desktop ({})", tg_dir.display());
                    if self.upsert_discovered_rule(
                        &label,
                        "Мессенджеры",
                        portable_tdata,
                        local_allowed,
                        true,
                    ) {
                        added_count += 1;
                    }
                }
            }
        }

        // --------------------------------------------------------------------
        // 2. Discord / Signal / Viber
        // --------------------------------------------------------------------
        for (folder_name, title, local_dir_name) in [
            ("discord", "Discord — Токен аккаунта", "discord"),
            ("discordptb", "Discord PTB — Токен аккаунта", "discordptb"),
            ("discordcanary", "Discord Canary — Токен аккаунта", "discordcanary"),
        ] {
            let db_dir = appdata_p
                .join(folder_name)
                .join("Local Storage")
                .join("leveldb");
            if db_dir.exists() {
                let allowed = vec![format!("{local_low}\\{local_dir_name}\\")];
                if self.upsert_discovered_rule(title, "Мессенджеры", db_dir, allowed, true) {
                    added_count += 1;
                }
            }
        }

        let signal_dir = appdata_p.join("Signal");
        if signal_dir.exists() {
            let allowed = vec![format!("{local_low}\\programs\\signal-desktop\\")];
            if self.upsert_discovered_rule(
                "Signal Desktop — База сообщений",
                "Мессенджеры",
                signal_dir,
                allowed,
                true,
            ) {
                added_count += 1;
            }
        }

        let viber_dir = appdata_p.join("ViberPC");
        if viber_dir.exists() {
            let allowed = vec![format!("{local_low}\\viber\\")];
            if self.upsert_discovered_rule(
                "Viber Desktop — Сессия аккаунта",
                "Мессенджеры",
                viber_dir,
                allowed,
                true,
            ) {
                added_count += 1;
            }
        }

        // --------------------------------------------------------------------
        // 3. Steam (Account Session & Inventory Protection)
        // --------------------------------------------------------------------
        if let Some(steam_dir) = detect_steam_root() {
            let steam_cfg = steam_dir.join("config");
            if steam_cfg.exists() {
                let mut steam_prefix = steam_dir.to_string_lossy().to_lowercase();
                if !steam_prefix.ends_with('\\') {
                    steam_prefix.push('\\');
                }
                let allowed = vec![
                    steam_prefix,
                    "c:\\program files (x86)\\common files\\steam\\".to_string(),
                ];
                if self.upsert_discovered_rule(
                    "Steam — Авторизация и Инвентарь",
                    "Игры",
                    steam_cfg,
                    allowed,
                    true,
                ) {
                    added_count += 1;
                }
            }
        }

        // --------------------------------------------------------------------
        // 4. Desktop Crypto Wallets (Exodus, Electrum, Atomic, Ledger Live)
        // --------------------------------------------------------------------
        let exodus_wallet = appdata_p.join("Exodus").join("exodus.wallet");
        if exodus_wallet.exists() {
            let allowed = vec![
                format!("{local_low}\\exodus\\"),
                "c:\\program files\\exodus\\".to_string(),
            ];
            if self.upsert_discovered_rule(
                "Exodus — Криптокошелёк (seed.seco)",
                "Криптокошельки",
                exodus_wallet,
                allowed,
                true,
            ) {
                added_count += 1;
            }
        }

        let electrum_wallets = appdata_p.join("Electrum").join("wallets");
        if electrum_wallets.exists() {
            let allowed = vec![
                "c:\\program files\\electrum\\".to_string(),
                "c:\\program files (x86)\\electrum\\".to_string(),
            ];
            if self.upsert_discovered_rule(
                "Electrum — Файлы криптокошельков",
                "Криптокошельки",
                electrum_wallets,
                allowed,
                true,
            ) {
                added_count += 1;
            }
        }

        let atomic_db = appdata_p
            .join("atomic")
            .join("Local Storage")
            .join("leveldb");
        if atomic_db.exists() {
            let allowed = vec![format!("{local_low}\\programs\\atomic\\")];
            if self.upsert_discovered_rule(
                "Atomic Wallet — Ключи кошелька",
                "Криптокошельки",
                atomic_db,
                allowed,
                true,
            ) {
                added_count += 1;
            }
        }

        let ledger_dir = appdata_p.join("Ledger Live");
        if ledger_dir.exists() {
            let allowed = vec!["c:\\program files\\ledger live\\".to_string()];
            if self.upsert_discovered_rule(
                "Ledger Live — Профиль кошелька",
                "Криптокошельки",
                ledger_dir,
                allowed,
                true,
            ) {
                added_count += 1;
            }
        }

        // --------------------------------------------------------------------
        // 5. Password Managers, FTP & SSH Keys
        // --------------------------------------------------------------------
        let bitwarden_dir = appdata_p.join("Bitwarden");
        if bitwarden_dir.exists() {
            let allowed = vec![
                format!("{local_low}\\programs\\bitwarden\\"),
                "c:\\program files\\bitwarden\\".to_string(),
            ];
            if self.upsert_discovered_rule(
                "Bitwarden — Хранилище паролей",
                "Пароли и Ключи",
                bitwarden_dir,
                allowed,
                true,
            ) {
                added_count += 1;
            }
        }

        let filezilla_dir = appdata_p.join("FileZilla");
        if filezilla_dir.exists() {
            let allowed = vec![
                "c:\\program files\\filezilla ftp client\\".to_string(),
                "c:\\program files (x86)\\filezilla ftp client\\".to_string(),
            ];
            if self.upsert_discovered_rule(
                "FileZilla — Пароли FTP/SFTP серверов",
                "Пароли и Ключи",
                filezilla_dir,
                allowed,
                true,
            ) {
                added_count += 1;
            }
        }

        let ssh_dir = profile_p.join(".ssh");
        if ssh_dir.exists() {
            let allowed = vec![
                "c:\\windows\\system32\\openssh\\".to_string(),
                "c:\\program files\\git\\".to_string(),
            ];
            if self.upsert_discovered_rule(
                "OpenSSH / Git — Приватные ключи (.ssh)",
                "Пароли и Ключи",
                ssh_dir,
                allowed,
                false, // Optional toggle so custom IDE/SSH tools can be whitelisted if desired
            ) {
                added_count += 1;
            }
        }

        // --------------------------------------------------------------------
        // 6. Browsers: only the files with passwords, cookies and cards, in all profiles
        // --------------------------------------------------------------------
        let opera = || {
            vec![
                format!("{local_low}\\programs\\opera\\"),
                "c:\\program files\\opera\\".to_string(),
                "c:\\program files\\opera gx\\".to_string(),
            ]
        };
        let yandex = format!("{local_low}\\yandex\\yandexbrowser\\");
        let browser_candidates = [
            (
                "Google Chrome — Пароли и Куки",
                local_p.join(r"Google\Chrome\User Data"),
                vec![
                    "c:\\program files\\google\\chrome\\".to_string(),
                    "c:\\program files (x86)\\google\\chrome\\".to_string(),
                    format!("{local_low}\\google\\chrome\\application\\"),
                ],
                Some("Google LLC"),
            ),
            (
                "Яндекс Браузер — Пароли и Куки",
                local_p.join(r"Yandex\YandexBrowser\User Data"),
                vec![
                    "c:\\program files (x86)\\yandex\\yandexbrowser\\".to_string(),
                    "c:\\program files\\yandex\\yandexbrowser\\".to_string(),
                    format!("{yandex}application\\"),
                    format!("{yandex}user data\\rescuetool\\"),
                ],
                Some("YANDEX LLC"),
            ),
            (
                "Brave Browser — Пароли и Куки",
                local_p.join(r"BraveSoftware\Brave-Browser\User Data"),
                vec![
                    "c:\\program files\\bravesoftware\\".to_string(),
                    format!("{local_low}\\bravesoftware\\brave-browser\\application\\"),
                ],
                None,
            ),
            (
                "Opera GX — Пароли и Куки",
                appdata_p.join(r"Opera Software\Opera GX Stable"),
                [vec![format!("{local_low}\\programs\\opera gx\\")], opera()].concat(),
                None,
            ),
            (
                "Opera — Пароли и Куки",
                appdata_p.join(r"Opera Software\Opera Stable"),
                opera(),
                None,
            ),
        ];

        // From the site, and from the Microsoft Store.
        let firefox = [
            ("Mozilla Firefox — Пароли и Куки", appdata_p.join(r"Mozilla\Firefox\Profiles")),
            (
                "Mozilla Firefox (Microsoft Store) — Пароли и Куки",
                local_p.join(r"Packages\Mozilla.Firefox_n80bbvh6b1yt2\LocalCache\Roaming\Mozilla\Firefox\Profiles"),
            ),
        ]
        .map(|(title, profiles)| {
            let allowed = vec![
                "c:\\program files\\mozilla firefox\\".to_string(),
                "c:\\program files (x86)\\mozilla firefox\\".to_string(),
                "c:\\program files\\windowsapps\\mozilla.firefox_*".to_string(),
            ];
            (title, profiles, allowed, None)
        });
        let edge = (
            "Microsoft Edge — Пароли и Куки",
            local_p.join(r"Microsoft\Edge\User Data"),
            ["edge", "edgecore", "edgewebview", "edgeupdate"]
                .iter()
                .map(|part| format!("c:\\program files (x86)\\microsoft\\{part}\\"))
                .chain(["c:\\program files\\microsoft\\edge\\".to_string()])
                .collect(),
            None,
        );
        for (title, data_dir, allowed, publisher) in browser_candidates.into_iter().chain([edge]).chain(firefox) {
            if !data_dir.exists() {
                continue;
            }
            if let Some(name) = publisher {
                // Known beforehand, so it need not be learned from whatever lies there.
                for entry in allowed.iter().filter(|entry| !is_admin_only(entry)) {
                    self.publishers.insert(entry.clone(), vec![name.to_string()]);
                }
            }
            if self.upsert_discovered_rule(title, BROWSERS, data_dir, allowed, true) {
                added_count += 1;
            }
        }

        // Known programs that look through all files. Only where no malware can take their place:
        // others are trusted by the user, not by guesswork.
        for fm_candidate in [
            PathBuf::from("C:\\Program Files\\Everything\\Everything.exe"),
            PathBuf::from("C:\\Program Files\\WizTree\\WizTree64.exe"),
        ] {
            if fm_candidate.exists() {
                let low = fm_candidate.to_string_lossy().to_lowercase();
                if !self
                    .user_exclusions
                    .iter()
                    .any(|e| e.to_lowercase() == low)
                    && !self.removed_by_user.contains(&low)
                {
                    self.user_exclusions.push(fm_candidate.to_string_lossy().to_string());
                    added_count += 1;
                }
            }
        }

        added_count
    }

    fn has_rule_for(&self, directory: &Path) -> bool {
        let key = normalize_path_key(directory);
        self.protected_apps.iter().any(|r| normalize_path_key(&r.directory) == key)
    }

    /// On the list already, which saves reading the program to check its signature.
    fn lets_in(&self, directory: &Path, exe: &Path) -> bool {
        let (key, exe) = (normalize_path_key(directory), normalize_path_key(exe));
        self.protected_apps
            .iter()
            .any(|r| normalize_path_key(&r.directory) == key && r.allowed_executables.contains(&exe))
    }

    /// The real session folder of a running messenger: a portable copy keeps `tdata` next to its
    /// exe, while a normal install keeps it in `%APPDATA%\<App> Desktop\tdata` — away from the exe
    /// when the program is installed somewhere like `D:\Programs`. `appdata` is passed in so the
    /// search can be tested without depending on the machine.
    fn session_of_in(exe: &Path, appdata: Option<&Path>) -> Option<PathBuf> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(r"TelegramForcePortable\tdata"));
            candidates.push(dir.join("tdata"));
        }
        if let (Some(appdata), Some(stem)) = (appdata, exe.file_stem().and_then(|s| s.to_str())) {
            candidates.push(appdata.join(format!("{stem} Desktop")).join("tdata"));
        }
        candidates.into_iter().find(|session| session.is_dir())
    }

    /// The real session folder of this running messenger, portable or in `%APPDATA%`.
    pub fn session_of(exe: &Path) -> Option<PathBuf> {
        Self::session_of_in(exe, std::env::var_os("APPDATA").map(PathBuf::from).as_deref())
    }

    /// The session folder of this running messenger, if nobody guards it yet and the user has not
    /// taken it off the list.
    pub fn unguarded_session_of(&self, exe: &Path) -> Option<PathBuf> {
        let session = Self::session_of(exe)?;
        let removed = self.removed_by_user.contains(&normalize_path_key(&session));
        (!removed && !self.has_rule_for(&session)).then_some(session)
    }

    /// What to tell the user about a running messenger whose session they switched off or took off
    /// the list. `None` if it is guarded, or if it is new and Vigil can guard it by itself.
    pub fn how_to_guard_again(&self, exe: &Path) -> Option<&'static str> {
        let key = normalize_path_key(&Self::session_of(exe)?);
        let mut rules = self.protected_apps.iter().filter(|r| normalize_path_key(&r.directory) == key).peekable();
        if rules.peek().is_some() {
            return (!rules.any(|r| r.enabled)).then_some("Его охрана выключена. Включите её на вкладке «Защита».");
        }
        self.removed_by_user
            .contains(&key)
            .then_some("Его охрана убрана. Верните её на вкладке «Защита» кнопкой «Искать».")
    }

    /// Starts to guard the session of a Telegram whose signature has been checked. It is allowed
    /// into this folder only, not into the sessions of other copies.
    pub fn guard_session(&mut self, exe: &Path, session: PathBuf) -> bool {
        let mut allowed = Vec::new();
        add_exe_and_updater(exe, &mut allowed);
        for entry in &allowed {
            self.publishers.insert(entry.clone(), vec![TELEGRAM_PUBLISHER.to_string()]);
        }
        let label = format!("Telegram Desktop ({})", exe.parent().unwrap_or(exe).display());
        self.upsert_discovered_rule(&label, "Мессенджеры", session, allowed, true)
    }

    fn upsert_discovered_rule(
        &mut self,
        name: &str,
        category: &str,
        directory: PathBuf,
        allowed: Vec<String>,
        default_enabled: bool,
    ) -> bool {
        let key = normalize_path_key(&directory);
        if let Some(existing) = self
            .protected_apps
            .iter_mut()
            .find(|r| normalize_path_key(&r.directory) == key)
        {
            if existing.category == "Приложения" {
                existing.category = category.to_string();
            }
            for a in allowed {
                if !existing.allowed_executables.contains(&a) {
                    existing.allowed_executables.push(a);
                }
            }
            false
        } else if self.removed_by_user.contains(&key) {
            false
        } else {
            self.protected_apps.push(ProtectedAppRule {
                name: name.to_string(),
                category: category.to_string(),
                enabled: default_enabled,
                is_custom: false,
                directory,
                allowed_executables: allowed,
            });
            true
        }
    }

    pub fn remove_protected_app(&mut self, idx: usize) {
        if idx < self.protected_apps.len() {
            let rule = self.protected_apps.remove(idx);
            self.remember_removed(normalize_path_key(&rule.directory));
        }
    }

    pub fn remove_trusted_program(&mut self, idx: usize) {
        if idx < self.user_exclusions.len() {
            let path = self.user_exclusions.remove(idx);
            self.remember_removed(path.to_lowercase());
        }
    }

    fn remember_removed(&mut self, key: String) {
        if !self.removed_by_user.contains(&key) {
            self.removed_by_user.push(key);
        }
    }

    /// The search button: also offers again the folders the user had deleted. Programs removed
    /// from the trusted list stay out, trust is only given on purpose.
    pub fn search_again(&mut self) -> usize {
        self.removed_by_user.retain(|key| key.ends_with(".exe"));
        self.scan_and_sync_installed_apps()
    }

    pub fn add_custom_protected_app(
        &mut self,
        display_name: String,
        directory: PathBuf,
        exe_path: PathBuf,
    ) {
        self.remember_choice(&exe_path.to_string_lossy());
        let mut allowed = Vec::new();
        add_exe_and_updater(&exe_path, &mut allowed);

        let key = normalize_path_key(&directory);
        if let Some(existing) = self
            .protected_apps
            .iter_mut()
            .find(|r| normalize_path_key(&r.directory) == key)
        {
            existing.enabled = true;
            for a in allowed {
                if !existing.allowed_executables.contains(&a) {
                    existing.allowed_executables.push(a);
                }
            }
        } else {
            // Insert custom rules at the very top of the list for instant visibility
            self.protected_apps.insert(
                0,
                ProtectedAppRule {
                    name: display_name,
                    category: "Своя программа".to_string(),
                    enabled: true,
                    is_custom: true,
                    directory,
                    allowed_executables: allowed,
                },
            );
        }
    }

    /// Never fails because of a damaged file: falls back to the last good copy, then to defaults.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if !path.exists() {
            let cfg = Self::default();
            cfg.save(path)?;
            return Ok(cfg);
        }
        let backup = with_suffix(path, ".bak");
        let error = match Self::read(path) {
            Ok((mut cfg, raw, moved)) => {
                if fs::read_to_string(&backup).ok().as_deref() != Some(raw.as_str()) {
                    let _ = write_atomic(&backup, &raw);
                }
                if cfg.scan_and_sync_installed_apps() > 0 || moved {
                    let _ = cfg.save(path);
                }
                return Ok(cfg);
            }
            Err(e) => e,
        };

        let (mut cfg, what) = match Self::read(&backup) {
            Ok((cfg, ..)) => (cfg, "Загружены последние рабочие настройки."),
            Err(_) => (Self::default(), "Загружены настройки по умолчанию."),
        };
        let kept = set_aside_broken(path);
        let place = kept.as_deref().unwrap_or(path).display();
        cfg.load_warning = Some(format!("{what} Повреждённый файл: {place} ({error:#})"));
        // If the file could not be moved away, leave it alone for now.
        if kept.is_some() {
            cfg.save(path)?;
        }
        Ok(cfg)
    }

    /// The settings, their text, and whether a place in them has changed, which has to be saved.
    fn read(path: &Path) -> Result<(Self, String, bool)> {
        let mut raw = fs::read_to_string(path);
        for _ in 0..5 {
            // Bad text will not get better, but a file held by another program will.
            if !raw.as_ref().is_err_and(|e| e.kind() != ErrorKind::InvalidData) || !path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
            raw = fs::read_to_string(path);
        }
        let raw = raw.context("не удалось прочитать")?;
        let mut cfg: Self = toml::from_str(&raw).context("ошибка в тексте")?;
        // The old folder name gave the decoys away.
        if cfg.canary_dir.file_name().is_some_and(|name| name == OLD_MAIN_DIR) {
            cfg.canary_dir.set_file_name(MAIN_DIR);
        }
        let moved = cfg.canary_dir == Path::new(MAIN_DIR)
            || cfg.canary_dir == former_main_dir()
            || predictable_main_dirs().contains(&cfg.canary_dir);
        if moved {
            cfg.canary_dir = default_main_dir();
        }
        let renamed = cfg.log_file == Path::new(folders::OLD_LOG) || cfg.incidents_file == Path::new(folders::OLD_JOURNAL);
        if cfg.log_file == Path::new(folders::OLD_LOG) {
            cfg.log_file = PathBuf::from(folders::LOG);
        }
        if cfg.incidents_file == Path::new(folders::OLD_JOURNAL) {
            cfg.incidents_file = default_incidents_file();
        }
        let moved = moved || renamed;
        // Parts of paths were accepted once and matched far too much.
        for rule in &mut cfg.protected_apps {
            rule.allowed_executables.retain(|entry| is_absolute(entry));
            if !rule.is_browser() {
                continue;
            }
            if let Some(dir) = browser_data_dir(&rule.directory) {
                rule.directory = dir;
                rule.name = rule.name.replace("Куки и Сессии", "Пароли и Куки");
                // Was off by default.
                rule.enabled = true;
                // The search adds the folders again, more narrowly; single programs were
                // chosen by the user.
                rule.allowed_executables.retain(|entry| entry.ends_with(".exe"));
            }
        }
        for key in &mut cfg.removed_by_user {
            if let Some(dir) = browser_data_dir(Path::new(key)) {
                *key = normalize_path_key(&dir);
            }
        }
        Ok((cfg, raw, moved))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let serialized = toml::to_string_pretty(self).context("Failed to serialize config")?;
        write_atomic(path, &serialized)
            .with_context(|| format!("Не удалось сохранить настройки: {}", path.display()))?;
        let _ = write_atomic(&with_suffix(path, ".bak"), &serialized);
        Ok(())
    }

    pub fn resolved_canary_dir(&self, base_dir: &Path) -> PathBuf {
        if self.canary_dir.is_relative() {
            base_dir.join(&self.canary_dir)
        } else {
            self.canary_dir.clone()
        }
    }

    pub fn resolved_log_file(&self, base_dir: &Path) -> PathBuf {
        if self.log_file.is_relative() {
            base_dir.join(&self.log_file)
        } else {
            self.log_file.clone()
        }
    }

    pub fn resolved_incidents_file(&self, base_dir: &Path) -> PathBuf {
        if self.incidents_file.is_relative() {
            base_dir.join(&self.incidents_file)
        } else {
            self.incidents_file.clone()
        }
    }

    /// Response for a hit on a protected program folder or, if `false`, on a decoy.
    pub fn response_for(&self, is_protected_app: bool) -> ResponseMode {
        match self.response_mode {
            ResponseMode::Terminate if is_protected_app && self.freeze_in_protected_apps => {
                ResponseMode::Suspend
            }
            mode => mode,
        }
    }

    /// Trusted for every folder: system processes and the user's whitelist.
    pub fn is_globally_trusted(&self, exe_path_lower: &str) -> bool {
        self.trusted_system_paths
            .iter()
            .chain(&self.user_exclusions)
            .any(|entry| self.accepts(entry, exe_path_lower))
            || SECURITY_PROGRAMS.iter().any(|entry| entry_covers(entry, exe_path_lower))
    }

    /// Allowed in at least one protected folder, not necessarily in the accessed one.
    pub fn is_allowed_in_some_app(&self, exe_path_lower: &str) -> bool {
        self.protected_apps
            .iter()
            .filter(|rule| rule.enabled)
            .flat_map(|rule| &rule.allowed_executables)
            .any(|entry| self.accepts(entry, exe_path_lower))
    }

    /// The profiles of the guarded browser that this program belongs to.
    pub fn data_of_browser(&self, exe_path_lower: &str) -> Option<&Path> {
        let mut rules = self.protected_apps.iter().filter(|rule| rule.enabled && rule.is_browser());
        rules
            .find(|rule| rule.allowed_executables.iter().any(|entry| self.accepts(entry, exe_path_lower)))
            .map(|rule| rule.directory.as_path())
    }

    pub fn is_process_allowed(&self, exe_path_lower: &str, accessed_path: &Path) -> bool {
        self.is_globally_trusted(exe_path_lower)
            || self
                .rule_for(accessed_path)
                .is_some_and(|rule| rule.allowed_executables.iter().any(|e| self.accepts(e, exe_path_lower)))
            || (is_personal(accessed_path) && is_cloud_program(exe_path_lower))
    }

    /// The program lies where an allowed one should, but its signature is not the right one.
    pub fn is_impostor(&self, exe_path_lower: &str, accessed_path: &Path) -> bool {
        let of_rule = self.rule_for(accessed_path).map(|rule| rule.allowed_executables.as_slice());
        !self.is_process_allowed(exe_path_lower, accessed_path)
            && self
                .user_exclusions
                .iter()
                .chain(of_rule.unwrap_or_default())
                .any(|entry| entry_covers(entry, exe_path_lower))
    }

    fn rule_for(&self, accessed_path: &Path) -> Option<&ProtectedAppRule> {
        let accessed = normalize_path_key(accessed_path);
        self.protected_apps
            .iter()
            .find(|rule| rule.enabled && is_inside(&accessed, &normalize_path_key(&rule.directory)))
    }

    /// Whether `entry` of a list of allowed programs lets this one through. Where any program can
    /// write, the right place is not enough: the publisher has to be right as well.
    fn accepts(&self, entry: &str, exe_path_lower: &str) -> bool {
        if !entry_covers(entry, exe_path_lower) {
            return false;
        }
        if is_admin_only(exe_path_lower) {
            return true;
        }
        let known = self.publishers.get(&entry.to_lowercase());
        let wanted = known.map(Vec::as_slice).unwrap_or_default();
        // A folder may hold nothing but data, so a program without a signature does not belong
        // there unless such programs were found in it.
        let strict = known.is_none() && entry.ends_with('\\');
        if wanted.iter().any(|name| name == ANY_PUBLISHER) {
            return true;
        }
        match signature::check(exe_path_lower) {
            Signature::Broken => false,
            Signature::Valid(name) if strict => !is_microsoft(&name),
            Signature::Valid(name) => wanted.is_empty() || wanted.contains(&name),
            Signature::Unsigned | Signature::Unknown => wanted.is_empty() && !strict,
        }
    }

    /// The user picked this very file, so it is accepted as it is now; from here on the publisher
    /// must stay the same.
    fn remember_choice(&mut self, exe_path: &str) {
        let publishers = match signature::check(exe_path) {
            Signature::Valid(name) => vec![name],
            Signature::Broken => vec![ANY_PUBLISHER.to_string()],
            Signature::Unsigned | Signature::Unknown => Vec::new(),
        };
        self.publishers.insert(exe_path.to_lowercase(), publishers);
    }

    pub fn trust_program(&mut self, exe_path: &str) {
        self.remember_choice(exe_path);
        if !self.user_exclusions.iter().any(|e| e.eq_ignore_ascii_case(exe_path)) {
            self.user_exclusions.push(exe_path.to_string());
        }
    }

    pub fn allow_in_app(&mut self, idx: usize, exe_path: &str) {
        self.remember_choice(exe_path);
        let entry = exe_path.to_lowercase();
        if let Some(rule) = self.protected_apps.get_mut(idx) {
            if !rule.allowed_executables.contains(&entry) {
                rule.allowed_executables.push(entry);
            }
        }
    }

    /// Finds out who publishes the allowed programs for which that is not known yet. Slow, as it
    /// reads the programs. `again`: also look at those that had no signature so far.
    pub fn find_publishers(&self, again: bool) -> Vec<(String, Vec<String>)> {
        let mut found: Vec<(String, Vec<String>)> = Vec::new();
        let rules = self.protected_apps.iter().filter(|rule| rule.enabled);
        for entry in self.user_exclusions.iter().chain(rules.flat_map(|r| &r.allowed_executables)) {
            let entry = entry.to_lowercase();
            let known = self.publishers.get(&entry);
            if known.is_some_and(|names| !again || !names.is_empty())
                || found.iter().any(|(other, _)| *other == entry)
                || !is_absolute(&entry)
                || is_admin_only(&entry)
                || !Path::new(&entry).exists()
            {
                continue;
            }
            let is_folder = entry.ends_with('\\');
            let programs = if is_folder { programs_in(Path::new(&entry)) } else { vec![PathBuf::from(&entry)] };
            let mut names = Vec::new();
            let mut unclear = programs.is_empty();
            for program in programs {
                match signature::check(&program.to_string_lossy()) {
                    Signature::Valid(name) if is_folder && is_microsoft(&name) => unclear = true,
                    Signature::Valid(name) if !names.contains(&name) => names.push(name),
                    Signature::Broken | Signature::Unknown => unclear = true,
                    _ => {}
                }
            }
            if !(names.is_empty() && (unclear || known.is_some())) {
                found.push((entry, names));
            }
        }
        found
    }
}

/// Stands for "whoever": the user allowed a file whose signature is broken.
const ANY_PUBLISHER: &str = "*";

/// Many programs bring parts by Microsoft along. Accepting that name for a whole folder would let
/// in a copy of PowerShell.
fn is_microsoft(publisher: &str) -> bool {
    publisher.starts_with("Microsoft")
}

fn is_absolute(entry: &str) -> bool {
    entry.as_bytes().get(1..3) == Some(br":\")
}

/// Entries are the full path of a program, a folder ending in `\`, or, for the changing folder
/// names of Store apps, the beginning of a path ending in `*`.
fn entry_covers(entry: &str, exe_path_lower: &str) -> bool {
    let entry = entry.to_lowercase();
    if !is_absolute(&entry) {
        return false;
    }
    match entry.strip_suffix('*') {
        Some(start) => is_admin_only(&entry) && exe_path_lower.starts_with(start),
        None if entry.ends_with('\\') => exe_path_lower.starts_with(&entry),
        None => exe_path_lower == entry,
    }
}

/// `path` is `dir` or lies in it; both without a closing backslash.
fn is_inside(path: &str, dir: &str) -> bool {
    !dir.is_empty()
        && path.strip_prefix(dir).is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

/// The user's own folders, which clouds copy; not the data of programs.
fn is_personal(path: &Path) -> bool {
    let path = normalize_path_key(path);
    let is_in = |name: &str| std::env::var(name).is_ok_and(|dir| is_inside(&path, &dir.to_lowercase()));
    is_in("USERPROFILE") && !is_in("APPDATA") && !is_in("LOCALAPPDATA")
}

/// Programs that copy personal folders into a cloud. They get to the decoys there, but not to
/// passwords and sessions.
fn is_cloud_program(exe_path_lower: &str) -> bool {
    const ADMIN_ONLY: [&str; 7] = [
        r"c:\program files\microsoft onedrive\",
        r"c:\program files (x86)\microsoft onedrive\",
        r"c:\program files\dropbox\",
        r"c:\program files (x86)\dropbox\",
        r"c:\program files\google\drive file stream\",
        r"c:\program files\google\drive\",
        r"c:\program files\windowsapps\appleinc.icloud_*",
    ];
    // Anybody can write here, so the publisher decides.
    const SIGNED: [(&str, &str, &str, &str); 2] = [
        ("LOCALAPPDATA", r"microsoft\onedrive\", "onedrive", "Microsoft Corporation"),
        ("APPDATA", r"yandex\yandexdisk2\", "yandexdisk", "YANDEX LLC"),
    ];
    if ADMIN_ONLY.iter().any(|entry| entry_covers(entry, exe_path_lower)) {
        return true;
    }
    let program = exe_path_lower.rsplit('\\').next().unwrap_or("");
    SIGNED.iter().any(|(home, folder, name, publisher)| {
        std::env::var(home)
            .is_ok_and(|home| exe_path_lower.starts_with(&format!(r"{}\{folder}", home.to_lowercase())))
            && program.starts_with(name)
            && matches!(signature::check(exe_path_lower), Signature::Valid(found) if found == *publisher)
    })
}

/// Folders in which only administrators can put programs.
pub fn is_admin_only(path_lower: &str) -> bool {
    static DIRS: OnceLock<Vec<String>> = OnceLock::new();
    let dirs = DIRS.get_or_init(|| {
        let var = |name: &str, default: &str| {
            std::env::var(name).unwrap_or_else(|_| default.to_string()).to_lowercase()
        };
        let windows = var("SystemRoot", r"C:\Windows");
        vec![
            var("ProgramFiles", r"C:\Program Files"),
            var("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            format!(r"{windows}\explorer.exe"),
            format!(r"{windows}\system32"),
            format!(r"{windows}\syswow64"),
            format!(r"{}\microsoft\windows defender\platform", var("ProgramData", r"C:\ProgramData")),
        ]
    });
    // These few below System32 can be written to by everybody.
    let open = [r"\system32\tasks\", r"\system32\spool\", r"\system32\com\dmp\", r"\syswow64\tasks\", r"\syswow64\com\dmp\"];
    dirs.iter().any(|dir| is_inside(path_lower.trim_end_matches('\\'), dir))
        && !open.iter().any(|part| path_lower.contains(part))
}

/// Programs in a folder and one level below, the folder itself first; enough to learn the name of
/// the publisher.
fn programs_in(dir: &Path) -> Vec<PathBuf> {
    const MAX_PROGRAMS: usize = 12;
    const MAX_SIZE: u64 = 64 << 20;
    let mut found = Vec::new();
    let mut below = Vec::new();
    let mut list = |dir: &Path, below: Option<&mut Vec<PathBuf>>| {
        let mut subdirs = Vec::new();
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                subdirs.push(path);
            } else if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) && meta.len() <= MAX_SIZE {
                found.push(path);
            }
        }
        if let Some(below) = below {
            *below = subdirs;
        }
    };
    list(dir, Some(&mut below));
    for subdir in &below {
        list(subdir, None);
    }
    found.truncate(MAX_PROGRAMS);
    found
}

fn normalize_path_key(p: &Path) -> String {
    p.to_string_lossy()
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_lowercase()
}

fn push_unique_path(list: &mut Vec<PathBuf>, p: PathBuf) {
    let key = normalize_path_key(&p);
    if !list.iter().any(|x| normalize_path_key(x) == key) {
        list.push(p);
    }
}

fn collect_telegram_exes_in_parent(parent: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let name_low = entry.file_name().to_string_lossy().to_lowercase();
            if name_low.contains("telegram") || name_low.contains("ayugram") || name_low.contains("kotatogram") || name_low.contains("64gram") {
                for bin in ["Telegram.exe", "AyuGram.exe", "Kotatogram.exe", "64Gram.exe"] {
                    let candidate = p.join(bin);
                    if candidate.exists() {
                        push_unique_path(out, candidate);
                    }
                }
            }
        }
    }
}

const TELEGRAM_PUBLISHER: &str = "Telegram FZ-LLC";

/// Reads the whole program, so not for frequent use.
pub fn is_telegram(exe: &Path) -> bool {
    matches!(signature::check(&exe.to_string_lossy()), Signature::Valid(name) if name == TELEGRAM_PUBLISHER)
}

fn add_exe_and_updater(exe_path: &Path, allowed: &mut Vec<String>) {
    let lower = exe_path
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_lowercase();
    if !lower.is_empty() && !allowed.contains(&lower) {
        allowed.push(lower);
    }
    if let Some(parent) = exe_path.parent() {
        for helper in ["Updater.exe", "Update.exe"] {
            let hp = parent.join(helper);
            let h_low = hp
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_lowercase();
            if !allowed.contains(&h_low) {
                allowed.push(h_low);
            }
        }
    }
}

fn detect_steam_root() -> Option<PathBuf> {
    if let Some(reg_val) = query_reg_value(r"HKCU\Software\Valve\Steam", "SteamPath") {
        let p = PathBuf::from(reg_val.replace('/', "\\"));
        if p.exists() {
            return Some(p);
        }
    }
    for candidate in [
        "C:\\Program Files (x86)\\Steam",
        "C:\\Program Files\\Steam",
        "D:\\Steam",
        "D:\\Programs\\Steam",
        "E:\\Steam",
    ] {
        let p = PathBuf::from(candidate);
        if p.join("steam.exe").exists() {
            return Some(p);
        }
    }
    None
}

pub fn query_reg_value(key: &str, value_name: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new("reg.exe")
        .creation_flags(0x0800_0000)
        .args(["query", key, "/v", value_name])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(idx) = line.find("REG_SZ") {
            let val = line[idx + "REG_SZ".len()..].trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn detect_exe_from_registry(reg_path: &str) -> Option<PathBuf> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new("reg.exe")
        .creation_flags(0x0800_0000)
        .args(["query", reg_path, "/ve"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let lower = text.to_lowercase();
    let exe_end = lower.find(".exe")? + 4;
    let prefix = &text[..exe_end];
    let start = prefix
        .rfind('"')
        .map(|idx| idx + 1)
        .or_else(|| prefix.rfind("REG_SZ").map(|idx| idx + "REG_SZ".len()))?;
    let cleaned = prefix[start..].trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(PathBuf::from(cleaned))
    }
}

#[cfg(test)]
impl GuardConfig {
    /// Minimal config that does not scan the machine.
    pub fn bare_for_tests() -> Self {
        // Also what a config file written before `freeze_in_protected_apps` existed looks like.
        toml::from_str(
            r#"
response_mode = "terminate"
canary_dir = "canary_decoys"
poll_interval_ms = 150
enable_notifications = false
log_file = "test.log"
trusted_system_paths = []
protected_apps = []
"#,
        )
        .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_apps_are_frozen_and_decoy_hits_terminated() {
        let mut cfg = GuardConfig::bare_for_tests();
        assert_eq!(cfg.response_for(true), ResponseMode::Suspend);
        assert_eq!(cfg.response_for(false), ResponseMode::Terminate);

        cfg.freeze_in_protected_apps = false;
        assert_eq!(cfg.response_for(true), ResponseMode::Terminate);

        // The option only softens Terminate; it never escalates Alert.
        cfg.freeze_in_protected_apps = true;
        cfg.response_mode = ResponseMode::Alert;
        assert_eq!(cfg.response_for(true), ResponseMode::Alert);
    }

    fn rule(directory: &str, allowed: &[&str]) -> ProtectedAppRule {
        ProtectedAppRule {
            name: "App".into(),
            category: "Игры".into(),
            enabled: true,
            is_custom: false,
            directory: directory.into(),
            allowed_executables: allowed.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn only_the_exact_path_is_allowed() {
        let mut cfg = GuardConfig::bare_for_tests();
        cfg.protected_apps.push(rule(
            r"C:\Data\App",
            &[
                r"c:\program files\app\app.exe",
                r"c:\program files\suite\",
                r"c:\program files\windowsapps\maker.app_*",
                r"c:\users\*",
                r"\app.exe",
            ],
        ));
        let file = Path::new(r"C:\Data\App\key");
        for exe in [
            r"c:\program files\app\app.exe",
            r"c:\program files\suite\bin\tool.exe",
            r"c:\program files\windowsapps\maker.app_1.2_x64\app.exe",
        ] {
            assert!(cfg.is_process_allowed(exe, file), "{exe}");
        }
        for exe in [
            // All of these contain an allowed path or a part of one.
            r"c:\users\me\program files\app\app.exe",
            r"c:\program files\app\app.exe.exe",
            r"c:\program files\suite2\tool.exe",
            r"c:\users\me\windowsapps\maker.app_1\app.exe",
            r"c:\temp\app.exe",
        ] {
            assert!(!cfg.is_process_allowed(exe, file), "{exe}");
        }
        // A neighbour folder with a similar name is not the guarded one.
        let neighbour = Path::new(r"C:\Data\App2\key");
        assert!(!cfg.is_process_allowed(r"c:\program files\app\app.exe", neighbour));
    }

    #[test]
    fn antivirus_programs_are_trusted_only_in_their_own_folder() {
        let cfg = GuardConfig::bare_for_tests();
        assert!(cfg.is_globally_trusted(r"c:\program files (x86)\kaspersky lab\kaspersky 21\avp.exe"));
        assert!(!cfg.is_globally_trusted(r"c:\users\me\kaspersky lab\avp.exe"));
        for entry in SECURITY_PROGRAMS {
            assert!(is_admin_only(entry), "{entry}");
        }
    }

    #[test]
    fn old_browser_rules_grow_to_all_profiles() {
        let dir = temp_dir("browser-rule");
        let path = dir.join("config.toml");
        let mut cfg = GuardConfig::bare_for_tests();
        let mut old = rule(
            r"C:\X\Google\Chrome\User Data\Default\Network",
            &[r"c:\x\google\chrome\", r"c:\tools\backup.exe"],
        );
        old.category = BROWSERS.into();
        old.name = "Google Chrome — Куки и Сессии".into();
        old.enabled = false;
        let mut own = old.clone();
        own.is_custom = true;
        cfg.protected_apps = vec![old, own];
        cfg.removed_by_user = vec![r"c:\x\opera software\opera stable\network".into(), r"c:\my\network".into()];
        cfg.save(&path).unwrap();

        let (cfg, ..) = GuardConfig::read(&path).unwrap();
        let new = &cfg.protected_apps[0];
        assert_eq!(new.directory, Path::new(r"C:\X\Google\Chrome\User Data"));
        assert_eq!(new.name, "Google Chrome — Пароли и Куки");
        assert_eq!(new.allowed_executables, [r"c:\tools\backup.exe"]);
        assert!(new.enabled && new.is_browser());
        // The user's own rule is left alone.
        assert!(!cfg.protected_apps[1].enabled);
        assert!(cfg.protected_apps[1].directory.ends_with("Network"));
        assert_eq!(cfg.removed_by_user, [r"c:\x\opera software\opera stable", r"c:\my\network"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn where_anybody_can_write_the_publisher_must_match() {
        let dir = temp_dir("publisher");
        let (good, other) = (dir.join("good.exe"), dir.join("other.exe"));
        let mut bytes = crate::signature::tests::signed_program();
        fs::write(&good, &bytes).unwrap();
        fs::copy(std::env::current_exe().unwrap(), &other).unwrap();
        let low = |path: &Path| path.to_string_lossy().to_lowercase();
        let folder = format!("{}\\", low(&dir));
        let file = Path::new(r"C:\Data\App\key");

        let mut cfg = GuardConfig::bare_for_tests();
        cfg.protected_apps.push(rule(r"C:\Data\App", &[&low(&good), &low(&other)]));
        for (entry, names) in cfg.find_publishers(false) {
            cfg.publishers.insert(entry, names);
        }
        assert_eq!(cfg.publishers[&low(&good)], ["Microsoft Corporation"]);
        assert!(cfg.publishers[&low(&other)].is_empty());
        assert!(cfg.find_publishers(true).is_empty());
        assert!(cfg.is_process_allowed(&low(&good), file));
        assert!(cfg.is_process_allowed(&low(&other), file));

        // Malware takes the place of the signed program.
        fs::copy(&other, &good).unwrap();
        assert!(!cfg.is_process_allowed(&low(&good), file));
        assert!(cfg.is_impostor(&low(&good), file));
        assert!(!cfg.is_impostor(r"c:\elsewhere.exe", file));

        // A signed program that was tampered with is refused even if nothing was noted for it.
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        fs::write(&other, &bytes).unwrap();
        assert!(!cfg.is_process_allowed(&low(&other), file));
        // Unless the user says so.
        cfg.trust_program(&other.to_string_lossy());
        assert!(cfg.is_process_allowed(&low(&other), file));

        // In an allowed folder, Microsoft's name says nothing about whose folder it is.
        let mut cfg = GuardConfig::bare_for_tests();
        cfg.protected_apps.push(rule(r"C:\Data\App", &[&folder]));
        bytes[middle] ^= 1;
        fs::write(&good, &bytes).unwrap();
        fs::remove_file(&other).unwrap();
        assert!(cfg.find_publishers(false).is_empty());
        assert!(!cfg.is_process_allowed(&low(&good), file));
        // Nor does a program without a signature belong in a folder where none was found.
        fs::copy(std::env::current_exe().unwrap(), &other).unwrap();
        assert!(!cfg.is_process_allowed(&low(&other), file));
        // An application that comes without signatures works all the same.
        fs::remove_file(&good).unwrap();
        for (entry, names) in cfg.find_publishers(false) {
            cfg.publishers.insert(entry, names);
        }
        assert!(cfg.publishers[&folder].is_empty());
        assert!(cfg.is_process_allowed(&low(&other), file));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Prints what the check says about the programs of a real settings file.
    #[test]
    #[ignore = "looks at the programs on this computer; needs VIGIL_CHECK_CONFIG"]
    fn show_real_programs() {
        let raw = fs::read_to_string(std::env::var("VIGIL_CHECK_CONFIG").unwrap()).unwrap();
        let mut cfg: GuardConfig = toml::from_str(&raw).unwrap();
        cfg.scan_and_sync_installed_apps();
        let start = std::time::Instant::now();
        let found = cfg.find_publishers(true);
        println!("publishers found in {:?}", start.elapsed());
        for (entry, names) in found {
            println!("  {entry} -> {names:?}");
            cfg.publishers.insert(entry, names);
        }
        for exe in std::env::var("VIGIL_CHECK_PROGRAMS").unwrap().split('|') {
            let low = exe.to_lowercase();
            let start = std::time::Instant::now();
            let signature = signature::check(&low);
            let (first, start) = (start.elapsed(), std::time::Instant::now());
            signature::check(&low);
            println!("{exe}\n  {signature:?} in {first:?}, again {:?}", start.elapsed());
            for rule in cfg.protected_apps.iter().filter(|r| r.enabled) {
                let file = rule.directory.join("x");
                if cfg.is_process_allowed(&low, &file) || cfg.is_impostor(&low, &file) {
                    println!("  {}: allowed {}", rule.name, cfg.is_process_allowed(&low, &file));
                }
            }
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vigil-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn deleted_rule_stays_deleted_until_the_user_searches_again() {
        let mut cfg = GuardConfig::bare_for_tests();
        let add = |cfg: &mut GuardConfig| {
            cfg.upsert_discovered_rule("App", "Игры", PathBuf::from(r"C:\Some App\Data"), vec![], true)
        };
        assert!(add(&mut cfg));
        cfg.remove_protected_app(0);
        // As after a restart: through the file and back.
        let mut cfg: GuardConfig = toml::from_str(&toml::to_string_pretty(&cfg).unwrap()).unwrap();
        assert!(!add(&mut cfg));
        assert!(cfg.protected_apps.is_empty());

        // Adding the same folder by hand works at once.
        cfg.add_custom_protected_app("Mine".into(), r"c:\some app\data".into(), r"C:\a.exe".into());
        assert_eq!(cfg.protected_apps.len(), 1);
        cfg.remove_protected_app(0);
        cfg.removed_by_user.clear();
        assert!(add(&mut cfg));
    }

    #[test]
    fn damaged_settings_fall_back_to_the_last_good_copy() {
        let dir = temp_dir("config");
        let path = dir.join("config.toml");
        let mut cfg = GuardConfig::bare_for_tests();
        cfg.poll_interval_ms = 321;
        cfg.save(&path).unwrap();

        fs::write(&path, "poll_interval_ms = \0\0\0").unwrap();
        let loaded = GuardConfig::load_or_create(&path).unwrap();
        assert_eq!(loaded.poll_interval_ms, 321);
        assert!(loaded.load_warning.is_some());
        let broken = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".broken-"))
            .count();
        assert_eq!(broken, 1);

        // The repaired file loads quietly next time.
        assert!(GuardConfig::load_or_create(&path).unwrap().load_warning.is_none());

        // Both copies damaged: still starts, with defaults.
        fs::write(&path, [0xFF, 0xFE, 0x00]).unwrap();
        fs::write(with_suffix(&path, ".bak"), "???").unwrap();
        let loaded = GuardConfig::load_or_create(&path).unwrap();
        assert!(loaded.load_warning.is_some() && loaded.protection_enabled);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_running_telegram_gets_its_own_session_guarded() {
        let base = std::env::temp_dir().join(format!("vigil-tg-{}", std::process::id()));
        let (plain, portable, bare) = (base.join("a"), base.join("b"), base.join("c"));
        for dir in [plain.join("tdata"), portable.join(r"TelegramForcePortable\tdata"), bare.clone()] {
            fs::create_dir_all(dir).unwrap();
        }
        let mut cfg = GuardConfig::bare_for_tests();
        let exe = |dir: &Path| dir.join("Telegram.exe");
        // Nothing next to the exe and no %APPDATA% session -> not found.
        let no_appdata = base.join("none");
        assert_eq!(GuardConfig::session_of_in(&exe(&bare), Some(&no_appdata)), None);
        // A normal install keeps its session in %APPDATA%\Telegram Desktop\tdata, away from the exe.
        let appdata = base.join("appdata");
        fs::create_dir_all(appdata.join(r"Telegram Desktop\tdata")).unwrap();
        assert_eq!(
            GuardConfig::session_of_in(&exe(&bare), Some(&appdata)),
            Some(appdata.join(r"Telegram Desktop\tdata"))
        );
        // Portable copy: tdata sits next to the exe and wins over %APPDATA%.
        assert_eq!(
            cfg.unguarded_session_of(&exe(&portable)),
            Some(portable.join(r"TelegramForcePortable\tdata"))
        );
        let session = cfg.unguarded_session_of(&exe(&plain)).unwrap();
        assert_eq!(cfg.how_to_guard_again(&exe(&plain)), None, "new: guarded without asking");
        assert!(cfg.guard_session(&exe(&plain), session.clone()));
        assert_eq!(cfg.unguarded_session_of(&exe(&plain)), None, "guarded now");
        assert_eq!(cfg.how_to_guard_again(&exe(&plain)), None, "guarded and on");
        assert!(cfg.protected_apps[0].enabled);
        // Switched off: the search button would not switch it on again, so it is not suggested.
        cfg.protected_apps[0].enabled = false;
        assert!(cfg.how_to_guard_again(&exe(&plain)).unwrap().contains("выключена"));
        cfg.protected_apps[0].enabled = true;
        // A file of that name without Telegram's signature is not let in.
        fs::write(exe(&plain), "not Telegram").unwrap();
        let low = exe(&plain).to_string_lossy().to_lowercase();
        assert!(!is_telegram(&exe(&plain)));
        assert!(!cfg.is_process_allowed(&low, &session.join("key_datas")));
        // Taken off the list by the user: stays off, but a running copy is now flagged unprotected
        // so the user can be warned instead of losing protection silently.
        cfg.remove_protected_app(0);
        assert_eq!(cfg.unguarded_session_of(&exe(&plain)), None);
        assert!(cfg.how_to_guard_again(&exe(&plain)).unwrap().contains("«Искать»"));
        // The search button forgets removals; the running copy can then be guarded again.
        cfg.removed_by_user.clear();
        assert_eq!(cfg.how_to_guard_again(&exe(&plain)), None);
        assert_eq!(cfg.unguarded_session_of(&exe(&plain)), Some(session));
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    #[ignore = "needs VIGIL_TELEGRAM, the path of a real Telegram"]
    fn the_real_telegram_is_recognised() {
        let exe = PathBuf::from(std::env::var("VIGIL_TELEGRAM").unwrap());
        let start = std::time::Instant::now();
        assert!(is_telegram(&exe));
        println!("signature read in {:?}", start.elapsed());
        let start = std::time::Instant::now();
        let running = crate::responder::running_messengers();
        println!("running {running:?} in {:?}", start.elapsed());
        assert!(running.contains(&exe));
        let mut cfg = GuardConfig::bare_for_tests();
        let session = cfg.unguarded_session_of(&exe).unwrap();
        assert!(cfg.guard_session(&exe, session.clone()));
        let low = exe.to_string_lossy().to_lowercase();
        assert!(cfg.is_process_allowed(&low, &session.join("key_datas")));
        assert!(!cfg.is_process_allowed(r"c:\users\x\telegram.exe", &session.join("key_datas")));
    }

    #[test]
    fn clouds_reach_personal_folders_only() {
        let cfg = GuardConfig::bare_for_tests();
        let var = |name: &str| PathBuf::from(std::env::var(name).unwrap());
        let seed = var("USERPROFILE").join(r"Desktop\Wallets\seed phrase.txt");
        let session = var("APPDATA").join(r"Telegram Desktop\tdata\key_datas");
        let drive = r"c:\program files\google\drive file stream\99.0\googledrivefs.exe";
        assert!(cfg.is_process_allowed(drive, &seed));
        assert!(!cfg.is_process_allowed(drive, &session));
        assert!(!cfg.is_process_allowed(r"c:\users\x\downloads\googledrivefs.exe", &seed));
        // The right place and name, but not signed by Microsoft (here: no such file).
        let fake = var("LOCALAPPDATA").join(r"Microsoft\OneDrive\OneDrive-no-such.exe");
        assert!(!cfg.is_process_allowed(&fake.to_string_lossy().to_lowercase(), &seed));
    }
}
