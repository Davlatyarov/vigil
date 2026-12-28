use crate::decoys::{MAIN_DIR, OLD_MAIN_DIR};
use crate::storage::{set_aside_broken, with_suffix, write_atomic};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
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

impl ProtectedAppRule {
    fn allows(&self, exe_path_lower: &str) -> bool {
        self.allowed_executables.iter().any(|allowed| {
            let a = allowed.to_lowercase();
            if a.ends_with('\\') {
                exe_path_lower.starts_with(&a)
            } else {
                exe_path_lower.contains(&a)
            }
        })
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
    #[serde(default = "default_true")]
    pub enable_notifications: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,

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
    /// Set when the settings file was unreadable; shown to the user once.
    #[serde(skip)]
    pub load_warning: Option<String>,
    pub protected_apps: Vec<ProtectedAppRule>,
}

fn default_true() -> bool {
    true
}

fn default_incidents_file() -> PathBuf {
    PathBuf::from("incidents.toml")
}

impl Default for GuardConfig {
    fn default() -> Self {
        let mut cfg = Self {
            protection_enabled: true,
            response_mode: ResponseMode::Terminate,
            freeze_in_protected_apps: true,
            canary_dir: PathBuf::from(MAIN_DIR),
            poll_interval_ms: 150,
            use_kernel_audit_when_elevated: true,
            enable_notifications: true,
            minimize_to_tray: true,
            anti_clipper_enabled: true,
            decoy_wallets: true,
            decoy_credentials: true,
            decoy_telegram: true,
            deploy_documents_baits: false,
            decoys_among_programs: true,
            log_file: PathBuf::from("canary_incidents.log"),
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
            load_warning: None,
            protected_apps: Vec::new(),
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
    /// - Browsers (Chrome, Yandex Browser, Brave, Opera GX, Opera, Firefox — optional 1-click toggles)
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
            "\\windowsapps\\telegrammessengerllp.telegramdesktop".to_string(),
        ];
        for tg_exe in &discovered_tg_exes {
            add_exe_and_updater(tg_exe, &mut main_tg_allowed);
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
                    let mut local_allowed = Vec::new();
                    add_exe_and_updater(tg_exe, &mut local_allowed);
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
                "\\electrum".to_string(),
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
        // 6. Browsers (Cookies & Login Data — discovered as 1-click toggles)
        // --------------------------------------------------------------------
        let browser_candidates = [
            (
                "Google Chrome — Куки и Сессии",
                local_p
                    .join("Google")
                    .join("Chrome")
                    .join("User Data")
                    .join("Default")
                    .join("Network"),
                vec![
                    "c:\\program files\\google\\chrome\\".to_string(),
                    "c:\\program files (x86)\\google\\chrome\\".to_string(),
                    format!("{local_low}\\google\\chrome\\"),
                ],
            ),
            (
                "Яндекс Браузер — Куки и Сессии",
                local_p
                    .join("Yandex")
                    .join("YandexBrowser")
                    .join("User Data")
                    .join("Default")
                    .join("Network"),
                vec![
                    format!("{local_low}\\yandex\\yandexbrowser\\"),
                    "c:\\program files (x86)\\yandex\\yandexbrowser\\".to_string(),
                    "c:\\program files\\yandex\\yandexbrowser\\".to_string(),
                ],
            ),
            (
                "Brave Browser — Куки и Кошелёк",
                local_p
                    .join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("User Data")
                    .join("Default")
                    .join("Network"),
                vec![
                    "c:\\program files\\bravesoftware\\".to_string(),
                    format!("{local_low}\\bravesoftware\\"),
                ],
            ),
            (
                "Opera GX — Куки и Сессии",
                appdata_p
                    .join("Opera Software")
                    .join("Opera GX Stable")
                    .join("Network"),
                vec![
                    format!("{local_low}\\programs\\opera gx\\"),
                    format!("{local_low}\\programs\\opera\\"),
                    "c:\\program files\\opera".to_string(),
                ],
            ),
            (
                "Opera — Куки и Сессии",
                appdata_p
                    .join("Opera Software")
                    .join("Opera Stable")
                    .join("Network"),
                vec![
                    format!("{local_low}\\programs\\opera\\"),
                    "c:\\program files\\opera".to_string(),
                ],
            ),
        ];

        for (title, net_dir, allowed) in browser_candidates {
            if net_dir.exists()
                && self.upsert_discovered_rule(title, "Браузеры", net_dir, allowed, false)
            {
                added_count += 1;
            }
        }

        // Auto-detect legitimate installed file managers / disk indexers (like RustyFiles, Everything, Total Commander, WizTree)
        // so normal user file browsing does not cause false-positive kills.
        for fm_candidate in [
            local_p
                .join("rustyfiles")
                .join("current")
                .join("rustyfiles.exe"),
            PathBuf::from("C:\\Program Files\\Everything\\Everything.exe"),
            PathBuf::from("C:\\Program Files\\WizTree\\WizTree64.exe"),
            PathBuf::from("C:\\totalcmd\\TOTALCMD64.EXE"),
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
            Ok((mut cfg, raw)) => {
                if fs::read_to_string(&backup).ok().as_deref() != Some(raw.as_str()) {
                    let _ = write_atomic(&backup, &raw);
                }
                if cfg.scan_and_sync_installed_apps() > 0 {
                    let _ = cfg.save(path);
                }
                return Ok(cfg);
            }
            Err(e) => e,
        };

        let (mut cfg, what) = match Self::read(&backup) {
            Ok((cfg, _)) => (cfg, "Загружены последние рабочие настройки."),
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

    fn read(path: &Path) -> Result<(Self, String)> {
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
        Ok((cfg, raw))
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
        for trusted in &self.trusted_system_paths {
            let t = trusted.to_lowercase();
            if t.ends_with('\\') {
                if exe_path_lower.starts_with(&t) {
                    return true;
                }
            } else if exe_path_lower == t {
                return true;
            }
        }

        for user_app in &self.user_exclusions {
            let u = user_app.to_lowercase();
            if u.ends_with('\\') {
                if exe_path_lower.starts_with(&u) {
                    return true;
                }
            } else if exe_path_lower == u {
                return true;
            }
        }

        false
    }

    /// Allowed in at least one protected folder, not necessarily in the accessed one.
    pub fn is_allowed_in_some_app(&self, exe_path_lower: &str) -> bool {
        self.protected_apps
            .iter()
            .any(|rule| rule.enabled && rule.allows(exe_path_lower))
    }

    pub fn is_process_allowed(&self, exe_path_lower: &str, accessed_path: &Path) -> bool {
        if self.is_globally_trusted(exe_path_lower) {
            return true;
        }
        let accessed_lower = normalize_path_key(accessed_path);
        for rule in &self.protected_apps {
            if !rule.enabled {
                continue;
            }
            let rule_dir_lower = normalize_path_key(&rule.directory);
            if !rule_dir_lower.is_empty() && accessed_lower.starts_with(&rule_dir_lower) {
                return rule.allows(exe_path_lower);
            }
        }

        false
    }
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

fn query_reg_value(key: &str, value_name: &str) -> Option<String> {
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
        cfg.search_again();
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
}
