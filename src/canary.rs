use crate::config::GuardConfig;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecoyGroup {
    Wallet,
    Credentials,
    Telegram,
}

struct DecoySpec {
    group: DecoyGroup,
    relative_path: &'static str,
    content: &'static [u8],
}

const DECOY_SPECS: &[DecoySpec] = &[
    DecoySpec {
        group: DecoyGroup::Wallet,
        relative_path: "wallets/wallet_keystore_backup.json",
        content: br#"{
  "version": 3,
  "id": "00000000-canary-decoy-0000-000000000001",
  "note": "SYNTHETIC_CANARY_HONEYFILE_DO_NOT_ACCESS",
  "crypto": {
    "cipher": "aes-128-ctr",
    "ciphertext": "decoy0000canary0000tripwire0000marker0000"
  }
}"#,
    },
    DecoySpec {
        group: DecoyGroup::Wallet,
        relative_path: "wallets/recovery_phrase_notes.txt",
        content: b"# CANARY_TRIPWIRE_DECOY_FILE\nwallet_recovery_placeholder: alpha bravo charlie delta echo foxtrot canary decoy marker\n",
    },
    DecoySpec {
        group: DecoyGroup::Wallet,
        relative_path: "wallets/exodus_seed_export.txt",
        content: b"# CANARY_TRIPWIRE_DECOY_FILE\nexodus_vault_marker:SYNTHETIC_DECOY_WALLET_TRIPWIRE_0001\n",
    },
    DecoySpec {
        group: DecoyGroup::Credentials,
        relative_path: "credentials/saved_accounts_backup.csv",
        content: b"service,username,credential_placeholder\nvault.example.invalid,canary_user_01,CANARY_DECOY_CREDENTIAL_MARKER_01\nexchange.example.invalid,canary_user_02,CANARY_DECOY_CREDENTIAL_MARKER_02\n",
    },
    DecoySpec {
        group: DecoyGroup::Credentials,
        relative_path: "credentials/session_tokens_backup.txt",
        content: b"# CANARY_DECOY_TOKENS\nsession_token_placeholder=CANARY_TRIPWIRE_TOKEN_DO_NOT_USE_0001\n",
    },
    DecoySpec {
        group: DecoyGroup::Credentials,
        relative_path: "credentials/production_keys.env",
        content: b"# CANARY_DECOY_ENV\nAPI_SECRET_PLACEHOLDER=CANARY_DECOY_API_MARKER_000000\n",
    },
    DecoySpec {
        group: DecoyGroup::Telegram,
        relative_path: "Telegram_Profile_Decoy/tdata/key_datas",
        content: b"TDF$CANARY_DECOY_SESSION_HEADER_DO_NOT_READ_00000000",
    },
    DecoySpec {
        group: DecoyGroup::Telegram,
        relative_path: "Telegram_Profile_Decoy/tdata/D877F783D5D3EF8Cs",
        content: b"TDF$CANARY_DECOY_SESSION_PAYLOAD_MARKER_000000000000",
    },
];

#[derive(Clone, Default)]
pub struct WatchedTargets {
    pub canary_root: PathBuf,
    pub canary_files: Vec<PathBuf>,
    pub protected_groups: Vec<(PathBuf, Vec<PathBuf>)>,
}

/// Decoys outside the main decoy folder: `Documents\Wallet_Backups_Vault`.
pub fn documents_decoy_dir() -> Option<PathBuf> {
    let user_profile = std::env::var("USERPROFILE").ok()?;
    Some(PathBuf::from(user_profile).join("Documents").join("Wallet_Backups_Vault"))
}

/// Synchronizes active synthetic decoy files on disk with user settings and collects all watched targets.
pub fn deploy_and_collect_targets(cfg: &GuardConfig, base_dir: &Path) -> Result<WatchedTargets> {
    let raw_canary_dir = cfg.resolved_canary_dir(base_dir);
    fs::create_dir_all(&raw_canary_dir).with_context(|| {
        format!(
            "Failed to create canary directory: {}",
            raw_canary_dir.display()
        )
    })?;

    let canary_root = clean_win_path(&raw_canary_dir);
    let mut canary_files = Vec::new();

    for spec in DECOY_SPECS {
        let enabled = match spec.group {
            DecoyGroup::Wallet => cfg.decoy_wallets,
            DecoyGroup::Credentials => cfg.decoy_credentials,
            DecoyGroup::Telegram => cfg.decoy_telegram,
        };

        let full_path = canary_root.join(spec.relative_path);
        if enabled {
            if let Some(parent) = full_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if !full_path.exists() {
                fs::write(&full_path, spec.content)
                    .with_context(|| format!("Failed to create decoy file: {}", full_path.display()))?;
            }
            canary_files.push(clean_win_path(&full_path));
        } else if full_path.exists() {
            let _ = fs::remove_file(&full_path);
        }
    }

    // Optional Documents decoy vault (`%USERPROFILE%\Documents\Crypto_Backups_Canary`)
    if let Some(docs_bait_dir) = documents_decoy_dir() {
        if cfg.deploy_documents_baits && (cfg.decoy_wallets || cfg.decoy_credentials) {
            let _ = fs::create_dir_all(&docs_bait_dir);
            let doc_wallet = docs_bait_dir.join("seed_recovery_backup.txt");
            let doc_pass = docs_bait_dir.join("accounts_export.csv");
            if cfg.decoy_wallets {
                if !doc_wallet.exists() {
                    let _ = fs::write(
                        &doc_wallet,
                        b"# CANARY_TRIPWIRE_DECOY_FILE\nrecovery_placeholder: alpha bravo charlie canary marker\n",
                    );
                }
                if doc_wallet.exists() {
                    canary_files.push(clean_win_path(&doc_wallet));
                }
            }
            if cfg.decoy_credentials {
                if !doc_pass.exists() {
                    let _ = fs::write(
                        &doc_pass,
                        b"site,login,placeholder\nvault.example.invalid,canary_doc,CANARY_DOC_MARKER_01\n",
                    );
                }
                if doc_pass.exists() {
                    canary_files.push(clean_win_path(&doc_pass));
                }
            }
        } else if docs_bait_dir.exists() {
            let _ = fs::remove_file(docs_bait_dir.join("seed_recovery_backup.txt"));
            let _ = fs::remove_file(docs_bait_dir.join("accounts_export.csv"));
            let _ = fs::remove_dir(&docs_bait_dir);
        }
    }

    Ok(WatchedTargets {
        canary_root,
        canary_files,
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
