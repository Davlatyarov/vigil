//! Decoy files: what is in them, where they lie, and putting them there without touching
//! anything that belongs to somebody else.
//!
//! Everything is made up, but differs from computer to computer and stays the same on one
//! computer. A decoy is recognised by its size and modification date alone. Its content is never
//! read back: a second Vigil doing that would be caught by the first one.

use crate::autostart::current_user_sid;
use crate::canary::clean_win_path;
use crate::config::GuardConfig;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Name of the main decoy folder up to version 2.0, and what it is called now.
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
    /// Folders of programs that thieves look for but hardly anybody still uses. Popular ones
    /// (Exodus, Electrum) are left out: a decoy would get in the way if they are installed later.
    Roaming,
    Local,
}

struct Decoy {
    group: Group,
    place: Place,
    /// Folder that belongs to this decoy as a whole; empty for the main folder.
    root: &'static str,
    file: String,
    content: Vec<u8>,
    modified: SystemTime,
}

/// Where the decoys go; replaceable in tests.
pub struct Homes {
    pub main: PathBuf,
    pub documents: Option<PathBuf>,
    pub roaming: Option<PathBuf>,
    pub local: Option<PathBuf>,
}

impl Homes {
    pub fn of_this_user(main: PathBuf) -> Self {
        let var = |name| std::env::var_os(name).map(PathBuf::from);
        Self {
            main,
            documents: var("USERPROFILE").map(|home| home.join("Documents")),
            roaming: var("APPDATA"),
            local: var("LOCALAPPDATA"),
        }
    }

    fn get(&self, place: Place) -> Option<&PathBuf> {
        match place {
            Place::Main => Some(&self.main),
            Place::Documents => self.documents.as_ref(),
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
}

/// Brings the decoys on disk in line with the settings.
pub fn deploy(cfg: &GuardConfig, homes: &Homes) -> io::Result<Deployed> {
    let seed = current_user_sid().unwrap_or_default();
    deploy_seeded(cfg, homes, &seed)
}

fn deploy_seeded(cfg: &GuardConfig, homes: &Homes, seed: &str) -> io::Result<Deployed> {
    remove_old_decoys(homes);
    let decoys = all_decoys(seed);
    let mut deployed = Deployed::default();

    let mut roots: Vec<(Place, &str)> = decoys.iter().map(|d| (d.place, d.root)).collect();
    roots.dedup();
    for (place, root_name) in roots {
        let Some(home) = homes.get(place) else {
            continue;
        };
        let root = if root_name.is_empty() { home.clone() } else { home.join(root_name) };
        let here: Vec<&Decoy> =
            decoys.iter().filter(|d| d.place == place && d.root == root_name).collect();
        let place_on = match place {
            Place::Main => true,
            Place::Documents => cfg.deploy_documents_baits,
            Place::Roaming | Place::Local => cfg.decoys_among_programs,
        };
        // The program itself may have moved in since: then the folder is its own again.
        let taken = matches!(place, Place::Roaming | Place::Local) && !only_ours(&root, &here);

        let mut any = false;
        for decoy in here {
            let path = root.join(&decoy.file);
            let group_on = match decoy.group {
                Group::Wallet => cfg.decoy_wallets,
                Group::Credentials => cfg.decoy_credentials,
                Group::Telegram => cfg.decoy_telegram,
            };
            if !(place_on && group_on) || taken {
                remove_if_ours(&path, decoy, &root);
                continue;
            }
            if !is_ours(&path, decoy) {
                if path.exists() && place != Place::Main {
                    continue; // Not ours, or changed by somebody.
                }
                let written = write_decoy(&path, decoy);
                if place == Place::Main {
                    written?;
                } else if written.is_err() {
                    continue;
                }
            }
            deployed.files.push(clean_win_path(&path));
            any = true;
        }
        if any {
            deployed.dirs.push(clean_win_path(&root));
        }
    }
    Ok(deployed)
}

fn is_ours(path: &Path, decoy: &Decoy) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| {
        meta.is_file()
            && meta.len() == decoy.content.len() as u64
            && meta.modified().is_ok_and(|at| at == decoy.modified)
    })
}

/// Whether `root` is missing or holds nothing but our decoys.
fn only_ours(root: &Path, decoys: &[&Decoy]) -> bool {
    fn check(dir: &Path, root: &Path, decoys: &[&Decoy]) -> bool {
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
                Ok(kind) if kind.is_dir() => check(&path, root, decoys),
                Ok(_) => decoys.iter().any(|d| root.join(&d.file) == path && is_ours(&path, d)),
                Err(_) => false,
            };
            if !fine {
                return false;
            }
        }
        // We leave no empty folders behind, so an empty one is somebody else's.
        !empty
    }
    fs::symlink_metadata(root).is_err() || check(root, root, decoys)
}

fn write_decoy(path: &Path, decoy: &Decoy) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::symlink_metadata(path).is_ok() {
        fs::remove_file(path)?;
    }
    // Never writes through an existing file or link: Vigil may run as administrator.
    let mut file = File::options().write(true).create_new(true).open(path)?;
    file.write_all(&decoy.content)?;
    file.set_modified(decoy.modified)
}

fn remove_if_ours(path: &Path, decoy: &Decoy, root: &Path) {
    if is_ours(path, decoy) && fs::remove_file(path).is_ok() {
        remove_empty_dirs(path, root);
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
    } else if lower.contains(r"\user data\") {
        "Ловушка: пароли браузера"
    } else if [r"\passwords\", "accounts_export"].iter().any(|part| lower.contains(part)) {
        "Ловушка: пароли и токены"
    } else {
        "Ловушка: криптокошелёк"
    }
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

/// Not for secrets: the content only has to look random and be the same every time.
struct Random(u64);

impl Random {
    fn new(seed: &str, label: &str) -> Self {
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

fn all_decoys(seed: &str) -> Vec<Decoy> {
    use Group::*;
    use Place::*;
    let owner = owner(seed);
    let mut list = Vec::new();
    let mut add = |group, place, root: &'static str, file: &str, make: &dyn Fn(&mut Random) -> Vec<u8>| {
        let mut r = Random::new(seed, &format!("{root}/{file}"));
        let (modified, content) = (r.date(), make(&mut r));
        list.push(Decoy { group, place, root, file: file.to_string(), content, modified });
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
            let text = format!("{}/{}/{}", x.root, x.file, String::from_utf8_lossy(&x.content));
            let text = text.to_lowercase();
            for word in ["canary", "decoy", "tripwire", "synthetic", "honey", "placeholder", "vigil"] {
                assert!(!text.contains(word), "{word} in {}", x.file);
            }
            assert!(!x.file.ends_with("Login Data") || !text.contains("~~~"));
        }
        assert_eq!(base64(b"any carnal pleas"), "YW55IGNhcm5hbCBwbGVhcw==");
    }

    #[test]
    fn decoys_come_and_go_with_the_settings() {
        let (base, homes, mut cfg) = setup("decoys");
        let first = deploy_seeded(&cfg, &homes, "A").unwrap();
        assert_eq!(first.files.len(), all_decoys("A").len());
        assert!(first.files.iter().all(|file| file.is_file()));
        assert_eq!(first.dirs.len(), 9);
        // The next start finds them again and changes nothing.
        assert_eq!(deploy_seeded(&cfg, &homes, "A").unwrap().files, first.files);

        cfg.decoys_among_programs = false;
        cfg.deploy_documents_baits = false;
        let less = deploy_seeded(&cfg, &homes, "A").unwrap();
        assert_eq!(less.dirs, [clean_win_path(&homes.main)]);
        for home in [&homes.documents, &homes.roaming, &homes.local] {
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
        let deployed = deploy_seeded(&cfg, &homes, "A").unwrap();
        assert_eq!(fs::read(roaming.join("Zcash").join("wallet.dat")).unwrap(), b"real");
        assert!(!deployed.dirs.contains(&roaming.join("Zcash")));
        assert_eq!(fs::read_dir(roaming.join("Bytecoin")).unwrap().count(), 0);

        // Installed later: our file goes, theirs stays and is not watched.
        assert!(deployed.dirs.contains(&roaming.join("Ethereum")));
        fs::write(roaming.join("Ethereum").join("geth.ipc"), "real").unwrap();
        let deployed = deploy_seeded(&cfg, &homes, "A").unwrap();
        assert!(!deployed.dirs.contains(&roaming.join("Ethereum")));
        let left: Vec<_> = fs::read_dir(roaming.join("Ethereum")).unwrap().flatten().collect();
        assert_eq!(left.len(), 1);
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
        assert!(deployed.files.contains(&docs.join("accounts_export.csv")));
        assert!(!deployed.files.contains(&docs.join("mine.txt")));
        assert_eq!(fs::read(docs.join("mine.txt")).unwrap(), b"the user's own");
        fs::remove_dir_all(&base).unwrap();
    }
}
