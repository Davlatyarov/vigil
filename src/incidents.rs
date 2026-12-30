use serde::{Deserialize, Serialize};
use crate::storage::{set_aside_broken, write_atomic};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IncidentStatus {
    Terminated,
    Suspended,
    AlertOnly,
    UnfrozenTrusted,
    ActionFailed(String),
}

impl IncidentStatus {
    pub fn label_ru(&self) -> String {
        match self {
            IncidentStatus::Terminated => "Завершён".to_string(),
            IncidentStatus::Suspended => "Заморожен".to_string(),
            IncidentStatus::AlertOnly => "Только сообщено".to_string(),
            IncidentStatus::UnfrozenTrusted => "Доверенный".to_string(),
            IncidentStatus::ActionFailed(e) => format!("Ошибка: {e}"),
        }
    }
}

/// Another process of the same intruder, stopped together with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatedProcess {
    pub pid: u32,
    pub started: u64,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentRecord {
    pub id: u64,
    pub timestamp: String,
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub target_path: String,
    pub category: String,
    pub detector: String,
    /// Creation time of the process (FILETIME ticks); 0 if unknown or saved by an older version.
    #[serde(default)]
    pub process_started: u64,
    /// Caught during a check that the user started in Vigil: nothing bad has happened.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_test: bool,
    pub status: IncidentStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<RelatedProcess>,
}

impl IncidentRecord {
    /// What the lists show.
    pub fn category_shown(&self) -> &str {
        if self.own_test { OWN_TEST } else { &self.category }
    }
}

pub const OWN_TEST: &str = "Проверка Vigil";

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct IncidentStore {
    #[serde(default)]
    pub records: Vec<IncidentRecord>,
}

impl IncidentStore {
    pub fn load(path: &Path) -> Self {
        if let Ok(raw) = fs::read_to_string(path) {
            match toml::from_str::<IncidentStore>(&raw) {
                Ok(store) => return store,
                // The next record would overwrite the old journal otherwise.
                Err(_) => drop(set_aside_broken(path)),
            }
        }
        Self::default()
    }

    pub fn save(&self, path: &Path) {
        if let Ok(serialized) = toml::to_string_pretty(self) {
            let _ = write_atomic(path, &serialized);
        }
    }

    pub fn push_record(&mut self, mut rec: IncidentRecord, path: &Path) {
        let next_id = self.records.iter().map(|r| r.id).max().unwrap_or(0) + 1;
        rec.id = next_id;
        // Insert newest at index 0 for instant display in the GUI threat table
        self.records.insert(0, rec);
        if self.records.len() > 250 {
            self.records.truncate(250);
        }
        self.save(path);
    }

    pub fn clear(&mut self, path: &Path) {
        self.records.clear();
        self.save(path);
    }

    pub fn remove_by_id(&mut self, id: u64, path: &Path) {
        self.records.retain(|r| r.id != id);
        self.save(path);
    }
}

/// Only to name them in the journal: the data of all extensions is guarded.
const EXTENSIONS: [(&str, &str); 8] = [
    ("nkbihfbeogaeaoehlefnkodbefgpgknn", "MetaMask"),
    ("bfnaelmomeimhlpmgjnjophhpkkoljpa", "Phantom"),
    ("hnfanknocfeofbddgcijnmhnfnkdnaad", "Coinbase Wallet"),
    ("egjidjbpglichdcondbcbdnbeeppgdph", "Trust Wallet"),
    ("ibnejdfjmmkpcnlpebklmnkoeoihofec", "TronLink"),
    ("mcohilncbfahbmgdjkbpemcciiolgcge", "OKX Wallet"),
    ("fhbohimaelbohpjbbldcngcnapndodjp", "Binance Wallet"),
    ("nngceckbapebfimnlniiiahkandclblb", "Bitwarden"),
];

pub fn classify_target_category(target_path: &Path) -> String {
    let lower = target_path.to_string_lossy().to_lowercase();
    if crate::canary::is_extension_data(target_path) {
        return match EXTENSIONS.iter().find(|(id, _)| lower.contains(id)) {
            Some((_, name)) => format!("Защита расширения {name}"),
            None => "Защита расширений браузера".to_string(),
        };
    }
    if lower.contains("tdata") || lower.contains("telegram") {
        "Защита сессии Telegram".to_string()
    } else if lower.contains("discord") {
        "Защита токена Discord".to_string()
    } else if lower.contains("steam") {
        "Защита аккаунта Steam".to_string()
    } else if lower.contains("exodus") || lower.contains("electrum") || lower.contains("atomic") {
        "Защита криптокошелька".to_string()
    } else if lower.contains("chrome")
        || lower.contains("yandex")
        || lower.contains("brave")
        || lower.contains("opera")
        || lower.contains("firefox")
        || lower.contains(r"\microsoft\edge\")
    {
        "Защита сессий браузера".to_string()
    } else {
        "Защита программы".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_journal_of_an_older_version_is_read_and_the_mark_is_kept() {
        let old = "[[records]]\nid = 1\ntimestamp = \"t\"\npid = 5\nprocess_name = \"a.exe\"\nprocess_path = \"a\"\n\
                   target_path = \"b\"\ncategory = \"c\"\ndetector = \"d\"\nstatus = \"Suspended\"\n";
        let mut store: IncidentStore = toml::from_str(old).unwrap();
        assert!(!store.records[0].own_test);
        assert!(!toml::to_string_pretty(&store).unwrap().contains("own_test"));
        store.records[0].own_test = true;
        store.records[0].status = IncidentStatus::ActionFailed("x".into());
        store.records[0].related.push(RelatedProcess { pid: 1, started: 2, name: "n".into() });
        let again: IncidentStore = toml::from_str(&toml::to_string_pretty(&store).unwrap()).unwrap();
        assert!(again.records[0].own_test);
    }
}
