use serde::{Deserialize, Serialize};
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
            IncidentStatus::Terminated => "Вырублен (Terminate)".to_string(),
            IncidentStatus::Suspended => "Заморожен (Карантин)".to_string(),
            IncidentStatus::AlertOnly => "Зафиксирован (Alert)".to_string(),
            IncidentStatus::UnfrozenTrusted => "Разморожен (Доверенный)".to_string(),
            IncidentStatus::ActionFailed(e) => format!("Ошибка: {e}"),
        }
    }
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
    pub status: IncidentStatus,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct IncidentStore {
    #[serde(default)]
    pub records: Vec<IncidentRecord>,
}

impl IncidentStore {
    pub fn load(path: &Path) -> Self {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(store) = toml::from_str::<IncidentStore>(&raw) {
                return store;
            }
        }
        Self::default()
    }

    pub fn save(&self, path: &Path) {
        if let Ok(serialized) = toml::to_string_pretty(self) {
            let _ = fs::write(path, serialized);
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

pub fn classify_target_category(target_path: &Path) -> String {
    let lower = target_path.to_string_lossy().to_lowercase();
    if lower.contains("telegram_profile_decoy") {
        "Ловушка: Фейк Telegram".to_string()
    } else if lower.contains("tdata") || lower.contains("telegram") {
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
    {
        "Защита сессий браузера".to_string()
    } else if lower.contains("wallet") || lower.contains("recovery") || lower.contains("seed") {
        "Ловушка: Криптокошелёк".to_string()
    } else if lower.contains("credential") || lower.contains("password") || lower.contains("token")
    {
        "Ловушка: Пароли и Токены".to_string()
    } else {
        "Защита программы / Ловушка".to_string()
    }
}
