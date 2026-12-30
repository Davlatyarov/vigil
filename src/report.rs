//! Lets the user tell the author about a stopped program. Vigil itself sends nothing: it shows the
//! text and opens a page of GitHub filled in with it. The page is public, so what could give the
//! user away (names, paths, addresses) never gets into the text.

use crate::incidents::{IncidentRecord, IncidentStatus};
use crate::lang::t;
use crate::setup::{is_installed_copy, VERSION};
use crate::signature::{self, Signature};
use anyhow::Result;
use std::path::Path;
use std::process::Command;

const PAGE: &str = "https://github.com/Davlatyarov/vigil/issues/new?template=report.yml";
pub const LINK: &str = "report.url";
/// Of a name in the address, which may not be longer than 2083 characters in all.
const MAX_NAME: usize = 200;

/// Files of programs whose names say nothing about the user.
const KNOWN_FILES: [&str; 11] = [
    "login data", "cookies", "web data", "local state", "history", "key4.db", "logins.json",
    "cookies.sqlite", "key_datas", "loginusers.vdf", "sitemanager.xml",
];

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Mistake,
    Thief,
}

pub struct Report {
    program: String,
    /// Field of the form on GitHub, what it is called, and what stands in it.
    fields: Vec<(&'static str, &'static str, String)>,
}

impl Report {
    pub fn new(rec: &IncidentRecord) -> Self {
        let user = std::env::var("USERNAME").unwrap_or_default();
        Self::of(rec, &user, signature::check(&rec.process_path), windows_version())
    }

    fn of(rec: &IncidentRecord, user: &str, signature: Signature, windows: String) -> Self {
        let program = short(&without(&rec.process_name, user));
        let signature = match signature {
            Signature::Valid(name) => short(&without(&name, user)),
            Signature::Unsigned => t("нет").into(),
            Signature::Broken => t("нарушена").into(),
            Signature::Unknown => t("не удалось проверить").into(),
        };
        let mut touched = t(&rec.category).into_owned();
        let file = rec.target_path.rsplit('\\').next().unwrap_or_default();
        if KNOWN_FILES.contains(&file.to_lowercase().as_str()) {
            touched += &format!(" ({file})");
        }
        let action = match &rec.status {
            // The reason may name a file.
            IncidentStatus::ActionFailed(_) => t("Не удалось остановить").into_owned(),
            status => t(&status.label_ru()).into_owned(),
        };
        let fields = vec![
            ("vigil", "Vigil", VERSION.to_string()),
            ("windows", "Windows", windows),
            ("program", "Программа", program.clone()),
            ("signature", "Подпись", signature),
            ("place", "Где лежит", t(place(&rec.process_path)).into_owned()),
            ("touched", "Что тронула", touched),
            ("action", "Что сделал Vigil", action),
        ];
        Report { program, fields }
    }

    /// For the user to read before anything leaves the computer.
    pub fn text(&self) -> String {
        self.fields.iter().map(|(_, label, value)| format!("{}: {value}\n", t(label))).collect()
    }

    fn address(&self, kind: Kind) -> String {
        let title = match kind {
            Kind::Mistake => format!("Ложное срабатывание: {}", self.program),
            Kind::Thief => format!("Подозрительная программа: {}", self.program),
        };
        let mut address = format!("{PAGE}&title={}", encoded(&t(&title)));
        for (field, _, value) in &self.fields {
            address += &format!("&{field}={}", encoded(value));
        }
        address
    }

    /// In the browser of the user. We may have admin rights, which a browser must not get, so the
    /// desktop shell opens it. It takes a file but not such a long address.
    pub fn open(&self, kind: Kind, base_dir: &Path) -> Result<()> {
        let link = crate::folders::data(base_dir).join(LINK);
        std::fs::write(&link, format!("[InternetShortcut]\r\nURL={}\r\n", self.address(kind)))?;
        if is_installed_copy(base_dir) {
            crate::setup::let_others_read(&link)?;
        }
        Command::new("explorer.exe").arg(&link).spawn()?;
        Ok(())
    }
}

/// The kind of folder only: the path itself can hold the name of the user.
fn place(path: &str) -> &'static str {
    let path = path.to_lowercase();
    let inside = path.get(2..).unwrap_or_default();
    if inside.starts_with(r"\windows\") {
        return "Windows";
    }
    if inside.starts_with(r"\program files\") || inside.starts_with(r"\program files (x86)\") {
        return "Program Files";
    }
    [
        (r"\appdata\local\temp\", "Временная папка"),
        (r"\appdata\", "AppData"),
        (r"\programdata\", "ProgramData"),
        (r"\downloads\", "Загрузки"),
        (r"\desktop\", "Рабочий стол"),
        (r"\documents\", "Документы"),
    ]
    .into_iter()
    .find(|(part, _)| path.contains(part))
    .map_or("Другая папка", |(_, name)| name)
}

/// `text` with the name of the user taken out.
fn without(text: &str, user: &str) -> String {
    let user: Vec<char> = user.to_lowercase().chars().collect();
    if user.len() < 2 {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let same = |c: char, u: char| c.to_lowercase().eq(std::iter::once(u));
    let (mut out, mut i) = (String::new(), 0);
    while i < chars.len() {
        if chars.len() - i >= user.len() && user.iter().zip(&chars[i..]).all(|(u, c)| same(*c, *u)) {
            out += "***";
            i += user.len();
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn short(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars().filter(|c| !c.is_control()) {
        if encoded(&out).len() + encoded(c.encode_utf8(&mut [0; 4])).len() > MAX_NAME {
            return out + "...";
        }
        out.push(c);
    }
    out
}

fn encoded(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn windows_version() -> String {
    let build = crate::config::query_reg_value(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
    )
    .filter(|build| build.parse::<u32>().is_ok());
    match build {
        // Windows 11 still calls itself 10 there.
        Some(build) => {
            let name = if build.parse::<u32>().unwrap_or(0) >= 22000 { 11 } else { 10 };
            format!("{name} ({build}){}", if cfg!(target_arch = "aarch64") { " ARM64" } else { "" })
        }
        None => "?".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(name: &str, path: &str, target: &str, category: &str, status: IncidentStatus) -> IncidentRecord {
        IncidentRecord {
            id: 1,
            timestamp: "2026-12-30 12:00:00".into(),
            pid: 4120,
            process_name: name.into(),
            process_path: path.into(),
            target_path: target.into(),
            category: category.into(),
            detector: "test".into(),
            process_started: 0,
            own_test: false,
            status,
            related: Vec::new(),
        }
    }

    #[test]
    fn nothing_in_it_gives_the_user_away() {
        let wallet = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        let failed = IncidentStatus::ActionFailed(r"C:\Users\Ivan\secret.txt".into());
        let records = [
            record(
                "Copy of IVAN tool.exe",
                r"C:\Users\Ivan\Downloads\Copy of IVAN tool.exe",
                r"C:\Users\Ivan\AppData\Local\Google\Chrome\User Data\Default\Login Data",
                "Защита сессий браузера",
                failed,
            ),
            record(
                "tool.exe",
                r"C:\Users\Ivan\AppData\Local\Temp\tool.exe",
                r"C:\Users\Ivan\Desktop\Ivan passwords.txt",
                "Ловушка: пароли и токены",
                IncidentStatus::Suspended,
            ),
            record(
                "tool.exe",
                r"D:\Ivan\tool.exe",
                &format!("Ваш адрес заменили на {wallet}, он возвращён"),
                "Буфер обмена, Bitcoin",
                IncidentStatus::Terminated,
            ),
        ];
        for rec in &records {
            let report = Report::of(rec, "Ivan", Signature::Valid("Ivan Ltd".into()), "11 (26200)".into());
            for text in [report.text(), report.address(Kind::Mistake), report.address(Kind::Thief)] {
                let low = text.to_lowercase();
                for secret in ["ivan", wallet, r"c:\", r"\users", "%5c", "secret", "passwords.txt"] {
                    assert!(!low.contains(secret), "{secret} in {text}");
                }
            }
        }
        let first = Report::of(&records[0], "Ivan", Signature::Unsigned, String::new()).text();
        assert!(first.contains("Copy of *** tool.exe") && first.contains("(Login Data)"), "{first}");
        assert!(first.contains("Загрузки"), "{first}");
    }

    #[test]
    fn the_address_stays_whole_and_short_enough() {
        let nasty = format!("a&title=x\r\nURL=file:{}.exe", "ж😀".repeat(300));
        let category = "Неизвестная программа открыла память браузера. Подпись программы неверна";
        let rec = record(&nasty, r"C:\Users\x\AppData\Local\Temp\a.exe", "x", category, IncidentStatus::Suspended);
        let report = Report::of(&rec, "", Signature::Valid("щ".repeat(500)), "11 (26200)".into());
        let address = report.address(Kind::Thief);
        assert!(address.len() < 2083, "{}", address.len());
        assert!(address.is_ascii() && !address.contains(['\r', '\n', ' ', '"']));
        assert_eq!(address.matches("&title=").count(), 1);
        assert_eq!(encoded("Ой, a"), "%D0%9E%D0%B9%2C%20a");
    }

    #[test]
    fn the_form_has_a_place_for_every_field() {
        let form = include_str!("../.github/ISSUE_TEMPLATE/report.yml");
        let rec = record("a.exe", r"C:\a.exe", "x", "Защита программы", IncidentStatus::Suspended);
        for (field, ..) in Report::of(&rec, "", Signature::Unsigned, String::new()).fields {
            assert!(form.contains(&format!("id: {field}\n")) || form.contains(&format!("id: {field}\r\n")), "{field}");
        }
    }
}
