//! The language of the window. The texts in the code are Russian; whatever is shown passes through
//! `t`, which finds the English for it. Settings and the journal keep the Russian text, so that
//! they can be shown in either language.

mod en;

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use windows_sys::Win32::Globalization::{GetUserDefaultLangID, GetUserDefaultUILanguage};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    Ru,
    En,
}

static ENGLISH: AtomicBool = AtomicBool::new(false);

impl Lang {
    /// Russian where many people read it, going by the language of Windows and by the format of
    /// dates: an English Windows is common there, too.
    pub fn of_windows() -> Self {
        // ru, tg, az, hy, be, kk, ky, tk, uz
        const RUSSIAN_READ: [u16; 9] = [0x19, 0x28, 0x2C, 0x2B, 0x23, 0x3F, 0x40, 0x42, 0x43];
        let ids = unsafe { [GetUserDefaultUILanguage(), GetUserDefaultLangID()] };
        if ids.iter().any(|id| RUSSIAN_READ.contains(&(id & 0x3FF))) { Lang::Ru } else { Lang::En }
    }

    pub fn current() -> Self {
        if ENGLISH.load(Ordering::Relaxed) { Lang::En } else { Lang::Ru }
    }

    pub fn use_it(self) {
        ENGLISH.store(self == Lang::En, Ordering::Relaxed);
    }
}

/// `text` in the language of the window.
pub fn t(text: &str) -> Cow<'_, str> {
    if Lang::current() == Lang::Ru { Cow::Borrowed(text) } else { english(text) }
}

fn is_russian(text: &str) -> bool {
    text.chars().any(|c| ('\u{400}'..'\u{460}').contains(&c))
}

struct Pattern {
    /// The Russian text around the gaps.
    parts: Vec<&'static str>,
    only_number: bool,
    english: &'static str,
}

struct Dictionary {
    texts: HashMap<&'static str, &'static str>,
    /// Texts with gaps, those that say most first.
    patterns: Vec<Pattern>,
}

fn dictionary() -> &'static Dictionary {
    static DICTIONARY: OnceLock<Dictionary> = OnceLock::new();
    DICTIONARY.get_or_init(|| {
        let (patterns, texts): (Vec<_>, Vec<_>) =
            en::TEXTS.iter().copied().partition(|(ru, _)| ru.contains("{}") || ru.contains("{#}"));
        let mut patterns: Vec<Pattern> = patterns
            .into_iter()
            .map(|(ru, english)| {
                let only_number = ru.contains("{#}");
                let parts = ru.split(if only_number { "{#}" } else { "{}" }).collect();
                Pattern { parts, only_number, english }
            })
            .collect();
        patterns.sort_by_key(|p| std::cmp::Reverse(p.parts.iter().map(|part| part.len()).sum::<usize>()));
        Dictionary { texts: texts.into_iter().collect(), patterns }
    })
}

fn english(text: &str) -> Cow<'_, str> {
    if !is_russian(text) {
        return Cow::Borrowed(text);
    }
    let bare = text.trim();
    if bare.len() < text.len() {
        let start = text.len() - text.trim_start().len();
        return format!("{}{}{}", &text[..start], english(bare), &text[start + bare.len()..]).into();
    }
    let dictionary = dictionary();
    if let Some(found) = dictionary.texts.get(text) {
        return Cow::Borrowed(found);
    }
    for pattern in &dictionary.patterns {
        let gaps = gaps(&pattern.parts, text)
            .filter(|gaps| !pattern.only_number || gaps.iter().all(|gap| gap.parse::<u64>().is_ok()));
        if let Some(gaps) = gaps {
            let mut out = String::new();
            for (i, part) in pattern.english.split("{}").enumerate() {
                if i > 0 {
                    out += &english(gaps[i - 1]);
                }
                out += part;
            }
            return out.into();
        }
    }
    // Several texts put together.
    for mark in ["\n", ", ", ": ", ". "] {
        if text.contains(mark) {
            let parts: Vec<_> = text.split(mark).map(english).collect();
            return parts.join(mark).into();
        }
    }
    Cow::Borrowed(text)
}

/// What stands in the gaps between `parts`, if `text` is made of them.
fn gaps<'a>(parts: &[&str], text: &'a str) -> Option<Vec<&'a str>> {
    let mut rest = text.strip_prefix(parts[0])?;
    let mut found = Vec::new();
    for (i, part) in parts.iter().enumerate().skip(1) {
        let at = if i == parts.len() - 1 {
            rest.len().checked_sub(part.len()).filter(|_| rest.ends_with(part))?
        } else {
            rest.find(part)?
        };
        found.push(&rest[..at]);
        rest = &rest[at + part.len()..];
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    #[test]
    fn puts_texts_into_english() {
        for (ru, en) in [
            ("Журнал", "Journal"),
            ("chrome.exe", "chrome.exe"),
            ("Доступ есть у c:\\a.exe и ещё 3", "Open to c:\\a.exe and 3 more"),
            ("Под охраной: 1 программа, 21 ловушка, буфер обмена", "On guard: 1 app, 21 decoys, the clipboard"),
            ("Защита сессии Telegram. Подпись программы неверна", "Telegram session. The program's signature is wrong"),
            ("a.exe (PID 7)\nЛовушка: пароли браузера\nЗаморожен, и вместе с ней ещё 2", "a.exe (PID 7)\nDecoy: browser passwords\nFrozen, and 2 more with it"),
            // Names of the user's own files stay as they are.
            (r"C:\Мои документы\отчёт.txt", r"C:\Мои документы\отчёт.txt"),
            (r"C:\Старые программы", r"C:\Старые программы"),
        ] {
            assert_eq!(english(ru), en);
        }
    }

    fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
        for path in fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") && !path.ends_with(r"lang\en.rs") {
                out.push(path);
            }
        }
    }

    /// The texts between quotes, as they are written.
    fn quoted(code: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = code;
        while let Some(at) = rest.find(['"', '/', '\'']) {
            let raw = rest[..at].trim_end_matches('#');
            let marks = at - raw.len();
            let is_raw = raw.ends_with('r') && !raw[..raw.len() - 1].ends_with(|c: char| c.is_alphanumeric() && c != 'b');
            rest = &rest[at..];
            if rest.starts_with("//") {
                rest = &rest[rest.find('\n').unwrap_or(rest.len())..];
            } else if rest.starts_with("'\"'") || rest.starts_with(r"'\''") || rest.starts_with(r"'\\'") {
                rest = &rest[rest[1..].find('\'').unwrap() + 2..];
                rest = rest.strip_prefix('\'').unwrap_or(rest);
            } else if !rest.starts_with('"') {
                rest = &rest[1..];
            } else if is_raw {
                let end = format!("\"{}", "#".repeat(marks));
                let len = rest[1..].find(&end).unwrap();
                out.push(rest[1..1 + len].to_string());
                rest = &rest[1 + len + end.len()..];
            } else {
                let mut text = String::new();
                let mut chars = rest[1..].char_indices();
                loop {
                    let (i, c) = chars.next().unwrap();
                    match c {
                        '"' => {
                            rest = &rest[i + 2..];
                            break;
                        }
                        '\\' => match chars.next().unwrap().1 {
                            'n' => text.push('\n'),
                            '0' => text.push('\0'),
                            // The text goes on in the next line.
                            '\n' => {
                                let left = chars.as_str().trim_start();
                                let skip = chars.as_str().len() - left.len();
                                for _ in 0..chars.as_str()[..skip].chars().count() {
                                    chars.next();
                                }
                            }
                            other => text.push(other),
                        },
                        c => text.push(c),
                    }
                }
                out.push(text);
            }
        }
        out
    }

    /// `{name}` and the like become a number, as if the text was shown.
    fn filled(text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find('{') {
            out += &rest[..at];
            let end = rest[at..].find('}').map_or(rest.len(), |end| at + end + 1);
            out.push('7');
            rest = &rest[end..];
        }
        out + rest
    }

    #[test]
    fn everything_has_an_english_text() {
        let mut files = Vec::new();
        sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
        let mut missing = Vec::new();
        let mut count = 0;
        for file in &files {
            let code = fs::read_to_string(file).unwrap().replace("\r\n", "\n");
            let code = code.split("#[cfg(test)]\nmod tests").next().unwrap();
            for text in quoted(code).into_iter().filter(|text| is_russian(text)) {
                // Old names in settings, and the name of the language itself.
                if matches!(text.as_str(), "Куки и Сессии" | "Русский")
                    // Only looked for in the category of a record, never shown.
                    || matches!(text.as_str(), "Ловушка" | "кошел" | "расширени" | "браузер")
                {
                    continue;
                }
                count += 1;
                if is_russian(&english(&filled(&text))) {
                    missing.push(format!("{}: {text:?}", file.file_name().unwrap().to_string_lossy()));
                }
            }
        }
        assert!(count > 250, "{count}");
        assert!(missing.is_empty(), "{} missing\n{}", missing.len(), missing.join("\n"));
        for (ru, en) in en::TEXTS {
            assert_eq!(ru.replace("{#}", "{}").matches("{}").count(), en.matches("{}").count(), "{ru}");
        }
    }
}
