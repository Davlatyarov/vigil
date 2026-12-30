//! What the user can do after something was caught. It begins with the question whether they know
//! the program, because a mistake of Vigil must not make anybody change all passwords.

use crate::incidents::{IncidentRecord, IncidentStatus};
use crate::lang::t;

/// They belong to Windows or to developers, and thieves let them do the work.
const RUNNERS: [&str; 14] = [
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "msbuild.exe", "python.exe", "pythonw.exe", "java.exe", "javaw.exe", "node.exe",
];

pub fn text(rec: &IncidentRecord) -> String {
    let name = rec.process_name.as_str();
    let nameless = name.starts_with('<');
    let known = if nameless {
        t("Vigil не смог узнать, какая это была программа.").into_owned()
    } else if RUNNERS.contains(&name.to_lowercase().as_str()) {
        t("Эта программа сама по себе безвредна, но через неё часто работают воры. Если вы сейчас не запускали ничего, что ей пользуется, считайте, что это вор. Не доверяйте ей: тогда ею сможет воспользоваться любой вирус.").into_owned()
    } else {
        t("Если вы знаете эту программу и сами её запускали, это, скорее всего, ложная тревога. Менять пароли не нужно. Доверяйте ей, только если ей и правда нужны эти файлы.").into_owned()
    };

    let mut steps = Vec::new();
    match rec.status {
        IncidentStatus::Terminated => {}
        IncidentStatus::ActionFailed(_) => {
            steps.push("Vigil не смог её остановить. Отключите интернет и завершите её в Диспетчере задач.");
        }
        IncidentStatus::UnfrozenTrusted => {
            steps.push("Сейчас вы ей доверяете. Уберите её из списка: «Настройки», страница «Доверенные».");
        }
        IncidentStatus::Suspended | IncidentStatus::AlertOnly if nameless => {}
        IncidentStatus::Suspended | IncidentStatus::AlertOnly => {
            steps.push("Завершите её кнопкой «Завершить» и больше не запускайте.");
        }
    }
    steps.push("Проверьте компьютер антивирусом: «Безопасность Windows», «Защита от вирусов и угроз», «Полная проверка».");
    steps.extend(for_what(rec));

    let mut out = format!("{known}\n\n{}\n", t("Если программа вам незнакома:"));
    for (i, step) in steps.into_iter().enumerate() {
        out += &format!("{}. {}\n", i + 1, t(step));
    }
    if rec.category.starts_with("Ловушка") {
        out += &format!("\n{}", t("В самой ловушке всё выдумано, но вор мог успеть открыть и настоящие файлы."));
    }
    out.trim_end().to_string()
}

fn for_what(rec: &IncidentRecord) -> Vec<&'static str> {
    const CLEAN: &str = "Пароли меняйте с телефона или другого чистого устройства, иначе вор увидит и новые.";
    let what = rec.category.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| what.contains(word));
    if has(&["буфер обмена"]) {
        return vec![
            "Перед каждым переводом сверяйте адрес получателя целиком.",
            "Если вы недавно переводили деньги, проверьте, на тот ли адрес они ушли.",
        ];
    }
    if has(&["telegram"]) {
        return vec![
            "В Telegram на телефоне откройте «Настройки», «Устройства» и завершите все другие сеансы.",
            "Включите в Telegram двухэтапную аутентификацию и код-пароль.",
        ];
    }
    if has(&["discord"]) {
        return vec![CLEAN, "Смените пароль Discord: после этого украденный вход перестанет работать.", "Включите в Discord двухфакторную аутентификацию."];
    }
    if has(&["steam"]) {
        return vec![CLEAN, "Смените пароль Steam и выйдите из аккаунта на всех устройствах.", "Включите Steam Guard в приложении на телефоне."];
    }
    if has(&["bitwarden"]) {
        return vec![CLEAN, "Смените главный пароль Bitwarden и завершите все сеансы.", "Затем смените важные пароли, которые в нём хранились."];
    }
    if has(&["кошел", "расширени"]) {
        return vec![
            "Если у вас есть криптокошелёк, создайте на чистом устройстве новый, с новой секретной фразой, и переведите туда деньги.",
            "Новый пароль к старому кошельку не поможет, если вор узнал секретную фразу.",
        ];
    }
    if has(&["браузер"]) {
        return vec![
            CLEAN,
            "Смените пароли: сначала от почты, затем от банков и соцсетей.",
            "На важных сайтах выйдите из аккаунта на всех устройствах: украденный вход работает и без пароля.",
        ];
    }
    vec![CLEAN, "Смените пароли и ключи из файлов, которые она открыла."]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn advice(name: &str, category: &str, status: IncidentStatus) -> String {
        text(&IncidentRecord {
            id: 1,
            timestamp: String::new(),
            pid: 1,
            process_name: name.into(),
            process_path: String::new(),
            target_path: String::new(),
            category: category.into(),
            detector: String::new(),
            process_started: 0,
            own_test: false,
            status,
            related: Vec::new(),
        })
    }

    #[test]
    fn it_fits_what_was_touched() {
        for (category, word) in [
            ("Ловушка: Telegram", "завершите все другие сеансы"),
            ("Защита сессии Telegram. Подпись программы неверна", "завершите все другие сеансы"),
            ("Защита токена Discord", "пароль Discord"),
            ("Защита аккаунта Steam", "Steam Guard"),
            ("Защита сессий браузера", "от почты"),
            ("Ловушка: пароли браузера", "от почты"),
            ("Неизвестная программа открыла память браузера", "от почты"),
            ("Защита расширения Bitwarden", "главный пароль"),
            ("Защита расширения MetaMask", "секретной фразой"),
            ("Защита расширений браузера", "секретной фразой"),
            ("Ловушка: криптокошелёк", "секретной фразой"),
            ("Защита криптокошелька", "секретной фразой"),
            ("Буфер обмена, приманка (Bitcoin BTC)", "адрес получателя"),
            ("Ловушка: пароли и токены", "пароли и ключи"),
            ("Защита программы", "пароли и ключи"),
        ] {
            let text = advice("a.exe", category, IncidentStatus::Suspended);
            assert!(text.contains(word), "{category}: {text}");
            assert_eq!(text.contains("В самой ловушке"), category.starts_with("Ловушка"), "{category}");
        }
    }

    #[test]
    fn it_fits_the_program_and_what_became_of_it() {
        let honest = advice("backup.exe", "Защита программы", IncidentStatus::Suspended);
        assert!(honest.starts_with("Если вы знаете эту программу") && honest.contains("1. Завершите её"));
        let runner = advice("PowerShell.exe", "Защита программы", IncidentStatus::Terminated);
        assert!(runner.contains("Не доверяйте ей") && !runner.contains("Завершите её"), "{runner}");
        let unknown = advice("<unknown_pid_5>", "Защита программы", IncidentStatus::AlertOnly);
        assert!(unknown.starts_with("Vigil не смог узнать") && !unknown.contains("Завершите её"), "{unknown}");
        assert!(advice("a.exe", "x", IncidentStatus::ActionFailed("x".into())).contains("Отключите интернет"));
        assert!(advice("a.exe", "x", IncidentStatus::UnfrozenTrusted).contains("Доверенные"));
    }
}
