//! Installing and removing Vigil. The program is its own installer: a copy started from, say, the
//! downloads folder offers to install itself and changes nothing before the user agrees.

use crate::audit::AuditSwitch;
use crate::autostart::{current_user_sid, delete_task, install_dir, set_autostart};
use crate::config::GuardConfig;
use crate::decoys::{self, Homes};
use crate::folders;
use crate::lang::{t, Lang};
use crate::state::{wide_null, wide_text};
use anyhow::{bail, Context, Result};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, IDOK, MB_ICONINFORMATION, MB_ICONWARNING, MB_OKCANCEL, MB_SETFOREGROUND,
    SW_SHOWNORMAL,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Entry in the Windows list of installed programs.
const UNINSTALL_KEY: &str = if cfg!(test) {
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VigilTest"
} else {
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Vigil"
};
const SHORTCUT: &str = if cfg!(test) { "VigilTest.lnk" } else { "Vigil.lnk" };

pub fn is_installed_copy(base_dir: &Path) -> bool {
    base_dir.to_string_lossy().eq_ignore_ascii_case(&install_dir().to_string_lossy())
}

const READ_AND_RUN: &str = "0x1200a9;;;BU";

/// Settings, journal and the list of decoys are for administrators only: they say where the decoys
/// are. Everybody may still start the program and see what is in the folder.
pub fn close_to_others(dir: &Path) -> std::io::Result<()> {
    for folder in [dir, &dir.join(folders::DATA), &dir.join(folders::LOGS)] {
        if folder.exists() {
            crate::sacl::set_access(folder, &format!("D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;{READ_AND_RUN})"), true)?;
        }
    }
    let exe = dir.join("Vigil.exe");
    if exe.exists() {
        let_others_read(&exe)?;
    }
    Ok(())
}

pub fn let_others_read(file: &Path) -> std::io::Result<()> {
    crate::sacl::set_access(file, &format!("D:(A;;{READ_AND_RUN})"), false)
}

/// A fresh download: neither installed nor used from this folder before.
pub fn should_offer(base_dir: &Path) -> bool {
    !is_installed_copy(base_dir)
        && !folders::is_in_use(base_dir)
        && !base_dir.join("Cargo.toml").exists()
}

/// Asks, then starts the installation with admin rights.
pub fn offer() -> Result<()> {
    let update = install_dir().join("Vigil.exe").exists();
    let text = if update {
        format!("Обновить Vigil до версии {VERSION}?\n\nНастройки и журнал сохранятся.")
    } else {
        format!(
            "Установить Vigil {VERSION}?\n\n\
             Vigil следит, чтобы чужие программы не читали ваши пароли, сессии и кошельки.\n\n\
             Что он сделает:\n\
             •  скопирует себя в Program Files и будет запускаться вместе с Windows;\n\
             •  положит файлы-ловушки с выдуманными данными, в том числе в AppData;\n\
             •  включит в Windows запись о чтении охраняемых файлов;\n\
             •  остановит программу, которая тронет ловушку или чужие данные. Её можно вернуть в журнале.\n\n\
             Когда вы открываете окно, Vigil ищет на GitHub новую версию, а ставит её после закрытия. Это можно выключить.\n\n\
             Vigil бесплатен и даётся без гарантий. Он дополняет антивирус, а не заменяет его. Удалить его \
             можно в «Параметрах» Windows, ловушки исчезнут вместе с ним."
        )
    };
    if ask(&text, MB_ICONINFORMATION) {
        run_elevated("--setup")?;
    }
    Ok(())
}

/// Asks, then starts the removal with admin rights.
pub fn offer_removal() -> Result<()> {
    let text = "Удалить Vigil?\n\n\
                Защита выключится. Ловушки, настройки и журнал будут удалены, а настройки Windows \
                вернутся к прежним.\n\n\
                Замороженные программы останутся остановленными до перезагрузки. Если какая-то из них \
                нужна, сначала верните её в журнале.";
    if ask(text, MB_ICONWARNING) {
        run_elevated("--uninstall-now")?;
    }
    Ok(())
}

fn ask(text: &str, icon: u32) -> bool {
    message(text, MB_OKCANCEL | icon) == IDOK
}

pub fn inform(text: &str) {
    message(text, MB_ICONINFORMATION);
}

fn message(text: &str, kind: u32) -> i32 {
    let (text, title) = (wide_text(text), wide_null("Vigil"));
    unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), kind | MB_SETFOREGROUND)
    }
}

/// The terms, and what Vigil knows about the user.
pub fn show_terms() {
    inform(match Lang::current() {
        Lang::Ru => include_str!("../assets/terms.txt"),
        Lang::En => include_str!("../assets/terms.en.txt"),
    });
}

/// Starts this program again with admin rights. Declining the question of Windows is no error.
pub fn run_elevated(command: &str) -> Result<()> {
    let sid = current_user_sid().context("Не удалось определить пользователя")?;
    let exe = std::env::current_exe()?;
    let exe = wide_null(exe.to_string_lossy().trim_start_matches(r"\\?\"));
    let (verb, params) = (wide_null("runas"), wide_null(&format!("{command} --for-user {sid}")));
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            exe.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
    }
    Ok(())
}

/// Decoys and settings belong to one user, so another administrator cannot stand in.
pub fn check_user(for_user: Option<&str>) -> Result<()> {
    let sid = current_user_sid().context("Не удалось определить пользователя")?;
    if for_user.is_some_and(|requested| requested != sid) {
        bail!("Введены данные другой учётной записи. Нужна учётная запись администратора, под которой вы вошли в Windows.");
    }
    Ok(())
}

/// Start menu and the list of installed programs. Needs admin rights.
pub fn register() -> Result<()> {
    let dir = install_dir();
    let exe = dir.join("Vigil.exe");
    create_shortcut(&start_menu_link(), &exe, &dir)?;
    let size = fs::metadata(&exe).map_or(0, |meta| meta.len() / 1024) as u32;
    let exe = exe.display();
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        let error = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_null(UNINSTALL_KEY).as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        );
        if error != ERROR_SUCCESS {
            bail!("Не удалось добавить Vigil в список программ Windows (код {error})");
        }
        for (name, value) in [
            ("DisplayName", "Vigil".to_string()),
            ("DisplayVersion", VERSION.to_string()),
            ("Publisher", "Vigil".to_string()),
            ("DisplayIcon", format!("{exe},0")),
            ("InstallLocation", dir.display().to_string()),
            ("UninstallString", format!("\"{exe}\" --uninstall")),
        ] {
            let value = wide_null(&value);
            let bytes = value.len() as u32 * 2;
            RegSetValueExW(key, wide_null(name).as_ptr(), 0, REG_SZ, value.as_ptr() as *const u8, bytes);
        }
        for (name, value) in [("NoModify", 1u32), ("NoRepair", 1), ("EstimatedSize", size)] {
            let value = value.to_le_bytes();
            RegSetValueExW(key, wide_null(name).as_ptr(), 0, REG_DWORD, value.as_ptr(), 4);
        }
        RegCloseKey(key);
    }
    Ok(())
}

fn start_menu_link() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    PathBuf::from(base).join(r"Microsoft\Windows\Start Menu\Programs").join(SHORTCUT)
}

pub fn create_shortcut(link: &Path, exe: &Path, dir: &Path) -> Result<()> {
    let quoted = |path: &Path| path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{}'); \
         $s.TargetPath = '{exe}'; \
         $s.WorkingDirectory = '{}'; \
         $s.IconLocation = '{exe},0'; \
         $s.Description = '{}'; \
         $s.Save()",
        quoted(link),
        quoted(dir),
        t("Vigil: защита сессий, паролей и буфера обмена"),
        exe = quoted(exe),
    );
    let out = Command::new("powershell.exe")
        .creation_flags(0x0800_0000)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()?;
    if !out.status.success() || !link.exists() {
        bail!("Не удалось создать ярлык: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

/// Files that Vigil keeps in its folders; some also have versions with a further ending.
const OWN_FILES: [&str; 11] = [
    crate::report::LINK,
    crate::ledger::FILE_NAME,
    folders::SETTINGS,
    "journal.toml",
    "vigil.log",
    folders::AUDIT,
    folders::MARKER,
    "task.xml",
    "Vigil.new.exe",
    crate::update::DOWNLOADED,
    crate::update::TRIED,
];

/// Takes away everything Vigil has put on this computer. No other copy may be running. Returns
/// what could not be undone.
pub fn remove_everything(homes_of: impl Fn(PathBuf) -> Homes) -> Vec<String> {
    let dir = install_dir();
    let mut problems = Vec::new();

    let _ = delete_task();
    // Also what an earlier version has left.
    let _ = folders::tidy(&dir);
    let data = folders::data(&dir);
    let config = folders::settings(&dir);
    let mut cfg = if config.exists() { GuardConfig::load_or_create(&config).ok() } else { None }
        .unwrap_or_default();
    if set_autostart(false, cfg.response_mode).is_err() {
        problems.push("запись автозапуска".to_string());
    }

    let undo = data.join(folders::AUDIT);
    if undo.exists() {
        // Normally the running copy has done this when it closed.
        crate::sacl::enable_privilege();
        AuditSwitch::open(&dir).restore();
        if undo.exists() {
            problems.push("настройки аудита Windows".to_string());
        }
    }

    cfg.decoy_wallets = false;
    cfg.decoy_credentials = false;
    cfg.decoy_telegram = false;
    let decoys_dir = cfg.resolved_canary_dir(&dir);
    if decoys::deploy(&cfg, &homes_of(decoys_dir.clone()), &data.join(crate::ledger::FILE_NAME)).is_err() {
        problems.push("файлы-ловушки".to_string());
    }
    let _ = fs::remove_dir(&decoys_dir);

    let _ = fs::remove_file(start_menu_link());
    if let Ok(home) = std::env::var("USERPROFILE") {
        let _ = fs::remove_file(PathBuf::from(home).join("Desktop").join(SHORTCUT));
    }
    unsafe {
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, wide_null(UNINSTALL_KEY).as_ptr());
    }

    let logs = dir.join(folders::LOGS);
    let all = [&data, &logs, &dir].into_iter().flat_map(|folder| fs::read_dir(folder).into_iter().flatten().flatten());
    for entry in all {
        let name = entry.file_name().to_string_lossy().to_string();
        let ours = OWN_FILES.iter().any(|own| {
            name.strip_prefix(own).is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        });
        if ours {
            let _ = fs::remove_file(entry.path());
        }
    }
    for folder in [&data, &logs] {
        let _ = fs::remove_dir(folder);
    }
    remove_program(&dir.join("Vigil.exe"));
    // Anything else in there is not ours.
    if dir.exists() && fs::remove_dir(&dir).is_err() {
        problems.push(format!("папку {}", dir.display()));
    }
    problems
}

/// A running program cannot be deleted, and this may be the very file that is running. But it can be
/// moved out of the way, and Windows deletes it at the next start.
fn remove_program(exe: &Path) {
    if !exe.exists() || fs::remove_file(exe).is_ok() {
        return;
    }
    let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let aside = PathBuf::from(windows).join("Temp").join(format!("vigil-{}.old", std::process::id()));
    let left = if fs::rename(exe, &aside).is_ok() { aside } else { exe.to_path_buf() };
    unsafe {
        MoveFileExW(
            wide_null(&left.to_string_lossy()).as_ptr(),
            std::ptr::null(),
            MOVEFILE_DELAY_UNTIL_REBOOT,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autostart::{is_admin_autostart_enabled, prepare_admin_autostart};

    #[test]
    fn only_a_fresh_download_offers_to_install() {
        let dir = std::env::temp_dir().join(format!("vigil-fresh-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert!(should_offer(&dir));
        fs::write(dir.join("config.toml"), "").unwrap();
        assert!(!should_offer(&dir));
        assert!(!should_offer(&install_dir()));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Under other names than the real installation, which stays as it is.
    #[test]
    #[ignore = "needs admin rights; installs into Program Files\\VigilTest and removes it again"]
    fn installing_and_removing_leaves_nothing_behind() {
        let dir = install_dir();
        assert!(dir.ends_with("VigilTest") && !dir.exists());
        let home = std::env::temp_dir().join(format!("vigil-home-{}", std::process::id()));
        let homes = |main: PathBuf| Homes {
            main,
            documents: Some(home.join("Documents")),
            desktop: Some(home.join("Desktop")),
            downloads: Some(home.join("Downloads")),
            roaming: Some(home.join("Roaming")),
            local: Some(home.join("Local")),
        };
        for name in ["Documents", "Desktop", "Downloads", "Roaming", "Local"] {
            fs::create_dir_all(home.join(name)).unwrap();
        }
        fs::write(home.join("Documents").join("mine.txt"), "mine").unwrap();
        let in_registry = || {
            Command::new("reg.exe")
                .args(["query", &format!(r"HKLM\{UNINSTALL_KEY}"), "/v", "UninstallString"])
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).contains("--uninstall"))
                .unwrap()
        };
        let task_exists = || {
            Command::new("schtasks.exe").args(["/query", "/tn", "VigilTest"]).output().unwrap().status.success()
        };

        let mut cfg = GuardConfig::bare_for_tests();
        cfg.canary_dir = home.join("Backups");
        cfg.deploy_documents_baits = true;
        prepare_admin_autostart(&cfg, &dir, None).unwrap();
        fs::rename(dir.join("Vigil.new.exe"), dir.join("Vigil.exe")).unwrap();
        register().unwrap();
        close_to_others(&dir).unwrap();
        let decoys = decoys::deploy(&cfg, &homes(home.join("Backups")), &folders::data(&dir).join(crate::ledger::FILE_NAME)).unwrap();
        assert!(!decoys.files.is_empty());
        assert!(in_registry() && task_exists() && is_admin_autostart_enabled());
        assert!(start_menu_link().exists());

        // Ordinary programs can start Vigil, but not read where the decoys are.
        let access = |name: &str| {
            let command = format!("(Get-Acl -LiteralPath '{}').Sddl", dir.join(name).display());
            let out = Command::new("powershell.exe").args(["-NoProfile", "-Command", &command]).output().unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        for secret in [r"Data\settings.toml", r"Data\decoys.toml", r"Data\admin-autostart.txt"] {
            let access = access(secret);
            assert!(access.contains(";BA)"), "{access}");
            for others in [";BU)", ";WD)", ";AU)", ";AC)", ";IU)"] {
                assert!(!access.contains(others), "{secret}: {access}");
            }
        }
        assert!(access("Vigil.exe").contains("0x1200a9;;;BU)"));

        // An update keeps the settings.
        fs::write(dir.join(folders::JOURNAL), "records = []\n").unwrap();
        let before = fs::read_to_string(folders::settings(&dir)).unwrap();
        prepare_admin_autostart(&GuardConfig::default(), &dir, None).unwrap();
        assert_eq!(fs::read_to_string(folders::settings(&dir)).unwrap(), before);

        // So does one from a version that kept everything beside the program.
        fs::rename(folders::settings(&dir), dir.join("config.toml")).unwrap();
        fs::rename(folders::data(&dir).join("decoys.toml"), dir.join("decoys.toml")).unwrap();
        prepare_admin_autostart(&GuardConfig::default(), &dir, None).unwrap();
        assert!(!folders::settings(&dir).exists());
        folders::tidy(&dir).unwrap();
        close_to_others(&dir).unwrap();
        assert_eq!(fs::read_to_string(folders::settings(&dir)).unwrap(), before);
        assert!(!access(r"Data\settings.toml").contains(";BU)") && !access(r"Data\decoys.toml").contains(";BU)"));

        assert_eq!(remove_everything(homes), Vec::<String>::new());
        assert!(!dir.exists() && !in_registry() && !task_exists());
        assert!(!start_menu_link().exists());
        assert!(decoys.files.iter().all(|file| !file.exists()));
        assert!(home.join("Documents").join("mine.txt").exists());
        assert_eq!(fs::read_dir(home.join("Documents")).unwrap().count(), 1);
        for name in ["Desktop", "Downloads", "Roaming"] {
            assert_eq!(fs::read_dir(home.join(name)).unwrap().count(), 0);
        }
        assert!(!home.join("Backups").exists());
        fs::remove_dir_all(&home).unwrap();
    }
}
