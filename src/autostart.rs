use crate::config::{GuardConfig, ResponseMode};
use crate::folders;
use anyhow::{bail, Context, Result};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_SZ,
};

const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0";
const VALUE_NAME: &str = if cfg!(test) { "VigilTest\0" } else { "Vigil\0" };
/// Names of this program in earlier versions.
const LEGACY_VALUE_NAMES: [&str; 2] = ["CanaryGuard\0", "FalconGuard\0"];

pub fn is_autostart_enabled() -> bool {
    run_value_exists(VALUE_NAME)
}

/// Autostart switched on under an earlier program name: point it at this version.
pub fn migrate_legacy_autostart(mode: ResponseMode) {
    if LEGACY_VALUE_NAMES.iter().any(|name| run_value_exists(name)) {
        // `set_autostart` also removes the old entries.
        let _ = set_autostart(!is_admin_autostart_enabled(), mode);
    }
}

fn run_value_exists(name: &str) -> bool {
    unsafe {
        let subkey: Vec<u16> = RUN_SUBKEY.encode_utf16().collect();
        let val_name: Vec<u16> = name.encode_utf16().collect();
        let mut hkey: HKEY = std::ptr::null_mut();

        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey)
            != ERROR_SUCCESS
        {
            return false;
        }

        let mut data_type: u32 = 0;
        let mut data_len: u32 = 0;
        let status = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            std::ptr::null(),
            &mut data_type,
            std::ptr::null_mut(),
            &mut data_len,
        );
        RegCloseKey(hkey);

        status == ERROR_SUCCESS && data_len > 2
    }
}

pub fn set_autostart(enable: bool, mode: ResponseMode) -> Result<()> {
    let exe_path = std::env::current_exe().context("Failed to locate current executable")?;
    let clean_exe = exe_path
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string();

    let mode_arg = match mode {
        ResponseMode::Alert => "alert",
        ResponseMode::Suspend => "suspend",
        ResponseMode::Terminate => "terminate",
    };

    let cmd_value = format!("\"{clean_exe}\" --background --mode {mode_arg}\0");

    unsafe {
        let subkey: Vec<u16> = RUN_SUBKEY.encode_utf16().collect();
        let val_name: Vec<u16> = VALUE_NAME.encode_utf16().collect();
        let mut hkey: HKEY = std::ptr::null_mut();

        let open_res = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        );
        if open_res != ERROR_SUCCESS {
            bail!("RegOpenKeyExW failed with Win32 error {open_res}");
        }

        for name in LEGACY_VALUE_NAMES {
            let old: Vec<u16> = name.encode_utf16().collect();
            let _ = RegDeleteValueW(hkey, old.as_ptr());
        }

        if enable {
            let wide_cmd: Vec<u16> = cmd_value.encode_utf16().collect();
            let byte_len = (wide_cmd.len() * 2) as u32;
            let set_res = RegSetValueExW(
                hkey,
                val_name.as_ptr(),
                0,
                REG_SZ,
                wide_cmd.as_ptr() as *const u8,
                byte_len,
            );
            RegCloseKey(hkey);
            if set_res != ERROR_SUCCESS {
                bail!("RegSetValueExW failed with Win32 error {set_res}");
            }
        } else {
            let _ = RegDeleteValueW(hkey, val_name.as_ptr());
            RegCloseKey(hkey);
        }
    }

    Ok(())
}

// ============================================================================
// ADMIN AUTOSTART (Task Scheduler, highest privileges, no UAC prompt at logon)
// ============================================================================

const TASK_NAME: &str = if cfg!(test) { "VigilTest" } else { "Vigil" };
/// Exists while the task is registered. The task itself may be unreadable without admin rights,
/// while this file can be read by everyone and written only by administrators.
const MARKER_FILE: &str = folders::MARKER;

pub fn is_admin_autostart_enabled() -> bool {
    // The second place is that of versions up to 2.13.
    folders::data(&install_dir()).join(MARKER_FILE).exists() || install_dir().join(MARKER_FILE).exists()
}

/// The elevated copy lives where only administrators can write. A task pointing at a
/// user-writable .exe would hand admin rights to any malware that replaces the file.
pub fn install_dir() -> PathBuf {
    let base = std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".to_string());
    PathBuf::from(base).join(TASK_NAME)
}

/// First half of the installation; must run elevated. The running instance is not touched yet,
/// so a failure here leaves the protection as it was.
pub fn prepare_admin_autostart(
    cfg: &GuardConfig,
    base_dir: &Path,
    for_user: Option<&str>,
) -> Result<()> {
    crate::setup::check_user(for_user)?;
    let sid = current_user_sid().context("Не удалось определить пользователя")?;

    let dir = install_dir();
    for folder in [&dir, &dir.join(folders::DATA), &dir.join(folders::LOGS)] {
        fs::create_dir_all(folder).with_context(|| format!("Нет доступа к {}", folder.display()))?;
    }
    crate::setup::close_to_others(&dir).context("Не удалось закрыть папку Vigil от других программ")?;
    let source = std::env::current_exe()?;
    if !is_same_file(&source, &dir.join("Vigil.exe")) {
        fs::copy(&source, dir.join("Vigil.new.exe")).context("Не удалось скопировать программу")?;
    }

    // Keep the settings of an existing installation.
    // Those of an earlier version stay
    // where they are for now: the running copy still uses them.
    let config_path = folders::settings(&dir);
    if !folders::is_in_use(&dir) {
        let mut installed = cfg.clone();
        installed.canary_dir = cfg.resolved_canary_dir(base_dir);
        installed.log_file = PathBuf::from(folders::LOG);
        installed.incidents_file = PathBuf::from(folders::JOURNAL);
        installed.save(&config_path)?;
        let journal = cfg.resolved_incidents_file(base_dir);
        if journal.exists() && !is_same_file(&journal, &dir.join(folders::JOURNAL)) {
            let _ = fs::copy(journal, dir.join(folders::JOURNAL));
        }
    }

    // Task Scheduler expects UTF-16 with a byte order mark.
    let xml_path = dir.join("task.xml");
    let bytes: Vec<u8> = std::iter::once(0xFEFF)
        .chain(task_xml(&sid, &dir).encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    fs::write(&xml_path, bytes)?;
    let created = run_schtasks(&["/create", "/tn", TASK_NAME, "/f", "/xml", &xml_path.to_string_lossy()]);
    let _ = fs::remove_file(&xml_path);
    created?;
    fs::write(folders::data(&dir).join(MARKER_FILE), "Vigil: Task Scheduler autostart is on\r\n")?;

    // One autostart entry is enough; the non-elevated one could win the race at logon.
    set_autostart(false, cfg.response_mode)
}

/// Second half, after the previous instance has exited: swap the .exe and start the task.
pub fn finish_admin_autostart() -> Result<()> {
    let dir = install_dir();
    let new_exe = dir.join("Vigil.new.exe");
    let swapped = if new_exe.exists() {
        // The previous process may keep its .exe locked for a moment after releasing the mutex.
        let mut result = fs::rename(&new_exe, dir.join("Vigil.exe"));
        for _ in 0..30 {
            if result.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            result = fs::rename(&new_exe, dir.join("Vigil.exe"));
        }
        result.context("Не удалось обновить программу")
    } else {
        Ok(())
    };
    let _ = crate::setup::close_to_others(&dir);
    // Start whatever is installed even if the update failed.
    run_admin_task()?;
    swapped
}

pub fn remove_admin_autostart() -> Result<()> {
    delete_task()?;
    for dir in [folders::data(&install_dir()), install_dir()] {
        let _ = fs::remove_file(dir.join(MARKER_FILE));
    }
    Ok(())
}

pub fn delete_task() -> Result<()> {
    run_schtasks(&["/delete", "/tn", TASK_NAME, "/f"])
}

/// Works without elevation: the task belongs to this user and already carries the rights.
pub fn run_admin_task() -> Result<()> {
    run_schtasks(&["/run", "/tn", TASK_NAME])
}

fn run_schtasks(args: &[&str]) -> Result<()> {
    let out = Command::new("schtasks.exe")
        .creation_flags(0x0800_0000)
        .args(args)
        .output()
        .context("Не удалось запустить schtasks.exe")?;
    if !out.status.success() {
        bail!("Планировщик заданий отклонил команду {} (код {:?})", args[0], out.status.code());
    }
    Ok(())
}

fn is_same_file(a: &Path, b: &Path) -> bool {
    matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y)
}

pub fn current_user_sid() -> Option<String> {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut buf = [0u64; 32]; // TOKEN_USER plus the longest SID, properly aligned
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            std::mem::size_of_val(&buf) as u32,
            &mut len,
        );
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut text: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return None;
        }
        let chars = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, chars));
        LocalFree(text as _);
        Some(sid)
    }
}

/// The security descriptor lets the user start the task but not change what it runs.
fn task_xml(sid: &str, dir: &Path) -> String {
    let dir = dir
        .to_string_lossy()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let description = crate::lang::t("Vigil: запуск защиты при входе в Windows");
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>{description}</Description><SecurityDescriptor>D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FRFX;;;{sid})</SecurityDescriptor></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{sid}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{dir}\Vigil.exe</Command><Arguments>--background --elevated-relaunch</Arguments><WorkingDirectory>{dir}</WorkingDirectory></Exec></Actions>
</Task>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_targets_the_current_user_and_the_protected_folder() {
        let sid = current_user_sid().unwrap();
        assert!(sid.starts_with("S-1-"), "{sid}");
        let xml = task_xml(&sid, Path::new(r"C:\Program Files\A & B"));
        assert!(xml.contains(&format!("<UserId>{sid}</UserId>")));
        assert!(xml.contains(r"<Command>C:\Program Files\A &amp; B\Vigil.exe</Command>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(!xml.contains("A & B"));
    }
}
