use crate::config::ResponseMode;
use anyhow::{bail, Context, Result};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_SZ,
};

const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0";
const VALUE_NAME: &str = "FalconGuard\0";
const LEGACY_VALUE_NAME: &str = "CanaryGuard\0";

pub fn is_autostart_enabled() -> bool {
    unsafe {
        let subkey: Vec<u16> = RUN_SUBKEY.encode_utf16().collect();
        let val_name: Vec<u16> = VALUE_NAME.encode_utf16().collect();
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
        let legacy_name: Vec<u16> = LEGACY_VALUE_NAME.encode_utf16().collect();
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

        // Remove legacy CanaryGuard autostart key if present
        let _ = RegDeleteValueW(hkey, legacy_name.as_ptr());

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
