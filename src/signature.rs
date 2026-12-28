//! Who signed a program, and whether the file is still what was signed.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{
    GetLastError, TRUST_E_BAD_DIGEST, TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN,
    TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use windows_sys::Win32::Security::Cryptography::{
    szOID_ORGANIZATION_NAME, CertGetNameStringW, CERT_CONTEXT, CERT_NAME_ATTR_TYPE,
    CERT_NAME_SIMPLE_DISPLAY_TYPE,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ};
use windows_sys::Win32::System::Ioctl::FSCTL_READ_FILE_USN_DATA;
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::state::wide_null;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signature {
    /// Intact and trusted by Windows; the name of the company.
    Valid(String),
    /// No signature, or one that Windows does not trust.
    Unsigned,
    /// The file was changed after it had been signed.
    Broken,
    /// The file is gone or cannot be read.
    Unknown,
}

/// What a file looked like when it was checked. The change number is assigned by NTFS and, unlike
/// the dates, cannot be set by a program.
#[derive(PartialEq, Eq)]
struct Stamp {
    size: u64,
    modified: u64,
    created: u64,
    change: i64,
}

static CHECKED: Mutex<Option<HashMap<String, (Stamp, Signature)>>> = Mutex::new(None);

/// Checking reads the whole file, so the result is kept until the file changes.
pub fn check(path: &str) -> Signature {
    // While we have it open nobody can write to it.
    let Ok(file) = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .open(Path::new(path))
    else {
        return Signature::Unknown;
    };
    let Ok(meta) = file.metadata() else {
        return Signature::Unknown;
    };
    let stamp = Stamp {
        size: meta.file_size(),
        modified: meta.last_write_time(),
        created: meta.creation_time(),
        change: change_number(&file),
    };
    let key = path.to_lowercase();
    if let Some((known, result)) =
        CHECKED.lock().unwrap().get_or_insert_with(HashMap::new).get(&key)
    {
        if *known == stamp {
            return result.clone();
        }
    }
    let result = match verify(&file, path, WTD_CACHE_ONLY_URL_RETRIEVAL) {
        // Perhaps Windows only has to fetch the certificate of the issuer first.
        Err(false) => verify(&file, path, 0).unwrap_or(Signature::Unsigned),
        Err(true) => Signature::Unsigned,
        Ok(result) => result,
    };
    CHECKED.lock().unwrap().get_or_insert_with(HashMap::new).insert(key, (stamp, result.clone()));
    result
}

fn change_number(file: &File) -> i64 {
    let mut record = [0u64; 128];
    let mut len = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_READ_FILE_USN_DATA,
            std::ptr::null(),
            0,
            record.as_mut_ptr() as *mut _,
            std::mem::size_of_val(&record) as u32,
            &mut len,
            std::ptr::null_mut(),
        )
    };
    // Record version 2: length and version, file, folder, change number.
    if ok != 0 && len >= 32 && (record[0] >> 32) as u16 == 2 {
        record[3] as i64
    } else {
        0
    }
}

/// `Err(true)`: there is no signature. `Err(false)`: there is one, but it is not trusted.
fn verify(file: &File, path: &str, flags: u32) -> Result<Signature, bool> {
    let wide = wide_null(path);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        hFile: file.as_raw_handle(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    unsafe {
        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut info;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = flags;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut _ as *mut _);
        let reason = GetLastError() as i32;

        let result = match status {
            0 => match publisher(&data) {
                Some(name) => Ok(Signature::Valid(name)),
                None => Err(false),
            },
            TRUST_E_BAD_DIGEST => Ok(Signature::Broken),
            TRUST_E_NOSIGNATURE => match reason {
                0 | TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
                    Err(true)
                }
                _ => Ok(Signature::Broken),
            },
            TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => Err(true),
            _ => Err(false),
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(std::ptr::null_mut(), &mut action, &mut data as *mut _ as *mut _);
        result
    }
}

unsafe fn publisher(data: &WINTRUST_DATA) -> Option<String> {
    let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
    if provider.is_null() {
        return None;
    }
    let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
    if signer.is_null() || (*signer).csCertChain == 0 || (*signer).pasCertChain.is_null() {
        return None;
    }
    let cert = (*(*signer).pasCertChain).pCert;
    name(cert, CERT_NAME_ATTR_TYPE, szOID_ORGANIZATION_NAME as *const _)
        .or_else(|| name(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, std::ptr::null()))
}

unsafe fn name(cert: *const CERT_CONTEXT, kind: u32, detail: *const core::ffi::c_void) -> Option<String> {
    let mut buf = [0u16; 256];
    let len = CertGetNameStringW(cert, kind, 0, detail, buf.as_mut_ptr(), buf.len() as u32) as usize;
    // The length includes the closing zero.
    (len > 1).then(|| String::from_utf16_lossy(&buf[..len - 1]))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A program signed by Microsoft (inside the file itself) that every Windows has.
    pub fn signed_program() -> Vec<u8> {
        [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Windows Defender\MsMpEng.exe",
        ]
        .into_iter()
        .find(|path| matches!(check(path), Signature::Valid(_)))
        .map(|path| std::fs::read(path).unwrap())
        .expect("no signed program found")
    }

    #[test]
    fn signatures_are_told_apart() {
        let path = std::env::temp_dir().join(format!("vigil-signed-{}.exe", std::process::id()));
        let text = path.to_string_lossy().to_string();
        let mut bytes = signed_program();
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(check(&text), Signature::Valid("Microsoft Corporation".into()));

        // One changed byte, same size, same dates: the earlier answer must not be reused.
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        File::options().write(true).open(&path).unwrap().set_modified(modified).unwrap();
        assert_eq!(check(&text), Signature::Broken);

        std::fs::remove_file(&path).unwrap();
        assert_eq!(check(&text), Signature::Unknown);
        assert_eq!(check(&std::env::current_exe().unwrap().to_string_lossy()), Signature::Unsigned);
    }
}
