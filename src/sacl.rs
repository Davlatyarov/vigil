//! The audit part (SACL) of a file's or folder's security settings. Needs admin rights, except
//! for the text handling. Also who may open them at all (DACL). Works on the text form (SDDL), e.g. `S:AI(AU;OICISA;CC;;;WD)`.

use crate::state::wide_null;
use std::io;
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetSecurityDescriptorDacl, GetSecurityDescriptorSacl, InitializeAcl, LookupPrivilegeValueW, ACL,
    ACL_REVISION, DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, PROTECTED_DACL_SECURITY_INFORMATION, SACL_SECURITY_INFORMATION, SE_PRIVILEGE_ENABLED,
    SE_SECURITY_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
    UNPROTECTED_DACL_SECURITY_INFORMATION, UNPROTECTED_SACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Log every successful read by anyone, here and in everything below.
const OUR_RULE: &str = "AU;OICISA;CC;;;WD";
/// The same for a single file.
const OUR_FILE_RULE: &str = "AU;SA;CC;;;WD";
const SDDL_REVISION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Added {
    New,
    AlreadyThere,
}

/// `path` is a folder or a single file.
pub fn add_rule(path: &Path) -> io::Result<Added> {
    let our_rule = if path.is_dir() { OUR_RULE } else { OUR_FILE_RULE };
    let mut rules = explicit_rules(&read(path)?);
    if rules.iter().any(|rule| rule == our_rule) {
        return Ok(Added::AlreadyThere);
    }
    rules.push(our_rule.to_string());
    write(path, &rules, false)?;
    Ok(Added::New)
}

pub fn remove_rule(path: &Path) -> io::Result<()> {
    let mut rules = explicit_rules(&read(path)?);
    let before = rules.len();
    rules.retain(|rule| rule != OUR_RULE && rule != OUR_FILE_RULE);
    if rules.len() < before {
        write(path, &rules, false)?;
    }
    Ok(())
}

/// Files that existed before the rule may be cut off from what their folder says. Reconnects
/// `path` to its folder if needed; returns whether reads of it are logged now.
pub fn ensure_covered(path: &Path) -> io::Result<bool> {
    let sddl = read(path)?;
    if logs_reads(&sddl) {
        return Ok(true);
    }
    if !explicit_rules(&sddl).is_empty() {
        // Somebody configured auditing of this very file: leave it alone.
        return Ok(false);
    }
    write(path, &[], true)?;
    Ok(logs_reads(&read(path)?))
}

/// The text between each pair of brackets.
fn all_rules(sddl: &str) -> impl Iterator<Item = &str> {
    sddl.split('(').skip(1).filter_map(|part| part.split(')').next())
}

fn has_code(codes: &str, code: &str) -> bool {
    codes.as_bytes().chunks(2).any(|pair| pair == code.as_bytes())
}

/// Rules set on the object itself, without those that come from the folder above.
fn explicit_rules(sddl: &str) -> Vec<String> {
    all_rules(sddl)
        .filter(|rule| !has_code(rule.split(';').nth(1).unwrap_or(""), "ID"))
        .map(str::to_string)
        .collect()
}

fn logs_reads(sddl: &str) -> bool {
    all_rules(sddl).any(|rule| {
        let fields: Vec<&str> = rule.split(';').collect();
        let [kind, flags, rights, _, _, who, ..] = fields[..] else {
            return false;
        };
        let reads = match rights.strip_prefix("0x") {
            Some(hex) => u32::from_str_radix(hex, 16).is_ok_and(|mask| mask & 1 != 0),
            None => ["CC", "FA", "FR", "GA", "GR"].iter().any(|code| has_code(rights, code)),
        };
        kind == "AU" && who == "WD" && reads && has_code(flags, "SA") && !has_code(flags, "IO")
    })
}

fn check(error: u32) -> io::Result<()> {
    if error == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error as i32))
    }
}

/// Administrators have this privilege, but it is off until asked for.
pub fn enable_privilege() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) == 0 {
            return false;
        }
        let mut wanted = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: std::mem::zeroed(),
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let ok = LookupPrivilegeValueW(std::ptr::null(), SE_SECURITY_NAME, &mut wanted.Privileges[0].Luid) != 0
            && AdjustTokenPrivileges(token, 0, &wanted, 0, std::ptr::null_mut(), std::ptr::null_mut()) != 0
            // The call also succeeds when the account does not have the privilege.
            && io::Error::last_os_error().raw_os_error() == Some(0);
        CloseHandle(token);
        ok
    }
}

pub fn read(path: &Path) -> io::Result<String> {
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        check(GetNamedSecurityInfoW(
            wide_null(&path.to_string_lossy()).as_ptr(),
            SE_FILE_OBJECT,
            SACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        ))?;
        let mut text: *mut u16 = std::ptr::null_mut();
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION,
            SACL_SECURITY_INFORMATION,
            &mut text,
            std::ptr::null_mut(),
        );
        let error = io::Error::last_os_error();
        LocalFree(descriptor);
        if ok == 0 {
            return Err(error);
        }
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text as *mut _);
        Ok(result)
    }
}

/// Says who may open `path`, as text such as `D:(A;;FA;;;BA)`. With `alone`, what the folder above
/// says counts no more. Everything below follows.
pub fn set_access(path: &Path, sddl: &str, alone: bool) -> io::Result<()> {
    let kind = if alone { PROTECTED_DACL_SECURITY_INFORMATION } else { UNPROTECTED_DACL_SECURITY_INFORMATION };
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_null(sddl).as_ptr(),
            SDDL_REVISION,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let (mut present, mut defaulted) = (0, 0);
        let mut acl: *mut ACL = std::ptr::null_mut();
        let ok = GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted) != 0;
        // A missing list would let everybody in.
        let result = if !ok || present == 0 || acl.is_null() {
            Err(io::ErrorKind::InvalidInput.into())
        } else {
            check(SetNamedSecurityInfoW(
                wide_null(&path.to_string_lossy()).as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | kind,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl,
                std::ptr::null(),
            ))
        };
        LocalFree(descriptor);
        result
    }
}

/// Replaces the object's own rules. Windows adds the inherited ones and updates what lies below.
fn write(path: &Path, rules: &[String], reconnect: bool) -> io::Result<()> {
    let mut what = SACL_SECURITY_INFORMATION;
    if reconnect {
        what |= UNPROTECTED_SACL_SECURITY_INFORMATION;
    }
    let name = wide_null(&path.to_string_lossy());
    let set = |acl: *const ACL| unsafe {
        check(SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            what,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
            acl,
        ))
    };
    unsafe {
        if rules.is_empty() {
            // An empty list, not a missing one: with the latter nothing would be inherited.
            let mut empty = [0u32; 2];
            let acl = empty.as_mut_ptr() as *mut ACL;
            if InitializeAcl(acl, std::mem::size_of_val(&empty) as u32, ACL_REVISION) == 0 {
                return Err(io::Error::last_os_error());
            }
            return set(acl);
        }
        let sddl: String =
            std::iter::once("S:".to_string()).chain(rules.iter().map(|r| format!("({r})"))).collect();
        let mut descriptor = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_null(&sddl).as_ptr(),
            SDDL_REVISION,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let (mut present, mut defaulted) = (0, 0);
        let mut acl: *mut ACL = std::ptr::null_mut();
        let result = if GetSecurityDescriptorSacl(descriptor, &mut present, &mut acl, &mut defaulted) == 0 {
            Err(io::Error::last_os_error())
        } else {
            set(acl)
        };
        LocalFree(descriptor);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_rules_are_read_correctly() {
        assert!(logs_reads("S:PAI(AU;OICISA;CC;;;WD)"));
        assert!(logs_reads("S:AI(AU;IDSA;CC;;;WD)"));
        assert!(logs_reads("S:(AU;SAFA;0x1200a9;;;WD)"));
        // Failures only, other people, writes, only what lies below, nothing.
        assert!(!logs_reads("S:(AU;FA;FA;;;WD)"));
        assert!(!logs_reads("S:(AU;SA;FA;;;SY)"));
        assert!(!logs_reads("S:(AU;SA;DC;;;WD)"));
        assert!(!logs_reads("S:(AU;OICIIOSA;CC;;;WD)"));
        assert!(!logs_reads(""));
        assert_eq!(
            explicit_rules("S:AI(AU;OICISA;DC;;;SY)(AU;OICIIDSA;CC;;;WD)"),
            ["AU;OICISA;DC;;;SY"]
        );
    }
}
