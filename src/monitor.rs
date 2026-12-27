use crate::canary::is_sensitive_protected_file;
use crate::config::GuardConfig;
use crate::responder::IncidentResponder;
use crate::state::wide_null;
use std::mem::zeroed;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, ERROR_SUCCESS, FALSE, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

// Native wevtapi.dll function signatures (zero child-process spawning, zero memory spikes!)
type EvtQueryFn =
    unsafe extern "system" fn(HANDLE, *const u16, *const u16, u32) -> HANDLE;
type EvtNextFn =
    unsafe extern "system" fn(HANDLE, u32, *mut HANDLE, u32, u32, *mut u32) -> i32;
type EvtRenderFn = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    u32,
    u32,
    *mut core::ffi::c_void,
    *mut u32,
    *mut u32,
) -> i32;
type EvtCloseFn = unsafe extern "system" fn(HANDLE) -> i32;

const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
const EVT_QUERY_FORWARD_DIRECTION: u32 = 0x100;
const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
const EVT_RENDER_EVENT_XML: u32 = 1;

struct NativeWevtApi {
    evt_query: EvtQueryFn,
    evt_next: EvtNextFn,
    evt_render: EvtRenderFn,
    evt_close: EvtCloseFn,
}

impl NativeWevtApi {
    fn load() -> Option<Self> {
        unsafe {
            let dll = LoadLibraryW(wide_null("wevtapi.dll").as_ptr());
            if dll.is_null() {
                return None;
            }
            let q = GetProcAddress(dll, b"EvtQuery\0".as_ptr())?;
            let n = GetProcAddress(dll, b"EvtNext\0".as_ptr())?;
            let r = GetProcAddress(dll, b"EvtRender\0".as_ptr())?;
            let c = GetProcAddress(dll, b"EvtClose\0".as_ptr())?;
            Some(Self {
                evt_query: std::mem::transmute(q),
                evt_next: std::mem::transmute(n),
                evt_render: std::mem::transmute(r),
                evt_close: std::mem::transmute(c),
            })
        }
    }
}

pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == FALSE {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = zeroed();
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != FALSE && elevation.TokenIsElevated != 0
    }
}

pub fn find_processes_locking_files(files: &[PathBuf]) -> Vec<u32> {
    if files.is_empty() {
        return Vec::new();
    }

    let wide_paths: Vec<Vec<u16>> = files
        .iter()
        .map(|p| wide_null(&p.to_string_lossy()))
        .collect();
    let ptrs: Vec<*const u16> = wide_paths.iter().map(|v| v.as_ptr()).collect();

    let mut pids = Vec::new();

    unsafe {
        let mut session_handle: u32 = 0;
        let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];

        if RmStartSession(&mut session_handle, 0, session_key.as_mut_ptr()) != ERROR_SUCCESS {
            return pids;
        }

        let reg_res = RmRegisterResources(
            session_handle,
            ptrs.len() as u32,
            ptrs.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        );

        if reg_res == ERROR_SUCCESS {
            let mut needed: u32 = 0;
            let mut count: u32 = 0;
            let mut reboot_reasons: u32 = 0;

            let mut list_res = RmGetList(
                session_handle,
                &mut needed,
                &mut count,
                std::ptr::null_mut(),
                &mut reboot_reasons,
            );

            if list_res == ERROR_MORE_DATA && needed > 0 {
                let mut info_buf: Vec<RM_PROCESS_INFO> = vec![zeroed(); (needed + 4) as usize];
                count = info_buf.len() as u32;
                list_res = RmGetList(
                    session_handle,
                    &mut needed,
                    &mut count,
                    info_buf.as_mut_ptr(),
                    &mut reboot_reasons,
                );

                if list_res == ERROR_SUCCESS {
                    for item in info_buf.iter().take(count as usize) {
                        pids.push(item.Process.dwProcessId);
                    }
                }
            }
        }

        RmEndSession(session_handle);
    }

    pids
}

pub fn poll_restart_manager(
    cfg: &GuardConfig,
    canary_files: &[PathBuf],
    protected_groups: &[(PathBuf, Vec<PathBuf>)],
    responder: &mut IncidentResponder,
) -> usize {
    let mut incidents = 0;

    let canary_lockers = find_processes_locking_files(canary_files);
    for pid in canary_lockers {
        let exact_file = canary_files
            .iter()
            .find(|single| find_processes_locking_files(std::slice::from_ref(single)).contains(&pid))
            .cloned()
            .unwrap_or_else(|| cfg.canary_dir.clone());

        if responder.evaluate_and_respond(cfg, pid, None, &exact_file, "RestartManager", false) {
            incidents += 1;
        }
    }

    for (rule_dir, files) in protected_groups {
        let lockers = find_processes_locking_files(files);
        for pid in lockers {
            if responder.evaluate_and_respond(cfg, pid, None, rule_dir, "ProtectedAppGuard", true) {
                incidents += 1;
            }
        }
    }

    incidents
}

/// Zero-allocation in-process Kernel NTFS Security Audit watcher using `wevtapi.dll`.
pub struct KernelAuditWatcher {
    enabled: bool,
    api: Option<NativeWevtApi>,
    last_record_id: u64,
    canary_prefix_lower: String,
    protected_prefixes_lower: Vec<String>,
    render_buf: Vec<u16>,
}

impl KernelAuditWatcher {
    pub fn initialize(cfg: &GuardConfig, canary_root: &Path) -> Self {
        if !cfg.use_kernel_audit_when_elevated || !is_process_elevated() {
            return Self {
                enabled: false,
                api: None,
                last_record_id: 0,
                canary_prefix_lower: String::new(),
                protected_prefixes_lower: Vec::new(),
                render_buf: Vec::new(),
            };
        }

        let Some(api) = NativeWevtApi::load() else {
            return Self {
                enabled: false,
                api: None,
                last_record_id: 0,
                canary_prefix_lower: String::new(),
                protected_prefixes_lower: Vec::new(),
                render_buf: Vec::new(),
            };
        };

        let mut dirs_to_audit = vec![canary_root.to_path_buf()];
        let mut protected_prefixes_lower = Vec::new();
        for rule in &cfg.protected_apps {
            if rule.enabled && rule.directory.exists() {
                dirs_to_audit.push(rule.directory.clone());
                protected_prefixes_lower.push(rule.directory.to_string_lossy().to_lowercase());
            }
        }

        let _ = Command::new("auditpol.exe")
            .creation_flags(0x0800_0000)
            .args([
                "/set",
                "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}",
                "/success:enable",
                "/failure:enable",
            ])
            .output();

        // Audit only FILE ReadData (ObjectInherit + InheritOnly on folders where appropriate -> ObjectInherit)
        for dir in &dirs_to_audit {
            let escaped = dir.to_string_lossy().replace('\'', "''");
            let ps_script = format!(
                "$p = '{escaped}'; \
                 $acl = Get-Acl -LiteralPath $p -Audit; \
                 $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0'); \
                 $rule = New-Object System.Security.AccessControl.FileSystemAuditRule($sid, 'ReadData', 'ContainerInherit,ObjectInherit', 'None', 'Success'); \
                 $acl.SetAuditRule($rule); \
                 Set-Acl -LiteralPath $p -AclObject $acl"
            );
            let _ = Command::new("powershell.exe")
                .creation_flags(0x0800_0000)
                .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
                .output();
        }

        let mut render_buf = vec![0u16; 8192];
        let last_record_id =
            unsafe { fetch_latest_record_id_native(&api, &mut render_buf) }.unwrap_or(0);

        Self {
            enabled: true,
            api: Some(api),
            last_record_id,
            canary_prefix_lower: canary_root.to_string_lossy().to_lowercase(),
            protected_prefixes_lower,
            render_buf,
        }
    }

    pub fn is_active(&self) -> bool {
        self.enabled
    }

    pub fn sync_watched_prefixes(&mut self, cfg: &GuardConfig, canary_root: &Path) {
        self.canary_prefix_lower = canary_root.to_string_lossy().to_lowercase();
        self.protected_prefixes_lower = cfg
            .protected_apps
            .iter()
            .filter(|r| r.enabled && r.directory.exists())
            .map(|r| r.directory.to_string_lossy().to_lowercase())
            .collect();
    }

    pub fn poll_security_events(
        &mut self,
        cfg: &GuardConfig,
        responder: &mut IncidentResponder,
    ) -> usize {
        if !self.enabled {
            return 0;
        }
        let Some(ref api) = self.api else {
            return 0;
        };

        let channel = wide_null("Security");
        let xpath = wide_null(&format!(
            "*[System[(EventID=4663) and (EventRecordID > {})]]",
            self.last_record_id
        ));

        let mut incidents = 0;

        unsafe {
            let hquery = (api.evt_query)(
                std::ptr::null_mut(),
                channel.as_ptr(),
                xpath.as_ptr(),
                EVT_QUERY_CHANNEL_PATH | EVT_QUERY_FORWARD_DIRECTION,
            );
            if hquery.is_null() {
                return 0;
            }

            let mut events = [std::ptr::null_mut(); 16];
            loop {
                let mut returned: u32 = 0;
                let ok = (api.evt_next)(
                    hquery,
                    events.len() as u32,
                    events.as_mut_ptr(),
                    0,
                    0,
                    &mut returned,
                );
                if ok == 0 || returned == 0 {
                    break;
                }

                for &hevt in events.iter().take(returned as usize) {
                    if hevt.is_null() {
                        continue;
                    }
                    if let Some(xml) = render_event_xml(api, hevt, &mut self.render_buf) {
                        if let Some(rec_id) =
                            extract_xml_tag(&xml, "EventRecordID").and_then(|s| s.parse::<u64>().ok())
                        {
                            if rec_id > self.last_record_id {
                                self.last_record_id = rec_id;
                            }
                        }

                        // Must include actual FILE_READ_DATA (0x1), ignoring metadata ReadAttributes (0x80)
                        let access_mask = extract_event_data(&xml, "AccessMask")
                            .and_then(|s| parse_hex_or_dec_u32(&s))
                            .unwrap_or(0);
                        if (access_mask & 0x1) == 0 {
                            (api.evt_close)(hevt);
                            continue;
                        }

                        if let Some(obj_name) = extract_event_data(&xml, "ObjectName") {
                            let obj_lower = obj_name.to_lowercase();
                            let obj_path = Path::new(&obj_name);

                            let is_canary_hit = !self.canary_prefix_lower.is_empty()
                                && obj_lower.starts_with(&self.canary_prefix_lower)
                                && obj_path.is_file();

                            let is_protected_hit = !is_canary_hit
                                && self
                                    .protected_prefixes_lower
                                    .iter()
                                    .any(|prefix| obj_lower.starts_with(prefix))
                                && is_sensitive_protected_file(obj_path);

                            if is_canary_hit || is_protected_hit {
                                let pid = extract_event_data(&xml, "ProcessId")
                                    .and_then(|s| parse_hex_or_dec_u32(&s))
                                    .unwrap_or(0);
                                let proc_name = extract_event_data(&xml, "ProcessName");

                                if responder.evaluate_and_respond(
                                    cfg,
                                    pid,
                                    proc_name.as_deref(),
                                    obj_path,
                                    "KernelAudit4663",
                                    is_protected_hit,
                                ) {
                                    incidents += 1;
                                }
                            }
                        }
                    }
                    (api.evt_close)(hevt);
                }
            }

            (api.evt_close)(hquery);
        }

        incidents
    }
}

unsafe fn fetch_latest_record_id_native(api: &NativeWevtApi, buf: &mut Vec<u16>) -> Option<u64> {
    let channel = wide_null("Security");
    let xpath = wide_null("*[System[(EventID=4663)]]");
    let hquery = (api.evt_query)(
        std::ptr::null_mut(),
        channel.as_ptr(),
        xpath.as_ptr(),
        EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
    );
    if hquery.is_null() {
        return None;
    }

    let mut hevt: HANDLE = std::ptr::null_mut();
    let mut returned: u32 = 0;
    let ok = (api.evt_next)(hquery, 1, &mut hevt, 0, 0, &mut returned);
    let mut res = None;
    if ok != 0 && returned == 1 && !hevt.is_null() {
        if let Some(xml) = render_event_xml(api, hevt, buf) {
            res = extract_xml_tag(&xml, "EventRecordID").and_then(|s| s.parse::<u64>().ok());
        }
        (api.evt_close)(hevt);
    }
    (api.evt_close)(hquery);
    res
}

unsafe fn render_event_xml(
    api: &NativeWevtApi,
    hevt: HANDLE,
    buf: &mut Vec<u16>,
) -> Option<String> {
    let mut used_bytes: u32 = 0;
    let mut prop_cnt: u32 = 0;
    let mut ok = (api.evt_render)(
        std::ptr::null_mut(),
        hevt,
        EVT_RENDER_EVENT_XML,
        (buf.len() * 2) as u32,
        buf.as_mut_ptr() as *mut _,
        &mut used_bytes,
        &mut prop_cnt,
    );

    if ok == 0 && used_bytes > (buf.len() * 2) as u32 && used_bytes < 262_144 {
        buf.resize((used_bytes as usize / 2) + 64, 0);
        ok = (api.evt_render)(
            std::ptr::null_mut(),
            hevt,
            EVT_RENDER_EVENT_XML,
            (buf.len() * 2) as u32,
            buf.as_mut_ptr() as *mut _,
            &mut used_bytes,
            &mut prop_cnt,
        );
    }

    if ok == 0 || used_bytes < 4 {
        return None;
    }

    let u16_len = (used_bytes as usize / 2).min(buf.len());
    let slice = &buf[..u16_len];
    let trimmed_len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(String::from_utf16_lossy(&slice[..trimmed_len]))
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim())
}

fn extract_event_data(xml: &str, name: &str) -> Option<String> {
    for marker in [
        format!("<Data Name='{name}'>"),
        format!("<Data Name=\"{name}\">"),
    ] {
        if let Some(idx) = xml.find(&marker) {
            let start = idx + marker.len();
            if let Some(end_rel) = xml[start..].find("</Data>") {
                return Some(xml[start..start + end_rel].trim().to_string());
            }
        }
    }
    None
}

fn parse_hex_or_dec_u32(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}
