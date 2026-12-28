use crate::audit::{cover_files, cover_folders, cover_single_files, AuditSwitch};
use crate::canary::{
    clean_win_path, is_browser_secret, is_extension_data, is_sensitive_protected_file, WatchedTargets,
};
use crate::config::GuardConfig;
use crate::responder::IncidentResponder;
use crate::sacl::enable_privilege;
use crate::state::wide_null;
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::mem::zeroed;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_MORE_DATA, ERROR_SUCCESS, FALSE, HANDLE, TRUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcessToken, ResetEvent, WaitForSingleObject,
};

// Native wevtapi.dll function signatures (zero child-process spawning, zero memory spikes!)
type EvtSubscribeFn = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    *const u16,
    *const u16,
    HANDLE,
    *const core::ffi::c_void,
    *const core::ffi::c_void,
    u32,
) -> HANDLE;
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

const EVT_SUBSCRIBE_TO_FUTURE_EVENTS: u32 = 1;
const EVT_RENDER_EVENT_XML: u32 = 1;

struct NativeWevtApi {
    evt_subscribe: EvtSubscribeFn,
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
            let q = GetProcAddress(dll, b"EvtSubscribe\0".as_ptr())?;
            let n = GetProcAddress(dll, b"EvtNext\0".as_ptr())?;
            let r = GetProcAddress(dll, b"EvtRender\0".as_ptr())?;
            let c = GetProcAddress(dll, b"EvtClose\0".as_ptr())?;
            Some(Self {
                evt_subscribe: std::mem::transmute(q),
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

/// PIDs that have any of `files` open. One call costs about 18 ms of CPU however many files are
/// passed, so pass them all at once. With files of a running browser it takes half a second.
pub fn find_file_users(files: &[PathBuf]) -> Vec<u32> {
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

/// Looks for foreign processes among those holding watched files open.
///
/// One query over all files answers "is anyone there at all?", which is normally "no". Which file
/// it is gets resolved only for a process that is not known to be harmless. Programs allowed in
/// some protected folder (Telegram in its own) are checked for touching another one only when
/// `check_apps` is set, because they may hold their files open all the time.
pub fn poll_open_files(
    cfg: &GuardConfig,
    canary_files: &[PathBuf],
    protected_groups: &[(PathBuf, Vec<PathBuf>)],
    responder: &mut IncidentResponder,
    check_apps: bool,
) -> usize {
    let all_files: Vec<PathBuf> = canary_files
        .iter()
        .chain(protected_groups.iter().flat_map(|(_, files)| files))
        .cloned()
        .collect();
    let pids = find_file_users(&all_files);
    if !pids
        .iter()
        .any(|&pid| responder.needs_attribution(cfg, pid, check_apps))
    {
        return 0;
    }

    let mut incidents = 0;
    // Mostly it is a running browser or messenger with its own files; then nobody is here.
    let decoys_in_use = !find_file_users(canary_files).is_empty();
    for file in canary_files.iter().filter(|_| decoys_in_use) {
        for pid in find_file_users(std::slice::from_ref(file)) {
            if responder.evaluate_and_respond(cfg, pid, None, file, "RestartManager", false) {
                incidents += 1;
            }
        }
    }
    for (rule_dir, files) in protected_groups {
        for pid in find_file_users(files) {
            if responder.evaluate_and_respond(cfg, pid, None, rule_dir, "ProtectedAppGuard", true) {
                incidents += 1;
            }
        }
    }
    incidents
}

/// Looks who has the files of browsers open. That is slow while a browser runs, so it is done only
/// where the audit log does not report reads, and takes up a twentieth of the time at most.
#[derive(Default)]
pub struct BrowserPoll {
    next: Option<Instant>,
    #[cfg(test)]
    runs: u32,
}

impl BrowserPoll {
    pub fn run_if_due(
        &mut self,
        cfg: &GuardConfig,
        targets: &WatchedTargets,
        responder: &mut IncidentResponder,
        covered_by_audit: bool,
    ) -> usize {
        if covered_by_audit
            || targets.browser_groups.is_empty()
            || self.next.is_some_and(|at| Instant::now() < at)
        {
            return 0;
        }
        #[cfg(test)]
        {
            self.runs += 1;
        }
        let start = Instant::now();
        // Folders cannot be asked about; extension data is guarded by the audit log alone.
        let groups: Vec<(PathBuf, Vec<PathBuf>)> = targets
            .browser_groups
            .iter()
            .map(|(dir, items)| (dir.clone(), items.iter().filter(|item| !item.is_dir()).cloned().collect()))
            .collect();
        let incidents = poll_open_files(cfg, &[], &groups, responder, true);
        self.next = Some(Instant::now() + (start.elapsed() * 19).max(Duration::from_secs(1)));
        incidents
    }
}

/// Pull subscription: Windows signals an event when something arrives, so an idle check costs
/// one wait call instead of a scan of the Security log.
struct EventSubscription {
    handle: HANDLE,
    signal: HANDLE,
}

impl EventSubscription {
    fn open(api: &NativeWevtApi, channel: &str, xpath: &str) -> Option<Self> {
        unsafe {
            // Manual reset, initially signalled.
            let signal = CreateEventW(std::ptr::null(), TRUE, TRUE, std::ptr::null());
            if signal.is_null() {
                return None;
            }
            let handle = (api.evt_subscribe)(
                std::ptr::null_mut(),
                signal,
                wide_null(channel).as_ptr(),
                wide_null(xpath).as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                EVT_SUBSCRIBE_TO_FUTURE_EVENTS,
            );
            if handle.is_null() {
                CloseHandle(signal);
                return None;
            }
            Some(Self { handle, signal })
        }
    }

    /// XML of all events that arrived since the last call.
    fn drain(&self, api: &NativeWevtApi, buf: &mut Vec<u16>) -> Vec<String> {
        let mut out = Vec::new();
        unsafe {
            if WaitForSingleObject(self.signal, 0) != WAIT_OBJECT_0 {
                return out;
            }
            // Reset before reading: an event arriving meanwhile signals again.
            ResetEvent(self.signal);
            let mut events: [HANDLE; 16] = [std::ptr::null_mut(); 16];
            loop {
                let mut returned: u32 = 0;
                let ok = (api.evt_next)(
                    self.handle,
                    events.len() as u32,
                    events.as_mut_ptr(),
                    0,
                    0,
                    &mut returned,
                );
                if ok == 0 || returned == 0 {
                    break;
                }
                for &event in events.iter().take(returned as usize) {
                    out.extend(render_event_xml(api, event, buf));
                    (api.evt_close)(event);
                }
            }
        }
        out
    }
}

/// A folder with the audit rule. That the rule is set does not prove that events arrive, so Vigil
/// regularly reads a file there itself and waits for Windows to report it.
struct AuditedDir {
    dir: PathBuf,
    rule_ok: bool,
    /// Lower case path of the file read last.
    probe: String,
    probed_at: Option<Instant>,
    confirmed_at: Option<Instant>,
    /// Browsers: the rule is set on these files and extension folders only, not on the whole folder, where the browser's own
    /// work would fill the log.
    only_files: Option<Vec<PathBuf>>,
    /// When all the files in the extension folders were last looked at, and whether they are covered.
    folders_checked: Option<(Instant, bool)>,
}

impl AuditedDir {
    const RETRY: Duration = Duration::from_secs(30);
    const REPEAT: Duration = Duration::from_secs(600);
    const ANSWER_TIME: Duration = Duration::from_secs(10);

    fn is_confirmed(&self) -> bool {
        match (self.confirmed_at, self.probed_at) {
            (Some(confirmed), Some(probed)) => {
                confirmed >= probed || probed.elapsed() < Self::ANSWER_TIME
            }
            _ => false,
        }
    }

    fn probe_if_due(&mut self, targets: &WatchedTargets) {
        // A replaced file loses its own rule, so those are looked at more often.
        let interval =
            if self.is_confirmed() && self.only_files.is_none() { Self::REPEAT } else { Self::RETRY };
        if self.probed_at.is_some_and(|at| at.elapsed() < interval) {
            return;
        }
        self.probed_at = Some(Instant::now());
        let dir = clean_win_path(&self.dir);
        let files: Vec<PathBuf> = targets
            .canary_files
            .iter()
            .chain(targets.protected_groups.iter().chain(&targets.browser_groups).flat_map(|(_, files)| files))
            .filter(|file| file.starts_with(&dir))
            .cloned()
            .collect();
        self.rule_ok = match &self.only_files {
            Some(items) => {
                let (dirs, files): (Vec<PathBuf>, Vec<PathBuf>) =
                    items.iter().cloned().partition(|item| item.is_dir());
                // New files take the rule over from their folder by themselves.
                let fresh = matches!(self.folders_checked, Some((at, true)) if at.elapsed() < Self::REPEAT);
                let folders_ok = fresh || cover_folders(&dirs);
                if !fresh {
                    self.folders_checked = Some((Instant::now(), folders_ok));
                }
                cover_single_files(&files) && folders_ok
            }
            None => cover_files(&dir, &files),
        };
        self.probe.clear();
        for file in &files {
            let read = File::open(file).and_then(|mut f| f.read(&mut [0u8; 1]));
            if read.is_ok_and(|n| n > 0) {
                self.probe = file.to_string_lossy().to_lowercase();
                break;
            }
        }
    }
}

/// Zero-allocation in-process Kernel NTFS Security Audit watcher using `wevtapi.dll`.
pub struct KernelAuditWatcher {
    enabled: bool,
    api: Option<NativeWevtApi>,
    subscription: Option<EventSubscription>,
    switch: AuditSwitch,
    audited: Vec<AuditedDir>,
    canary_files_lower: HashSet<String>,
    /// Guarded folders, and whether they belong to a browser.
    protected_prefixes_lower: Vec<(String, bool)>,
    render_buf: Vec<u16>,
}

impl KernelAuditWatcher {
    /// Without admin rights, or with the option off, the watcher stays inactive. Leftovers of an
    /// earlier run are put back in the latter case.
    pub fn initialize(cfg: &GuardConfig, targets: &WatchedTargets, base_dir: &Path) -> Self {
        let mut watcher = Self {
            enabled: false,
            api: None,
            subscription: None,
            switch: AuditSwitch::open(base_dir),
            audited: Vec::new(),
            canary_files_lower: HashSet::new(),
            protected_prefixes_lower: Vec::new(),
            render_buf: Vec::new(),
        };
        if !is_process_elevated() || !enable_privilege() {
            return watcher;
        }
        if !cfg.use_kernel_audit_when_elevated {
            watcher.switch.restore();
            return watcher;
        }
        let Some(api) = NativeWevtApi::load() else {
            return watcher;
        };
        let audit_on = watcher.switch.enable_policy();
        watcher.subscription = EventSubscription::open(&api, "Security", "*[System[(EventID=4663)]]");
        watcher.enabled = audit_on && watcher.subscription.is_some();
        watcher.api = Some(api);
        watcher.render_buf = vec![0u16; 8192];
        watcher.sync_watched_prefixes(cfg, targets);
        watcher
    }

    /// Stops watching and returns the audit settings of Windows to what they were.
    pub fn shut_down(&mut self) {
        self.enabled = false;
        if let (Some(api), Some(sub)) = (&self.api, self.subscription.take()) {
            unsafe {
                (api.evt_close)(sub.handle);
                CloseHandle(sub.signal);
            }
        }
        if is_process_elevated() {
            self.switch.restore();
        }
    }

    pub fn is_active(&self) -> bool {
        self.enabled
    }

    /// `true` if every watched folder outside browsers is proven to report reads through the audit
    /// log, so that polling is only a backstop.
    pub fn covers_everything(&self) -> bool {
        self.covers(false)
    }

    /// The same for the files of browsers.
    pub fn covers_browsers(&self) -> bool {
        self.covers(true)
    }

    fn covers(&self, browsers: bool) -> bool {
        self.enabled
            && self
                .audited
                .iter()
                .filter(|a| a.only_files.is_some() == browsers)
                .all(|a| a.rule_ok && a.is_confirmed())
    }

    pub fn sync_watched_prefixes(&mut self, cfg: &GuardConfig, targets: &WatchedTargets) {
        // The files themselves, not all of the folder: other files there may belong to the user.
        self.canary_files_lower =
            targets.canary_files.iter().map(|file| file.to_string_lossy().to_lowercase()).collect();
        self.protected_prefixes_lower = cfg
            .protected_apps
            .iter()
            .filter(|r| r.enabled && r.directory.exists())
            .map(|r| {
                let dir = r.directory.to_string_lossy().trim_end_matches('\\').to_lowercase();
                (format!("{dir}\\"), r.is_browser())
            })
            .collect();

        if !self.enabled {
            return;
        }
        // Folders switched on later need the audit rule too.
        let wanted: Vec<PathBuf> = targets
            .canary_dirs
            .iter()
            .cloned()
            .chain(cfg.protected_apps.iter().filter(|r| r.enabled).map(|r| r.directory.clone()))
            .filter(|dir| dir.exists())
            .collect();
        let (kept, gone): (Vec<_>, Vec<_>) =
            self.audited.drain(..).partition(|a| wanted.contains(&a.dir));
        self.audited = kept;
        if !gone.is_empty() {
            let gone: Vec<PathBuf> =
                gone.into_iter().flat_map(|a| a.only_files.unwrap_or_else(|| vec![a.dir])).collect();
            self.switch.remove_rules(&gone);
        }
        let new: Vec<PathBuf> = wanted
            .into_iter()
            .filter(|dir| !self.audited.iter().any(|a| a.dir == *dir))
            .collect();
        if !new.is_empty() {
            let is_browser =
                |dir: &PathBuf| cfg.protected_apps.iter().any(|r| r.is_browser() && r.directory == *dir);
            let whole: Vec<PathBuf> = new.iter().filter(|dir| !is_browser(dir)).cloned().collect();
            self.switch.add_rules(&whole);
            self.audited.extend(new.into_iter().map(|dir| AuditedDir {
                only_files: is_browser(&dir).then(Vec::new),
                dir,
                rule_ok: false,
                probe: String::new(),
                probed_at: None,
                folders_checked: None,
                confirmed_at: None,
            }));
        }
        for audited in &mut self.audited {
            if let Some(files) = &mut audited.only_files {
                let dir = clean_win_path(&audited.dir);
                let now = targets.browser_groups.iter().find(|(group, _)| *group == dir);
                let now = now.map(|(_, files)| files.as_slice()).unwrap_or_default();
                if files.as_slice() != now {
                    let (added, gone): (Vec<PathBuf>, Vec<PathBuf>) = (
                        now.iter().filter(|f| !files.contains(f)).cloned().collect(),
                        files.iter().filter(|f| !now.contains(f)).cloned().collect(),
                    );
                    self.switch.add_rules(&added);
                    self.switch.remove_rules(&gone);
                    *files = now.to_vec();
                    audited.probed_at = None;
                    audited.folders_checked = None;
                }
            }
            audited.probe_if_due(targets);
        }
    }

    pub fn poll_security_events(
        &mut self,
        cfg: &GuardConfig,
        responder: &mut IncidentResponder,
    ) -> usize {
        if !self.enabled {
            return 0;
        }
        let (Some(api), Some(subscription)) = (&self.api, &self.subscription) else {
            return 0;
        };

        let mut incidents = 0;
        for xml in subscription.drain(api, &mut self.render_buf) {
            // Must include actual FILE_READ_DATA (0x1), ignoring metadata ReadAttributes (0x80)
            let access_mask = extract_event_data(&xml, "AccessMask")
                .and_then(|s| parse_hex_or_dec_u32(&s))
                .unwrap_or(0);
            if (access_mask & 0x1) == 0 {
                continue;
            }
            let Some(obj_name) = extract_event_data(&xml, "ObjectName") else {
                continue;
            };
            let obj_lower = obj_name.to_lowercase();
            let obj_path = Path::new(&obj_name);
            let pid = extract_event_data(&xml, "ProcessId")
                .and_then(|s| parse_hex_or_dec_u32(&s))
                .unwrap_or(0);
            if pid == std::process::id() {
                for audited in self.audited.iter_mut().filter(|a| a.probe == obj_lower) {
                    audited.confirmed_at = Some(Instant::now());
                }
                continue;
            }

            let is_canary_hit = self.canary_files_lower.contains(&obj_lower);

            let is_protected_hit = !is_canary_hit
                && self
                    .protected_prefixes_lower
                    .iter()
                    .find(|(prefix, _)| obj_lower.starts_with(prefix))
                    .is_some_and(|(_, browser)| {
                        if *browser { is_browser_secret(obj_path) || is_extension_data(obj_path) } else { is_sensitive_protected_file(obj_path) }
                    });

            if is_canary_hit || is_protected_hit {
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

        incidents
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    #[test]
    fn finds_another_process_holding_a_file() {
        let me = std::process::id();
        let path = std::env::temp_dir().join(format!("vigil-watch-{me}.txt"));
        std::fs::write(&path, b"test").unwrap();
        let files = [path.clone()];
        let groups = [(std::env::temp_dir(), files.to_vec())];
        let mut child = Command::new("powershell.exe")
            .creation_flags(0x0800_0000)
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg(format!(
                "$s=[IO.File]::Open('{}','Open','Read','ReadWrite'); Start-Sleep 30",
                path.display()
            ))
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while find_file_users(&files).is_empty() && start.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(50));
        }
        let pids = find_file_users(&files);

        let mut cfg = GuardConfig::bare_for_tests();
        cfg.response_mode = crate::config::ResponseMode::Alert;
        cfg.log_file = std::env::temp_dir().join(format!("vigil-watch-{me}.log"));
        let rule = |dir: PathBuf| crate::config::ProtectedAppRule {
            name: "test".into(),
            category: "test".into(),
            enabled: true,
            is_custom: true,
            directory: dir,
            allowed_executables: vec![r"c:\windows\system32\windowspowershell\v1.0\powershell.exe".into()],
        };
        // Allowed in this very folder: never an incident.
        let mut own = cfg.clone();
        own.protected_apps = vec![rule(std::env::temp_dir())];
        let mut r = IncidentResponder::new(None);
        let own_hits = poll_open_files(&own, &[], &groups, &mut r, true);
        // Allowed only in some other folder: found by the full check, skipped by the quick one.
        let mut other = cfg.clone();
        other.protected_apps = vec![rule(PathBuf::from("C:\\elsewhere"))];
        let quick = poll_open_files(&other, &[], &groups, &mut r, false);
        let full = poll_open_files(&other, &[], &groups, &mut r, true);
        // Unknown program: found at once, reported once.
        let mut r = IncidentResponder::new(None);
        let first = poll_open_files(&cfg, &[], &groups, &mut r, false);
        let again = poll_open_files(&cfg, &[], &groups, &mut r, true);

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&cfg.log_file);
        assert_eq!(pids, vec![child.id()]);
        assert_eq!((own_hits, quick, full, first, again), (0, 0, 1, 1, 0));
    }

    /// Reading the Security log needs admin rights, so this checks the same mechanism on the
    /// Application log. Ignored by default because it writes one entry there.
    #[test]
    #[ignore]
    fn subscription_delivers_only_new_events() {
        let api = NativeWevtApi::load().unwrap();
        let sub = EventSubscription::open(&api, "Application", "*[System[(EventID=4663)]]").unwrap();
        let mut buf = vec![0u16; 16];
        assert!(sub.drain(&api, &mut buf).is_empty());
        let ok = Command::new("powershell.exe")
            .creation_flags(0x0800_0000)
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg("[Diagnostics.EventLog]::WriteEntry('Application','Vigil test','Information',4663)")
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let start = Instant::now();
        let mut got = Vec::new();
        while got.is_empty() && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(50));
            got = sub.drain(&api, &mut buf);
        }
        assert_eq!(got.len(), 1);
        assert!(got[0].contains("Vigil test"));
        assert!(sub.drain(&api, &mut buf).is_empty());
    }

    /// The whole admin path on files that do not take over the rule from their folder.
    #[test]
    #[ignore = "needs admin rights; briefly changes the audit settings and puts them back"]
    fn a_very_short_read_is_noticed() {
        let me = std::process::id();
        let base = std::env::current_exe().unwrap().with_file_name(format!("short-read-{me}"));
        let decoys = base.join("decoys");
        let file = decoys.join("wallets").join("seed.txt");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "decoy").unwrap();
        assert!(enable_privilege());
        // What .NET's "protected" flag looked like on the real decoys.
        let cut_off = format!(
            "foreach($p in '{0}','{1}'){{ $a=New-Object Security.AccessControl.FileSecurity; $a.SetAuditRuleProtection($true,$false); [IO.File]::SetAccessControl($p,$a) }}",
            file.parent().unwrap().display(),
            file.display()
        );
        let shell = |script: &str| {
            Command::new("powershell.exe")
                .creation_flags(0x0800_0000)
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .status()
                .unwrap()
        };
        shell(&cut_off);

        let mut cfg = GuardConfig::bare_for_tests();
        cfg.response_mode = crate::config::ResponseMode::Alert;
        cfg.log_file = base.join("test.log");
        let targets = WatchedTargets {
            canary_root: clean_win_path(&decoys),
            canary_files: vec![clean_win_path(&file)],
            canary_dirs: vec![clean_win_path(&decoys)],
            ..Default::default()
        };
        let mut watcher = KernelAuditWatcher::initialize(&cfg, &targets, &base);
        let mut r = IncidentResponder::new(None);
        let start = Instant::now();
        while !watcher.covers_everything() && start.elapsed() < Duration::from_secs(8) {
            std::thread::sleep(Duration::from_millis(50));
            watcher.poll_security_events(&cfg, &mut r);
        }
        println!("confirmed: {} after {:?}", watcher.covers_everything(), start.elapsed());
        let confirmed = watcher.covers_everything();

        shell(&format!("[void][IO.File]::ReadAllBytes('{}')", file.display()));
        let start = Instant::now();
        let mut hits = 0;
        while hits == 0 && start.elapsed() < Duration::from_secs(8) {
            hits += watcher.poll_security_events(&cfg, &mut r);
            std::thread::sleep(Duration::from_millis(20));
        }
        println!("hits: {hits} after {:?}", start.elapsed());
        watcher.shut_down();
        let left = crate::sacl::read(&file).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
        assert!(confirmed);
        assert_eq!(hits, 1);
        assert!(!left.contains('('), "{left}");
    }

    fn browser_rule(dir: &Path) -> crate::config::ProtectedAppRule {
        crate::config::ProtectedAppRule {
            name: "Browser".into(),
            category: "Браузеры".into(),
            enabled: true,
            is_custom: false,
            directory: dir.to_path_buf(),
            allowed_executables: vec![],
        }
    }

    #[test]
    #[ignore = "needs admin rights; briefly changes the audit settings and puts them back"]
    fn only_the_secrets_of_a_browser_raise_an_alarm() {
        let base = std::env::current_exe()
            .unwrap()
            .with_file_name(format!("browser-read-{}", std::process::id()));
        let data = base.join("User Data");
        let profile = data.join("Profile 3");
        std::fs::create_dir_all(profile.join("Network")).unwrap();
        let (secret, history) = (profile.join(r"Network\Cookies"), profile.join("History"));
        std::fs::write(&secret, "fake").unwrap();
        std::fs::write(&history, "fake").unwrap();
        let wallet = profile.join(r"Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn\000003.log");
        std::fs::create_dir_all(wallet.parent().unwrap()).unwrap();
        std::fs::write(&wallet, "fake").unwrap();
        assert!(enable_privilege());

        let mut cfg = GuardConfig::bare_for_tests();
        cfg.response_mode = crate::config::ResponseMode::Alert;
        cfg.log_file = base.join("test.log");
        cfg.protected_apps = vec![browser_rule(&data)];
        let mut targets = WatchedTargets {
            browser_groups: crate::canary::collect_browser_groups(&cfg),
            ..Default::default()
        };
        let mut watcher = KernelAuditWatcher::initialize(&cfg, &targets, &base);
        let mut r = IncidentResponder::new(None);
        // A second profile appears while Vigil is running.
        let later = data.join("Profile 4").join("Login Data");
        std::fs::create_dir_all(data.join(r"Profile 4\Network")).unwrap();
        std::fs::write(&later, "fake").unwrap();
        targets.browser_groups = crate::canary::collect_browser_groups(&cfg);
        watcher.sync_watched_prefixes(&cfg, &targets);

        let mut read_by_stranger = |file: &Path, wait: Duration| {
            Command::new("powershell.exe")
                .creation_flags(0x0800_0000)
                .args(["-NoProfile", "-NonInteractive", "-Command"])
                .arg(format!("[void][IO.File]::ReadAllBytes('{}')", file.display()))
                .status()
                .unwrap();
            let start = Instant::now();
            let mut hits = 0;
            while hits == 0 && start.elapsed() < wait {
                hits += watcher.poll_security_events(&cfg, &mut r);
                std::thread::sleep(Duration::from_millis(20));
            }
            hits
        };
        let of_history = read_by_stranger(&history, Duration::from_secs(3));
        let of_secret = read_by_stranger(&secret, Duration::from_secs(8));
        let of_later = read_by_stranger(&later, Duration::from_secs(8));
        // A file that the wallet creates later, as it does all the time.
        let newer = wallet.with_file_name("000004.log");
        std::fs::write(&newer, "fake").unwrap();
        let of_wallet = (
            read_by_stranger(&wallet, Duration::from_secs(8)),
            read_by_stranger(&newer, Duration::from_secs(8)),
        );
        let confirmed = watcher.covers_browsers();
        watcher.shut_down();
        let left: String =
            [&secret, &later, &wallet, &newer].map(|f| crate::sacl::read(f).unwrap()).concat();
        let log = std::fs::read_to_string(&cfg.log_file).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
        assert_eq!((of_history, of_secret, of_later, of_wallet, confirmed), (0, 1, 1, (1, 1), true));
        assert!(log.contains("MetaMask"), "{log}");
        assert!(!left.contains('('), "{left}");
    }

    /// Watches the real browsers of this computer for a while without touching any program.
    #[test]
    #[ignore = "needs admin rights and VIGIL_CHECK_CONFIG; briefly sets audit rules on the data of browser extensions"]
    fn show_who_reads_browser_files() {
        let path = PathBuf::from(std::env::var("VIGIL_CHECK_CONFIG").unwrap());
        let base = path.parent().unwrap().to_path_buf();
        let mut cfg = GuardConfig::load_or_create(&path).unwrap();
        cfg.response_mode = crate::config::ResponseMode::Alert;
        cfg.log_file = base.join("browsers.log");
        cfg.protected_apps.retain(|r| r.is_browser());
        // An installed Vigil reads a byte of its guarded files now and then.
        cfg.user_exclusions.push(r"C:\Program Files\Vigil\Vigil.exe".into());
        for r in &cfg.protected_apps {
            println!("{} on={} {} {:?}", r.name, r.enabled, r.directory.display(), r.allowed_executables);
        }
        let start = Instant::now();
        let mut groups = crate::canary::collect_browser_groups(&cfg);
        println!("items {:?} found in {:?}", groups.iter().map(|g| g.1.len()).collect::<Vec<_>>(), start.elapsed());
        // An installed Vigil guards the other files already and would stop this test for reading one.
        for (_, items) in &mut groups {
            items.retain(|item| item.is_dir());
        }
        let covered = || {
            let folders = groups.iter().flat_map(|(_, items)| items);
            let inside = folders.clone().filter(|d| d.ends_with("Local Extension Settings")).flat_map(|d| {
                let subdirs = std::fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path());
                subdirs.flat_map(|s| std::fs::read_dir(s).into_iter().flatten().flatten().map(|e| e.path()))
            });
            let all: Vec<PathBuf> = folders.cloned().chain(inside).collect();
            let with_rule =
                all.iter().filter(|f| crate::sacl::read(f).is_ok_and(|s| s.contains(";WD)"))).count();
            (with_rule, all.len())
        };
        assert!(enable_privilege());
        let before = covered();
        let targets = WatchedTargets { browser_groups: groups.clone(), ..Default::default() };
        let start = Instant::now();
        let mut watcher = KernelAuditWatcher::initialize(&cfg, &targets, &base);
        println!("rules set in {:?}", start.elapsed());
        let during = covered();
        let mut r = IncidentResponder::new(None);
        let (start, mut hits) = (Instant::now(), 0);
        while start.elapsed() < Duration::from_secs(40) {
            watcher.sync_watched_prefixes(&cfg, &targets);
            hits += watcher.poll_security_events(&cfg, &mut r);
            std::thread::sleep(Duration::from_millis(140));
        }
        watcher.shut_down();
        let after = covered();
        println!("with a rule before {before:?}, during {during:?}, after {after:?}; incidents {hits}");
        println!("{}", std::fs::read_to_string(&cfg.log_file).unwrap_or_default());
        assert!(during.0 + 5 >= during.1, "files come and go, but most must be covered");
        assert_eq!((after.0, hits), (before.0, 0));
    }
}
