use crate::config::{is_admin_only, GuardConfig, ResponseMode};
use crate::signature::{self, Signature};
use crate::incidents::{classify_target_category, IncidentRecord, IncidentStatus, RelatedProcess, OWN_TEST};
use crate::state::AppContext;
use crate::tray::send_ephemeral_toast;
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::mem::zeroed;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, FALSE, FILETIME, HANDLE, INVALID_HANDLE_VALUE, SYSTEMTIME,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
};

type NtProcessControlFn = unsafe extern "system" fn(HANDLE) -> i32;

struct HandledProcess {
    started: u64,
    exe_name_lower: String,
}

impl HandledProcess {
    /// `started == 0`: the process is gone, so this is a late event from it.
    fn is(&self, started: u64, exe_name: &str) -> bool {
        self.exe_name_lower == exe_name && (started == 0 || self.started == started)
    }
}

/// The same program caught again so soon is no news, but later the user may wonder why it stands still.
const TELL_AGAIN: Duration = Duration::from_secs(120);

/// Clones share the memory of handled processes, so that two detectors do not report one twice.
#[derive(Clone)]
pub struct IncidentResponder {
    /// Last handled process per PID. Windows reuses PIDs, so the PID alone is not an identity.
    handled: Arc<Mutex<HashMap<u32, HandledProcess>>>,
    /// Processes that were only warned about.
    warned: Arc<Mutex<HashSet<(u32, u64)>>>,
    /// Programs the user has just been told about.
    told: Arc<Mutex<HashMap<String, Instant>>>,
    self_pid: u32,
    ctx: Option<Arc<AppContext>>,
}

impl IncidentResponder {
    pub fn new(ctx: Option<Arc<AppContext>>) -> Self {
        let self_pid = unsafe { GetCurrentProcessId() };
        Self {
            handled: Arc::default(),
            warned: Arc::default(),
            told: Arc::default(),
            self_pid,
            ctx,
        }
    }

    pub fn evaluate_and_respond(
        &mut self,
        cfg: &GuardConfig,
        pid: u32,
        fallback_image_name: Option<&str>,
        target_file: &Path,
        detector_source: &str,
        is_protected_app: bool,
    ) -> bool {
        if !cfg.protection_enabled {
            return false;
        }
        if pid == 0 || pid == 4 || pid == self.self_pid {
            return false;
        }

        // Audit events arrive with a delay: by now the PID may belong to a different program.
        // In that case report the process named in the event and leave the current one alone.
        let live = query_process_identity(pid).filter(|(path, _)| {
            fallback_image_name
                .map(|name| exe_name_lower(name) == exe_name_lower(path))
                .unwrap_or(true)
        });
        let started = live.as_ref().map(|(_, t)| *t).unwrap_or(0);
        let resolved_path = live
            .map(|(path, _)| path)
            .or_else(|| fallback_image_name.map(|s| s.to_string()))
            .unwrap_or_else(|| format!("<unknown_pid_{}>", pid));

        let exe_lower = resolved_path.to_lowercase();
        if cfg.is_process_allowed(&exe_lower, target_file) {
            return false;
        }

        // A wallet just installed into a folder that held only decoys so far.
        if !is_protected_app
            && (is_admin_only(&exe_lower) || matches!(signature::check(&exe_lower), Signature::Valid(_)))
            && self.ctx.as_ref().is_some_and(|c| c.leave_folder_to_owner(target_file, &exe_lower))
        {
            return false;
        }

        let exe_name = exe_name_lower(&resolved_path);
        if !self.claim(pid, started, exe_name) {
            return false;
        }

        let mut category = if is_protected_app {
            classify_target_category(target_file)
        } else {
            crate::decoys::category(target_file).to_string()
        };
        if cfg.is_impostor(&exe_lower, target_file) {
            category += ". Подпись программы неверна";
        }
        let mode = cfg.response_for(is_protected_app);
        self.respond(cfg, mode, (pid, started, &resolved_path), target_file, &category, detector_source);
        true
    }

    fn respond(
        &self,
        cfg: &GuardConfig,
        mode: ResponseMode,
        (pid, started, path): (u32, u64, &str),
        target: &Path,
        category: &str,
        detector: &str,
    ) {
        let status = respond_to_process(mode, pid, started);
        let related = self.stop_related(cfg, mode, pid, started, &path.to_lowercase());
        self.report(cfg, (pid, started, path), target, category, detector, status, related);
    }

    /// Stops a program for what it does rather than for a file it reads. As with the folders of
    /// programs it is frozen rather than closed, unless the user wants otherwise.
    pub fn stop(&self, cfg: &GuardConfig, pid: u32, detector: &str, target: &Path, what: &str) -> bool {
        let Some((path, started)) = query_process_identity(pid) else {
            // Gone already, but worth knowing.
            return self.warn(cfg, pid, detector, target, what);
        };
        if pid == self.self_pid || !self.claim(pid, started, exe_name_lower(&path)) {
            return false;
        }
        self.respond(cfg, cfg.response_for(true), (pid, started, &path), target, what, detector);
        true
    }

    /// Tells about a program without stopping it, once. It stays under watch: if it goes for guarded
    /// files as well, it is stopped for that.
    pub fn warn(&self, cfg: &GuardConfig, pid: u32, detector: &str, target: &Path, what: &str) -> bool {
        let (path, started) = query_process_identity(pid).unwrap_or_else(|| (format!("<unknown_pid_{pid}>"), 0));
        if pid == self.self_pid
            || self.already_handled(pid, started, &exe_name_lower(&path))
            || !self.warned.lock().unwrap().insert((pid, started))
        {
            return false;
        }
        self.report(cfg, (pid, started, &path), target, what, detector, IncidentStatus::AlertOnly, Vec::new());
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn report(
        &self,
        cfg: &GuardConfig,
        (pid, started, resolved_path): (u32, u64, &str),
        target_file: &Path,
        category: &str,
        detector_source: &str,
        status: IncidentStatus,
        related: Vec<RelatedProcess>,
    ) {
        let timestamp = format_local_timestamp();
        let proc_short = Path::new(resolved_path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| resolved_path.to_string());
        let status_label = status.label_ru();
        let own_test = self.ctx.as_ref().is_some_and(|c| c.is_own_test(pid));

        let rec = IncidentRecord {
            id: 0,
            timestamp: timestamp.clone(),
            pid,
            process_name: proc_short.clone(),
            process_path: resolved_path.to_string(),
            target_path: target_file.to_string_lossy().to_string(),
            category: category.to_string(),
            detector: detector_source.to_string(),
            process_started: started,
            own_test,
            status: status.clone(),
            related: related.clone(),
        };

        let log_path = if let Some(ref c) = self.ctx {
            c.config
                .read()
                .map(|g| g.resolved_log_file(&c.base_dir))
                .unwrap_or_else(|_| cfg.log_file.clone())
        } else {
            cfg.log_file.clone()
        };

        let (category_shown, status_shown) = (crate::lang::t(category), crate::lang::t(&status_label));
        let log_line = format!(
            "[{timestamp}] [INCIDENT] [{detector_source}] {}{category_shown}\n  -> Target:  {}\n  -> PID:     {pid}\n  -> Process: {resolved_path}\n  -> Action:  {status_shown}\n{}",
            if own_test { "[TEST] " } else { "" },
            target_file.display(),
            related.iter().map(|p| format!("  -> Also:    {} (PID {})\n", p.name, p.pid)).collect::<String>()
        );
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&log_path) {
            let _ = file.write_all(log_line.as_bytes());
        }

        let toast_title = if own_test {
            OWN_TEST
        } else if status == IncidentStatus::AlertOnly {
            "Подозрительная программа"
        } else {
            "Поймана подозрительная программа"
        };
        let toast_body = format!(
            "{proc_short} (PID {pid})\n{category}\n{status_label}{}",
            if related.is_empty() { String::new() } else { format!(", и вместе с ней ещё {}", related.len()) }
        );

        if let Some(ref c) = self.ctx {
            let inc_path = cfg.resolved_incidents_file(&c.base_dir);
            let mut new_id = 0;
            let mut known = false;
            if let Ok(mut store) = c.incidents.lock() {
                known = is_known_warning(&store.records, &rec);
                store.push_record(rec, &inc_path);
                if let Some(first) = store.records.first() {
                    new_id = first.id;
                }
            }
            if new_id > 0 {
                c.selected_incident_id.store(new_id, Ordering::Relaxed);
            }
            crate::tray::refresh_tray_tooltip(c);
            let again = self
                .told
                .lock()
                .unwrap()
                .insert(resolved_path.to_lowercase(), Instant::now())
                .is_some_and(|before| before.elapsed() < TELL_AGAIN);
            // It is in the journal in any case.
            if own_test || !(known || again) {
                c.notify(toast_title, &toast_body, true);
            }
            c.request_gui_repaint();
        } else if cfg.enable_notifications {
            send_ephemeral_toast(toast_title, &toast_body, true);
        }

    }

    /// Quick check whether a program that is just opening a decoy has to be stopped. It is waiting
    /// for the answer, so nothing slow here. Returns when it was started.
    pub fn suspect_at_decoy(&self, cfg: &GuardConfig, pid: u32, decoy: &Path) -> Option<u64> {
        if !cfg.protection_enabled || pid == 0 || pid == 4 || pid == self.self_pid {
            return None;
        }
        let (path, started) = query_process_identity(pid)?;
        let exe_lower = path.to_lowercase();
        let name = exe_name_lower(&path);
        let harmless = started == 0
            || cfg.is_process_allowed(&exe_lower, decoy)
            || (VITAL.contains(&name.as_str()) && is_admin_only(&exe_lower))
            || self.already_handled(pid, started, &name);
        (!harmless).then_some(started)
    }

    /// Quick check whether a process holding some watched file has to be looked at closely.
    /// `check_apps`: also look at programs that are allowed in at least one protected folder.
    pub fn needs_attribution(&self, cfg: &GuardConfig, pid: u32, check_apps: bool) -> bool {
        if pid == 0 || pid == 4 || pid == self.self_pid {
            return false;
        }
        let (path, started) = query_process_identity(pid)
            .unwrap_or_else(|| (format!("<unknown_pid_{}>", pid), 0));
        let exe_lower = path.to_lowercase();
        !cfg.is_globally_trusted(&exe_lower)
            && (check_apps || !cfg.is_allowed_in_some_app(&exe_lower))
            && !self.already_handled(pid, started, &exe_name_lower(&path))
    }

    /// Stops what belongs to the same intruder: the program that started it, what it has started,
    /// and its other copies. Returns those that were stopped.
    fn stop_related(
        &self,
        cfg: &GuardConfig,
        mode: ResponseMode,
        pid: u32,
        started: u64,
        exe_lower: &str,
    ) -> Vec<RelatedProcess> {
        let mut stopped = Vec::new();
        if mode == ResponseMode::Alert || started == 0 {
            return stopped;
        }
        let may_belong = |path: &str| {
            !is_admin_only(path)
                && !cfg.is_globally_trusted(path)
                && !cfg.is_allowed_in_some_app(path)
                && !matches!(signature::check(path), Signature::Valid(_))
        };
        // Again until nothing new turns up: one of them may have started another meanwhile.
        for _ in 0..3 {
            let mut found = false;
            for process in related_processes(&running_processes(), pid, started, exe_lower, self.self_pid, &may_belong) {
                if !self.claim(process.pid, process.started, process.name.to_lowercase()) {
                    continue;
                }
                let status = respond_to_process(mode, process.pid, process.started);
                if matches!(status, IncidentStatus::Suspended | IncidentStatus::Terminated) {
                    stopped.push(process);
                    found = true;
                }
            }
            if !found {
                break;
            }
        }
        stopped
    }

    fn already_handled(&self, pid: u32, started: u64, exe_name: &str) -> bool {
        self.handled.lock().unwrap().get(&pid).is_some_and(|prev| prev.is(started, exe_name))
    }

    /// Takes the process over, unless it has been handled already. In one step, because several
    /// detectors may notice it at the same time.
    fn claim(&self, pid: u32, started: u64, exe_name_lower: String) -> bool {
        let mut handled = self.handled.lock().unwrap();
        if handled.get(&pid).is_some_and(|prev| prev.is(started, &exe_name_lower)) {
            return false;
        }
        handled.insert(pid, HandledProcess { started, exe_name_lower });
        true
    }
}

/// The journal already has a warning about the same program and file. Nothing was stopped, so there
/// is nothing the user has to do about it a second time.
fn is_known_warning(journal: &[IncidentRecord], new: &IncidentRecord) -> bool {
    new.status == IncidentStatus::AlertOnly
        && journal.iter().any(|old| {
            old.status == IncidentStatus::AlertOnly
                && old.own_test == new.own_test
                && old.process_path.eq_ignore_ascii_case(&new.process_path)
                && old.target_path.eq_ignore_ascii_case(&new.target_path)
        })
}

fn exe_name_lower(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_lowercase()
}

/// Applies the configured response to one exact process and reports what happened.
pub fn respond_to_process(mode: ResponseMode, pid: u32, started: u64) -> IncidentStatus {
    let (action, done) = match mode {
        ResponseMode::Alert => return IncidentStatus::AlertOnly,
        ResponseMode::Suspend => (ProcessAction::Suspend, IncidentStatus::Suspended),
        ResponseMode::Terminate => (ProcessAction::Terminate, IncidentStatus::Terminated),
    };
    match control_process(pid, started, action) {
        Ok(()) => done,
        Err(e) => IncidentStatus::ActionFailed(e),
    }
}

/// Image path and creation time (FILETIME ticks) read through a single handle.
/// PID + creation time identifies a process; the PID alone does not.
pub fn query_process_identity(pid: u32) -> Option<(String, u64)> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        let started = handle_start_time(handle);
        CloseHandle(handle);

        if ok != 0 && size > 0 {
            Some((
                String::from_utf16_lossy(&buf[..size as usize]),
                started.unwrap_or(0),
            ))
        } else {
            None
        }
    }
}

/// PID, PID of the process that started it, and name in lower case.
pub fn running_processes() -> Vec<(u32, u32, String)> {
    let mut found = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return found;
        }
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot, &mut entry) != 0;
        while more {
            let end = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]).to_lowercase();
            found.push((entry.th32ProcessID, entry.th32ParentProcessID, name));
            more = Process32NextW(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
    }
    found
}

/// Parts of Windows that must never be frozen, whoever started them.
const VITAL: [&str; 10] = [
    "explorer.exe", "svchost.exe", "services.exe", "lsass.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "smss.exe", "dwm.exe", "sihost.exe",
];

/// Processes that act together with `pid`. `may_belong` tells for the path of a program whether it
/// can be part of an intruder; installed, signed and trusted ones are not.
fn related_processes(
    all: &[(u32, u32, String)],
    pid: u32,
    started: u64,
    exe_lower: &str,
    self_pid: u32,
    may_belong: &dyn Fn(&str) -> bool,
) -> Vec<RelatedProcess> {
    let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string()).to_lowercase() + "\\";
    let identify = |pid: u32| {
        query_process_identity(pid).filter(|(_, at)| *at != 0).map(|(path, at)| (path.to_lowercase(), at))
    };
    let mut found: Vec<RelatedProcess> = Vec::new();
    let add = |found: &mut Vec<RelatedProcess>, pid: u32, started: u64, path: &str| {
        found.push(RelatedProcess { pid, started, name: exe_name_lower(path) });
    };
    let is_known = |found: &[RelatedProcess], id: u32| {
        id == 0 || id == 4 || id == pid || id == self_pid || found.iter().any(|p| p.pid == id)
    };

    // Upwards, until something that is no part of it. A "parent" younger than its child has only
    // got the PID of the real one.
    let mut current = (pid, started);
    while let Some((_, parent, _)) = all.iter().find(|(id, ..)| *id == current.0) {
        let Some((path, at)) = identify(*parent) else { break };
        if is_known(&found, *parent) || at > current.1 || !may_belong(&path) {
            break;
        }
        add(&mut found, *parent, at, &path);
        current = (*parent, at);
    }

    // Other copies of it, unless it is an installed program such as an interpreter.
    if may_belong(exe_lower) {
        for (id, _, name) in all.iter().filter(|(_, _, name)| *name == exe_name_lower(exe_lower)) {
            if !is_known(&found, *id) && !VITAL.contains(&name.as_str()) {
                if let Some((path, at)) = identify(*id).filter(|(path, _)| path == exe_lower) {
                    add(&mut found, *id, at, &path);
                }
            }
        }
    }

    // Downwards from all of them. Tools of Windows, such as a command line, act for whoever
    // started them.
    let mut parents: Vec<(u32, u64)> = std::iter::once((pid, started)).chain(found.iter().map(|p| (p.pid, p.started))).collect();
    while let Some((parent, since)) = parents.pop() {
        for (id, _, name) in all.iter().filter(|(_, by, _)| *by == parent) {
            if is_known(&found, *id) || VITAL.contains(&name.as_str()) {
                continue;
            }
            let Some((path, at)) = identify(*id) else { continue };
            if at >= since && (path == exe_lower || path.starts_with(&windows) || may_belong(&path)) {
                add(&mut found, *id, at, &path);
                parents.push((*id, at));
            }
        }
    }
    found
}

/// Programs of running Telegram copies, going by their names alone.
pub fn running_messengers() -> Vec<PathBuf> {
    const NAMES: [&str; 4] = ["telegram.exe", "ayugram.exe", "kotatogram.exe", "64gram.exe"];
    let mut found = Vec::new();
    for (pid, _, name) in running_processes() {
        if NAMES.contains(&name.as_str()) {
            let path = query_process_image_path(pid).map(PathBuf::from);
            found.extend(path.filter(|p| !found.contains(p)));
        }
    }
    found
}

pub fn query_process_image_path(pid: u32) -> Option<String> {
    query_process_identity(pid).map(|(path, _)| path)
}

unsafe fn handle_start_time(handle: HANDLE) -> Option<u64> {
    let mut created: FILETIME = zeroed();
    let mut exited: FILETIME = zeroed();
    let mut kernel: FILETIME = zeroed();
    let mut user: FILETIME = zeroed();
    if GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) == 0 {
        return None;
    }
    Some(((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProcessAction {
    Suspend,
    Resume,
    Terminate,
}

/// Acts on the process only if it is still the one that started at `expected_start`.
/// The check and the action share one handle, so the PID cannot be reused in between.
pub fn control_process(
    pid: u32,
    expected_start: u64,
    action: ProcessAction,
) -> Result<(), String> {
    if expected_start == 0 {
        return Err("Процесс завершён или не опознан".to_string());
    }
    let access = match action {
        ProcessAction::Terminate => PROCESS_TERMINATE,
        ProcessAction::Suspend | ProcessAction::Resume => PROCESS_SUSPEND_RESUME,
    };
    unsafe {
        let handle = OpenProcess(access | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if handle.is_null() {
            return Err("Процесс уже завершён или нет доступа".to_string());
        }
        let result = if handle_start_time(handle) != Some(expected_start) {
            Err("Процесс уже завершён (PID занят другим)".to_string())
        } else {
            match action {
                ProcessAction::Terminate => {
                    if TerminateProcess(handle, 1) != 0 {
                        Ok(())
                    } else {
                        Err("TerminateProcess failed".to_string())
                    }
                }
                ProcessAction::Suspend => {
                    let done = call_nt_process_control(handle, b"NtSuspendProcess\0");
                    if done.is_ok() {
                        std::thread::spawn(move || let_it_end(pid, expected_start));
                    }
                    done
                }
                ProcessAction::Resume => call_nt_process_control(handle, b"NtResumeProcess\0"),
            }
        };
        CloseHandle(handle);
        result
    }
}

/// A program frozen while it is just ending can neither end nor be stopped, and whoever wants the
/// files it still holds hangs. It does nothing any more, so it is let go. The freeze can take hold
/// a little later than it is asked for, so look for a while.
fn let_it_end(pid: u32, expected_start: u64) {
    for _ in 0..40 {
        std::thread::sleep(std::time::Duration::from_millis(50));
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if handle.is_null() {
                return;
            }
            let same = handle_start_time(handle) == Some(expected_start);
            let ending = same && is_ending(handle);
            if ending {
                resume_threads(pid);
            }
            CloseHandle(handle);
            if !same {
                return;
            }
        }
    }
}

unsafe fn is_ending(process: HANDLE) -> bool {
    type Query = unsafe extern "system" fn(HANDLE, i32, *mut usize, u32, *mut u32) -> i32;
    /// PROCESS_EXTENDED_BASIC_INFORMATION in words: its size, the six of the basic one, flags.
    const WORDS: usize = 8;
    const IS_DELETING: usize = 0x4;
    let ntdll = GetModuleHandleW(crate::state::wide_null("ntdll.dll").as_ptr());
    let Some(query) = GetProcAddress(ntdll, c"NtQueryInformationProcess".as_ptr().cast()) else {
        return false;
    };
    let query: Query = std::mem::transmute(query);
    let mut info = [0usize; WORDS];
    let size = std::mem::size_of_val(&info);
    info[0] = size;
    query(process, 0, info.as_mut_ptr(), size as u32, std::ptr::null_mut()) == 0 && info[WORDS - 1] & IS_DELETING != 0
}

unsafe fn resume_threads(pid: u32) {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};
    let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if snapshot == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return;
    }
    let mut entry: THREADENTRY32 = std::mem::zeroed();
    entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    let mut more = Thread32First(snapshot, &mut entry);
    while more != 0 {
        if entry.th32OwnerProcessID == pid {
            let thread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, entry.th32ThreadID);
            if !thread.is_null() {
                // It may have been frozen more than once.
                while matches!(ResumeThread(thread), 2..=127) {}
                CloseHandle(thread);
            }
        }
        more = Thread32Next(snapshot, &mut entry);
    }
    CloseHandle(snapshot);
}

unsafe fn call_nt_process_control(handle: HANDLE, symbol_nul: &[u8]) -> Result<(), String> {
    let ntdll_wide: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
    let ntdll = GetModuleHandleW(ntdll_wide.as_ptr());
    if ntdll.is_null() {
        return Err("ntdll.dll not found".to_string());
    }
    let Some(func_ptr) = GetProcAddress(ntdll, symbol_nul.as_ptr()) else {
        return Err("NT symbol not found".to_string());
    };
    let nt_fn: NtProcessControlFn = std::mem::transmute(func_ptr);
    let status = nt_fn(handle);
    if status == 0 {
        Ok(())
    } else {
        Err(format!("NTSTATUS 0x{:08X}", status as u32))
    }
}

pub fn format_local_timestamp() -> String {
    unsafe {
        let mut st: SYSTEMTIME = zeroed();
        GetLocalTime(&mut st);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};

    fn spawn_idle_child() -> Child {
        Command::new("ping.exe")
            .creation_flags(0x0800_0000)
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap()
    }

    #[test]
    fn acts_only_on_the_exact_process() {
        let mut child = spawn_idle_child();
        let pid = child.id();
        let (path, started) = query_process_identity(pid).unwrap();
        assert_eq!(exe_name_lower(&path), "ping.exe");
        assert_ne!(started, 0);

        // Same PID, different start time: as if Windows had reused the PID.
        assert!(control_process(pid, started - 1, ProcessAction::Terminate).is_err());
        // Records saved by older versions have no start time.
        assert!(control_process(pid, 0, ProcessAction::Terminate).is_err());
        assert!(child.try_wait().unwrap().is_none(), "child must survive");

        assert_eq!(control_process(pid, started, ProcessAction::Suspend), Ok(()));
        assert_eq!(control_process(pid, started, ProcessAction::Resume), Ok(()));
        assert_eq!(control_process(pid, started, ProcessAction::Terminate), Ok(()));
        assert_eq!(child.wait().unwrap().code(), Some(1));
    }

    #[test]
    #[ignore = "helper of the next test"]
    fn act_as_intruder() {
        match std::env::var("VIGIL_INTRUDER_DEPTH").as_deref() {
            Ok("0") => drop(spawn_idle_child().wait()),
            Ok(_) => {
                let mut next = Command::new(std::env::current_exe().unwrap());
                next.creation_flags(0x0800_0000).args(["act_as_intruder", "--ignored"]);
                next.env("VIGIL_INTRUDER_DEPTH", "0").stdout(Stdio::null());
                drop(next.spawn().unwrap().wait());
            }
            Err(_) => {}
        }
    }

    #[test]
    fn a_whole_group_of_processes_is_stopped() {
        // A copy of this program: outside of Windows and not an installed one.
        let dir = std::env::temp_dir().join(format!("vigil-group-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let thief = dir.join("thief.exe");
        std::fs::copy(std::env::current_exe().unwrap(), &thief).unwrap();
        let start = |depth: &str| {
            Command::new(&thief)
                .creation_flags(0x0800_0000)
                .args(["act_as_intruder", "--ignored"])
                .env("VIGIL_INTRUDER_DEPTH", depth)
                .stdout(Stdio::null())
                .spawn()
                .unwrap()
        };
        let mut first = start("1");
        let mut copy = start("0");
        let mut bystander = spawn_idle_child();
        let children = |parent: u32| -> Vec<(u32, String)> {
            running_processes().into_iter().filter(|(_, by, _)| *by == parent).map(|(id, _, name)| (id, name)).collect()
        };
        let child_of = |parent: u32, wanted: &str| {
            for _ in 0..100 {
                if let Some((id, _)) = children(parent).into_iter().find(|(_, name)| name == wanted) {
                    return id;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            panic!("no {wanted} under {parent}");
        };
        let middle = child_of(first.id(), "thief.exe");
        let ping = child_of(middle, "ping.exe");
        let ping_of_copy = child_of(copy.id(), "ping.exe");

        // The one in the middle is caught: its parent, its child, its copy and the child of that.
        let (path, started) = query_process_identity(middle).unwrap();
        let of_thief = |path: &str| path.ends_with(r"\thief.exe");
        let group = related_processes(&running_processes(), middle, started, &path.to_lowercase(), std::process::id(), &of_thief);
        let ids: Vec<u32> = group.iter().map(|p| p.pid).collect();
        for wanted in [first.id(), ping, copy.id(), ping_of_copy] {
            assert!(ids.contains(&wanted), "{wanted} not in {group:?}");
        }
        assert!(!ids.contains(&bystander.id()) && !ids.contains(&middle) && !ids.contains(&std::process::id()));
        // Installed programs keep running, even if the intruder has started them.
        let none = related_processes(&running_processes(), first.id(), query_process_identity(first.id()).unwrap().1, "x", std::process::id(), &|_| false);
        assert!(none.iter().all(|p| p.name != "thief.exe"), "{none:?}");

        control_process(middle, started, ProcessAction::Terminate).unwrap();
        for process in &group {
            let _ = control_process(process.pid, process.started, ProcessAction::Terminate);
        }
        assert!(first.wait().is_ok() && copy.wait().is_ok());
        assert!(bystander.try_wait().unwrap().is_none(), "not part of the group");
        bystander.kill().unwrap();
        bystander.wait().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reused_pid_is_not_treated_as_handled() {
        let r = IncidentResponder::new(None);
        r.handled.lock().unwrap().insert(
            42,
            HandledProcess {
                started: 100,
                exe_name_lower: "a.exe".to_string(),
            },
        );
        assert!(r.already_handled(42, 100, "a.exe"));
        assert!(r.already_handled(42, 0, "a.exe"), "late event from a dead process");
        assert!(!r.already_handled(42, 200, "a.exe"), "new process, same PID");
        assert!(!r.already_handled(42, 200, "b.exe"));
        assert!(!r.already_handled(43, 100, "a.exe"));
    }

    #[test]
    fn late_audit_event_does_not_touch_the_new_owner_of_the_pid() {
        let mut child = spawn_idle_child();
        let dir = std::env::temp_dir().join(format!("vigil-test-{}", child.id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = GuardConfig::bare_for_tests();
        cfg.response_mode = ResponseMode::Terminate;
        cfg.log_file = dir.join("test.log");

        let mut r = IncidentResponder::new(None);
        let event_exe = Some(r"C:\Temp\stealer.exe");
        let target = Path::new(r"C:\decoy\key_datas");
        assert!(r.evaluate_and_respond(&cfg, child.id(), event_exe, target, "Test", false));
        let survived = child.try_wait().unwrap().is_none();
        let log = std::fs::read_to_string(&cfg.log_file).unwrap();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(survived, "ping.exe must not be killed for stealer.exe");
        assert!(log.contains("stealer.exe"));
    }

    #[test]
    fn the_same_warning_is_given_once() {
        let record = |program: &str, file: &str, status| IncidentRecord {
            id: 0,
            timestamp: String::new(),
            pid: 1,
            process_name: String::new(),
            process_path: program.into(),
            target_path: file.into(),
            category: String::new(),
            detector: String::new(),
            process_started: 0,
            own_test: false,
            status,
            related: Vec::new(),
        };
        let warning = |program, file| record(program, file, IncidentStatus::AlertOnly);
        let journal = [warning("C:\\a.exe", "C:\\key"), record("C:\\b.exe", "C:\\key", IncidentStatus::Suspended)];
        assert!(is_known_warning(&journal, &warning("c:\\A.exe", "C:\\key")));
        assert!(!is_known_warning(&journal, &warning("C:\\a.exe", "C:\\other")));
        assert!(!is_known_warning(&journal, &warning("C:\\b.exe", "C:\\key")), "that one was stopped");
        let caught = record("C:\\a.exe", "C:\\key", IncidentStatus::Suspended);
        assert!(!is_known_warning(&journal, &caught), "being stopped is always news");
    }
}
