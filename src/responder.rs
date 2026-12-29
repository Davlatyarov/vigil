use crate::config::{GuardConfig, ResponseMode};
use crate::incidents::{classify_target_category, IncidentRecord, IncidentStatus};
use crate::state::AppContext;
use crate::tray::send_ephemeral_toast;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::mem::zeroed;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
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

/// Clones share the memory of handled processes, so that two detectors do not report one twice.
#[derive(Clone)]
pub struct IncidentResponder {
    /// Last handled process per PID. Windows reuses PIDs, so the PID alone is not an identity.
    handled: Arc<Mutex<HashMap<u32, HandledProcess>>>,
    self_pid: u32,
    ctx: Option<Arc<AppContext>>,
}

impl IncidentResponder {
    pub fn new(ctx: Option<Arc<AppContext>>) -> Self {
        let self_pid = unsafe { GetCurrentProcessId() };
        Self {
            handled: Arc::default(),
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
            && self.ctx.as_ref().is_some_and(|c| {
                crate::decoys::is_taken_over(&c.targets.read().unwrap().among_programs, target_file)
            })
        {
            return false;
        }

        let exe_name = exe_name_lower(&resolved_path);
        if !self.claim(pid, started, exe_name) {
            return false;
        }

        let status = respond_to_process(cfg.response_for(is_protected_app), pid, started);

        let timestamp = format_local_timestamp();
        let proc_short = Path::new(&resolved_path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| resolved_path.clone());
        let mut category = if is_protected_app {
            classify_target_category(target_file)
        } else {
            crate::decoys::category(target_file).to_string()
        };
        if cfg.is_impostor(&exe_lower, target_file) {
            category += ". Подпись программы неверна";
        }
        let status_label = status.label_ru();

        let rec = IncidentRecord {
            id: 0,
            timestamp: timestamp.clone(),
            pid,
            process_name: proc_short.clone(),
            process_path: resolved_path.clone(),
            target_path: target_file.to_string_lossy().to_string(),
            category: category.clone(),
            detector: detector_source.to_string(),
            process_started: started,
            status,
        };

        let log_path = if let Some(ref c) = self.ctx {
            c.config
                .read()
                .map(|g| g.resolved_log_file(&c.base_dir))
                .unwrap_or_else(|_| cfg.log_file.clone())
        } else {
            cfg.log_file.clone()
        };

        let log_line = format!(
            "[{timestamp}] [INCIDENT] [{detector_source}] {category}\n  -> Target:  {}\n  -> PID:     {pid}\n  -> Process: {resolved_path}\n  -> Action:  {status_label}\n",
            target_file.display()
        );
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&log_path) {
            let _ = file.write_all(log_line.as_bytes());
        }

        let toast_title = "Поймана подозрительная программа";
        let toast_body = format!(
            "{proc_short} (PID {pid})\n{category}\n{status_label}"
        );

        if let Some(ref c) = self.ctx {
            let inc_path = cfg.resolved_incidents_file(&c.base_dir);
            let mut new_id = 0;
            if let Ok(mut store) = c.incidents.lock() {
                store.push_record(rec, &inc_path);
                if let Some(first) = store.records.first() {
                    new_id = first.id;
                }
            }
            if new_id > 0 {
                c.selected_incident_id.store(new_id, Ordering::Relaxed);
            }
            crate::tray::refresh_tray_tooltip(c);
            c.notify(toast_title, &toast_body, true);
            c.request_gui_repaint();
        } else if cfg.enable_notifications {
            send_ephemeral_toast(toast_title, &toast_body, true);
        }

        true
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

/// Programs of running Telegram copies, going by their names alone.
pub fn running_messengers() -> Vec<PathBuf> {
    const NAMES: [&str; 4] = ["telegram.exe", "ayugram.exe", "kotatogram.exe", "64gram.exe"];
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
            if NAMES.contains(&name.as_str()) {
                let path = query_process_image_path(entry.th32ProcessID).map(PathBuf::from);
                found.extend(path.filter(|p| !found.contains(p)));
            }
            more = Process32NextW(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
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
                ProcessAction::Suspend => call_nt_process_control(handle, b"NtSuspendProcess\0"),
                ProcessAction::Resume => call_nt_process_control(handle, b"NtResumeProcess\0"),
            }
        };
        CloseHandle(handle);
        result
    }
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
}
