use crate::config::{GuardConfig, ResponseMode};
use crate::incidents::{classify_target_category, IncidentRecord, IncidentStatus};
use crate::state::AppContext;
use crate::tray::send_ephemeral_toast;
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::mem::zeroed;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use windows_sys::Win32::Foundation::{CloseHandle, FALSE, HANDLE, SYSTEMTIME};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
};

type NtProcessControlFn = unsafe extern "system" fn(HANDLE) -> i32;

pub struct IncidentResponder {
    handled_pids: HashSet<u32>,
    self_pid: u32,
    ctx: Option<Arc<AppContext>>,
}

impl IncidentResponder {
    pub fn new(ctx: Option<Arc<AppContext>>) -> Self {
        let self_pid = unsafe { GetCurrentProcessId() };
        Self {
            handled_pids: HashSet::new(),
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
    ) -> bool {
        if !cfg.protection_enabled {
            return false;
        }
        if pid == 0 || pid == 4 || pid == self.self_pid {
            return false;
        }

        let resolved_path = query_process_image_path(pid)
            .or_else(|| fallback_image_name.map(|s| s.to_string()))
            .unwrap_or_else(|| format!("<unknown_pid_{}>", pid));

        let exe_lower = resolved_path.to_lowercase();
        if cfg.is_process_allowed(&exe_lower, target_file) {
            return false;
        }

        if self.handled_pids.contains(&pid) {
            return false;
        }

        let status = match cfg.response_mode {
            ResponseMode::Alert => IncidentStatus::AlertOnly,
            ResponseMode::Suspend => match suspend_process_by_pid(pid) {
                Ok(()) => IncidentStatus::Suspended,
                Err(e) => IncidentStatus::ActionFailed(e),
            },
            ResponseMode::Terminate => match terminate_process_by_pid(pid) {
                Ok(()) => IncidentStatus::Terminated,
                Err(e) => IncidentStatus::ActionFailed(e),
            },
        };

        self.handled_pids.insert(pid);

        let timestamp = format_local_timestamp();
        let proc_short = Path::new(&resolved_path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| resolved_path.clone());
        let category = classify_target_category(target_file);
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

        let toast_title = "FALCON GUARD // Угроза нейтрализована!";
        let toast_body = format!(
            "Процесс: {proc_short} (PID {pid})\nЦель: {category}\nСтатус: {status_label}"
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
}

pub fn query_process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);

        if ok != 0 && size > 0 {
            Some(String::from_utf16_lossy(&buf[..size as usize]))
        } else {
            None
        }
    }
}

pub fn suspend_process_by_pid(pid: u32) -> Result<(), String> {
    call_nt_process_control(pid, b"NtSuspendProcess\0")
}

pub fn resume_process_by_pid(pid: u32) -> Result<(), String> {
    call_nt_process_control(pid, b"NtResumeProcess\0")
}

fn call_nt_process_control(pid: u32, symbol_nul: &[u8]) -> Result<(), String> {
    unsafe {
        let ntdll_wide: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let ntdll = GetModuleHandleW(ntdll_wide.as_ptr());
        if ntdll.is_null() {
            return Err("ntdll.dll not found".to_string());
        }

        let proc_addr = GetProcAddress(ntdll, symbol_nul.as_ptr());
        let Some(func_ptr) = proc_addr else {
            return Err("NT symbol not found".to_string());
        };
        let nt_fn: NtProcessControlFn = std::mem::transmute(func_ptr);

        let handle = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid);
        if handle.is_null() {
            return Err("Процесс уже завершён или нет доступа".to_string());
        }

        let status = nt_fn(handle);
        CloseHandle(handle);

        if status == 0 {
            Ok(())
        } else {
            Err(format!("NTSTATUS 0x{:08X}", status as u32))
        }
    }
}

pub fn terminate_process_by_pid(pid: u32) -> Result<(), String> {
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if handle.is_null() {
            return Err("Процесс уже завершён или нет доступа".to_string());
        }
        let ok = TerminateProcess(handle, 1);
        CloseHandle(handle);

        if ok != 0 {
            Ok(())
        } else {
            Err("TerminateProcess failed".to_string())
        }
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
