#![windows_subsystem = "windows"]

mod autostart;
mod canary;
mod canvas;
mod clipper;
mod config;
mod gui;
mod incidents;
mod monitor;
mod responder;
mod state;
mod tray;

use crate::autostart::set_autostart;
use crate::canary::deploy_and_collect_targets;
use crate::config::{GuardConfig, ResponseMode};
use crate::gui::{create_and_run_gui, WM_APP_SHOW_WINDOW};
use crate::monitor::{poll_restart_manager, KernelAuditWatcher};
use crate::responder::IncidentResponder;
use crate::state::{wide_null, AppContext};
use crate::tray::init_system_tray;
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, FALSE, HANDLE};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW};

fn main() -> Result<()> {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }

    let base_dir = detect_app_base_dir();
    let args: Vec<String> = std::env::args().skip(1).collect();

    let mut config_path: Option<PathBuf> = None;
    let mut mode_override: Option<ResponseMode> = None;
    let mut autostart_cmd: Option<String> = None;
    let mut start_in_background = false;
    let mut elevated_relaunch = false;
    let mut run_self_test = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                config_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--mode" if i + 1 < args.len() => {
                mode_override = match args[i + 1].to_lowercase().as_str() {
                    "alert" => Some(ResponseMode::Alert),
                    "suspend" => Some(ResponseMode::Suspend),
                    "terminate" => Some(ResponseMode::Terminate),
                    _ => None,
                };
                i += 1;
            }
            "--autostart" if i + 1 < args.len() => {
                autostart_cmd = Some(args[i + 1].to_lowercase());
                i += 1;
            }
            "--background" => {
                start_in_background = true;
            }
            "--elevated-relaunch" => {
                elevated_relaunch = true;
            }
            "--self-test" => {
                run_self_test = true;
            }
            _ => {}
        }
        i += 1;
    }

    let resolved_config_path = config_path.unwrap_or_else(|| base_dir.join("config.toml"));
    let mut cfg = GuardConfig::load_or_create(&resolved_config_path)?;
    if let Some(m) = mode_override {
        cfg.response_mode = m;
        let _ = cfg.save(&resolved_config_path);
    }

    if let Some(cmd) = autostart_cmd {
        match cmd.as_str() {
            "on" | "enable" => set_autostart(true, cfg.response_mode)?,
            "off" | "disable" => set_autostart(false, cfg.response_mode)?,
            _ => {}
        }
        return Ok(());
    }

    let targets = deploy_and_collect_targets(&cfg, &base_dir)?;

    if run_self_test {
        return execute_self_test(&base_dir, &mut cfg, &targets);
    }

    if elevated_relaunch {
        // Allow previous non-elevated instance up to 1.5s to release singleton mutex
        for _ in 0..15 {
            if can_probe_mutex_free() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    let Some(_singleton_guard) = acquire_singleton_mutex() else {
        // Bring already-running CanaryGuard window to front
        unsafe {
            let cls = wide_null("FalconGuardTacticalWindow");
            let existing_hwnd = FindWindowW(cls.as_ptr(), std::ptr::null());
            if !existing_hwnd.is_null() {
                PostMessageW(existing_hwnd, WM_APP_SHOW_WINDOW, 0, 0);
            }
        }
        return Ok(());
    };

    let ctx = AppContext::new(base_dir, resolved_config_path, cfg, targets);

    // Initialize Windows 11 system tray icon
    let _tray_hwnd = init_system_tray(Arc::clone(&ctx), start_in_background)?;

    // Spawn background real-time Canary & Telegram monitor thread
    let monitor_ctx = Arc::clone(&ctx);
    let monitor_thread = thread::spawn(move || {
        run_protection_worker(monitor_ctx);
    });

    // Run modern dark GUI Control Center window & Win32 message pump
    create_and_run_gui(Arc::clone(&ctx), start_in_background)?;

    ctx.running.store(false, Ordering::SeqCst);
    let _ = monitor_thread.join();
    Ok(())
}

fn run_protection_worker(ctx: Arc<AppContext>) {
    let mut responder = IncidentResponder::new(Some(Arc::clone(&ctx)));

    let (init_cfg, init_root) = {
        let c = ctx.config.read().unwrap().clone();
        let r = ctx.targets.read().unwrap().canary_root.clone();
        (c, r)
    };
    let mut kernel_audit = KernelAuditWatcher::initialize(&init_cfg, &init_root);
    ctx.kernel_audit_active
        .store(kernel_audit.is_active(), Ordering::Relaxed);

    let mut tick: u64 = 0;

    while ctx.running.load(Ordering::Relaxed) {
        let current_cfg = ctx.config.read().unwrap().clone();
        if current_cfg.protection_enabled {
            let (canary_root, canary_files, protected_groups) = {
                let t = ctx.targets.read().unwrap();
                (
                    t.canary_root.clone(),
                    t.canary_files.clone(),
                    t.protected_groups.clone(),
                )
            };

            poll_restart_manager(
                &current_cfg,
                &canary_files,
                &protected_groups,
                &mut responder,
            );

            if kernel_audit.is_active()
                && current_cfg.use_kernel_audit_when_elevated
                && tick % 4 == 0
            {
                kernel_audit.sync_watched_prefixes(&current_cfg, &canary_root);
                kernel_audit.poll_security_events(&current_cfg, &mut responder);
            }
        }

        tick = tick.wrapping_add(1);
        let sleep_ms = current_cfg.poll_interval_ms.clamp(60, 1000);
        thread::sleep(Duration::from_millis(sleep_ms));
    }
}

fn detect_app_base_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        let clean_exe = PathBuf::from(exe.to_string_lossy().trim_start_matches(r"\\?\"));
        if let Some(exe_dir) = clean_exe.parent() {
            if let Some(target_dir) = exe_dir.parent() {
                if target_dir
                    .file_name()
                    .map(|n| n.eq_ignore_ascii_case("target"))
                    .unwrap_or(false)
                {
                    if let Some(project_root) = target_dir.parent() {
                        if project_root.join("Cargo.toml").exists() {
                            return project_root.to_path_buf();
                        }
                    }
                }
            }
            return exe_dir.to_path_buf();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

struct MutexGuard(HANDLE);
impl Drop for MutexGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() {
                CloseHandle(self.0);
            }
        }
    }
}

fn acquire_singleton_mutex() -> Option<MutexGuard> {
    unsafe {
        let name = wide_null("Local\\FalconGuardSingletonMutex");
        let handle = CreateMutexW(std::ptr::null(), FALSE, name.as_ptr());
        if handle.is_null() {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(handle);
            return None;
        }
        Some(MutexGuard(handle))
    }
}

fn can_probe_mutex_free() -> bool {
    acquire_singleton_mutex().is_some()
}

fn execute_self_test(
    base_dir: &Path,
    cfg: &mut GuardConfig,
    targets: &crate::canary::WatchedTargets,
) -> Result<()> {
    cfg.protection_enabled = true;
    cfg.response_mode = ResponseMode::Terminate;
    cfg.log_file = cfg.resolved_log_file(base_dir);

    let decoy_target: &Path = targets
        .canary_files
        .iter()
        .find(|p| p.to_string_lossy().contains("Telegram_Profile_Decoy"))
        .or_else(|| targets.canary_files.first())
        .expect("At least one decoy file must exist");

    let escaped = decoy_target.to_string_lossy().replace('\'', "''");
    let ps_cmd = format!(
        "$fs = [System.IO.File]::Open('{escaped}', [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite); \
         Start-Sleep -Seconds 8; \
         $fs.Close()"
    );

    use std::os::windows::process::CommandExt;
    let mut dummy_child = Command::new("powershell.exe")
        .creation_flags(0x0800_0000)
        .args([
            "-WindowStyle",
            "Hidden",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &ps_cmd,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let mut responder = IncidentResponder::new(None);
    let start = Instant::now();
    let mut detected = false;

    while start.elapsed() < Duration::from_secs(6) {
        let count = poll_restart_manager(
            cfg,
            &targets.canary_files,
            &targets.protected_groups,
            &mut responder,
        );
        if count > 0 {
            detected = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    let _ = dummy_child.wait();

    if detected {
        Ok(())
    } else {
        let _ = dummy_child.kill();
        anyhow::bail!("Self-test timeout")
    }
}
