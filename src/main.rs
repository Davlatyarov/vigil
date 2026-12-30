#![windows_subsystem = "windows"]

mod advice;
mod audit;
mod autostart;
mod canary;
mod canvas;
mod clipper;
mod config;
mod decoys;
mod browser_guard;
mod filetrace;
mod folders;
mod gui;
mod incidents;
mod instant;
mod lang;
mod ledger;
mod monitor;
mod report;
mod responder;
mod sacl;
mod setup;
mod signature;
mod state;
mod storage;
mod tray;
mod update;

use crate::autostart::{
    finish_admin_autostart, install_dir, is_admin_autostart_enabled, migrate_legacy_autostart,
    prepare_admin_autostart, remove_admin_autostart, run_admin_task, set_autostart,
};
use crate::canary::deploy_and_collect_targets;
use crate::config::{GuardConfig, ResponseMode};
use crate::decoys::Homes;
use crate::gui::{create_and_run_gui, WM_APP_SHOW_WINDOW};
use crate::instant::InstantGuard;
use crate::browser_guard::BrowserGuard;
use crate::lang::Lang;
use crate::filetrace::{FileTrace, WatchList};
use crate::monitor::{is_process_elevated, poll_open_files, BrowserPoll, KernelAuditWatcher};
use crate::responder::IncidentResponder;
use crate::state::{wide_null, wide_text, AppContext};
use crate::tray::{init_system_tray, send_tray_notification};
use anyhow::{Context, Result};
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
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, MessageBoxW, PostMessageW, MB_ICONERROR, WM_CLOSE,
};

fn main() {
    if let Err(e) = run() {
        // There is no console: without this the program would just not appear.
        if !std::env::args().any(|arg| arg == "--self-test") {
            show_error(&format!("Vigil не запустился или не выполнил команду.\n\n{e:#}"));
        }
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }

    // Until the settings are read.
    Lang::of_windows().use_it();
    let base_dir = detect_app_base_dir();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() && setup::should_offer(&base_dir) {
        return setup::offer();
    }

    let mut config_path: Option<PathBuf> = None;
    let mut mode_override: Option<ResponseMode> = None;
    let mut autostart_cmd: Option<String> = None;
    let mut for_user: Option<String> = None;
    let mut start_in_background = false;
    let mut elevated_relaunch = false;
    let mut run_self_test = false;
    let mut setup_cmd: Option<&str> = None;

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
            "--for-user" if i + 1 < args.len() => {
                for_user = Some(args[i + 1].clone());
                i += 1;
            }
            "--background" => {
                start_in_background = true;
            }
            "--elevated-relaunch" => {
                elevated_relaunch = true;
            }
            cmd @ ("--setup" | "--update" | "--uninstall" | "--uninstall-now") => {
                setup_cmd = Some(cmd);
            }
            "--self-test" => {
                run_self_test = true;
            }
            _ => {}
        }
        i += 1;
    }

    match setup_cmd {
        Some("--setup") => return install(for_user.as_deref()),
        Some("--update") => return install_update(for_user.as_deref()),
        Some("--uninstall") => return setup::offer_removal(),
        Some(_) => return uninstall(for_user.as_deref()),
        None => {}
    }
    // The installed copy can neither read nor write its settings without admin rights.
    if setup::is_installed_copy(&base_dir) {
        if is_process_elevated() {
            let _ = setup::close_to_others(&base_dir);
        } else {
            if post_to_running_window(WM_APP_SHOW_WINDOW, 0)
                || is_admin_autostart_enabled() && start_admin_task(start_in_background)
            {
                return Ok(());
            }
            return setup::run_elevated("--elevated-relaunch");
        }
    }

    folders::tidy(&base_dir)?;
    let resolved_config_path = config_path.unwrap_or_else(|| folders::settings(&base_dir));
    let mut cfg = GuardConfig::load_or_create(&resolved_config_path)?;
    cfg.language.use_it();
    if let Some(m) = mode_override {
        cfg.response_mode = m;
        let _ = cfg.save(&resolved_config_path);
    }

    if let Some(cmd) = autostart_cmd {
        match cmd.as_str() {
            "on" | "enable" => set_autostart(true, cfg.response_mode)?,
            "off" | "disable" => set_autostart(false, cfg.response_mode)?,
            "admin-on" | "admin-off" => {
                return if cmd == "admin-off" {
                    remove_admin_autostart()
                } else {
                    install_admin_autostart(&cfg, &base_dir, for_user.as_deref())
                };
            }
            _ => {}
        }
        return Ok(());
    }

    if run_self_test {
        let targets = deploy_and_collect_targets(&cfg, &base_dir)?;
        return execute_self_test(&base_dir, &mut cfg, &targets);
    }

    if elevated_relaunch {
        wait_for_previous_instance();
    }

    let Some(_singleton_guard) = acquire_singleton_mutex() else {
        // Bring already-running Vigil window to front
        post_to_running_window(WM_APP_SHOW_WINDOW, 0);
        return Ok(());
    };

    // Started by hand while admin autostart is set up: start the elevated copy instead.
    if !elevated_relaunch && !is_process_elevated() && is_admin_autostart_enabled() {
        drop(_singleton_guard);
        if start_admin_task(start_in_background) {
            return Ok(());
        }
        // The task did not come up: better to run without admin rights than not at all.
        return run_guard(base_dir, resolved_config_path, cfg, start_in_background);
    }

    run_guard_locked(
        _singleton_guard,
        base_dir,
        resolved_config_path,
        cfg,
        start_in_background,
    )
}

fn run_guard(
    base_dir: PathBuf,
    config_path: PathBuf,
    cfg: GuardConfig,
    start_in_background: bool,
) -> Result<()> {
    match acquire_singleton_mutex() {
        Some(guard) => {
            run_guard_locked(guard, base_dir, config_path, cfg, start_in_background)
        }
        None => Ok(()),
    }
}

fn run_guard_locked(
    _singleton_guard: MutexGuard,
    base_dir: PathBuf,
    resolved_config_path: PathBuf,
    mut cfg: GuardConfig,
    start_in_background: bool,
) -> Result<()> {
    let load_warning = cfg.load_warning.take();
    migrate_legacy_autostart(cfg.response_mode);
    // Only now that no other copy is running: it has decoys of its own.
    let targets = deploy_and_collect_targets(&cfg, &base_dir)?;

    let ctx = AppContext::new(base_dir, resolved_config_path, cfg, targets);

    // Initialize Windows 11 system tray icon
    let _tray_hwnd = init_system_tray(Arc::clone(&ctx))?;

    if let Some(text) = load_warning {
        // Shown even if notifications are off: the settings may have changed.
        send_tray_notification(&ctx, "Файл настроек был повреждён", &text, true);
    }

    // Spawn background real-time Canary & Telegram monitor thread
    let monitor_ctx = Arc::clone(&ctx);
    let monitor_thread = thread::spawn(move || {
        run_protection_worker(monitor_ctx);
    });

    let update_ctx = Arc::clone(&ctx);
    thread::spawn(move || update::keep_up_to_date(&update_ctx));

    // Run modern dark GUI Control Center window & Win32 message pump
    create_and_run_gui(Arc::clone(&ctx), start_in_background)?;

    ctx.running.store(false, Ordering::SeqCst);
    let _ = monitor_thread.join();
    Ok(())
}

/// Starts the installed copy through its task and, unless in the background, shows its window.
fn start_admin_task(in_background: bool) -> bool {
    run_admin_task().is_ok()
        && (0..50).any(|_| {
            thread::sleep(Duration::from_millis(100));
            in_background || post_to_running_window(WM_APP_SHOW_WINDOW, 0)
        })
}

/// Returns `false` if no Vigil window exists.
fn post_to_running_window(msg: u32, wparam: usize) -> bool {
    unsafe {
        let cls = wide_null("FalconGuardTacticalWindow");
        let hwnd = FindWindowW(cls.as_ptr(), std::ptr::null());
        !hwnd.is_null() && PostMessageW(hwnd, msg, wparam, 0) != 0
    }
}

/// Gives the previous instance up to 8 s to release the singleton mutex.
fn wait_for_previous_instance() -> bool {
    for _ in 0..80 {
        if can_probe_mutex_free() {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    false
}

fn install_admin_autostart(
    cfg: &GuardConfig,
    base_dir: &Path,
    for_user: Option<&str>,
) -> Result<()> {
    prepare_admin_autostart(cfg, base_dir, for_user)?;
    // 999 = really exit, do not hide in the tray.
    post_to_running_window(WM_CLOSE, 999);
    if !wait_for_previous_instance() {
        anyhow::bail!("Автозапуск настроен, но прежняя копия Vigil не закрылась. Перезагрузите компьютер.");
    }
    finish_admin_autostart()?;
    setup::register()
}

/// The elevated half of the installation started by `setup::offer`.
fn install(for_user: Option<&str>) -> Result<()> {
    let mut cfg = GuardConfig::default();
    cfg.welcome_shown = false;
    install_admin_autostart(&cfg, &install_dir(), for_user)?;
    for _ in 0..100 {
        if post_to_running_window(WM_APP_SHOW_WINDOW, 0) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    anyhow::bail!("Vigil установлен, но не запустился. Откройте его из меню «Пуск».")
}

/// Started by the running copy, which has downloaded and checked this one. Shows no window.
fn install_update(for_user: Option<&str>) -> Result<()> {
    if !is_process_elevated() || !folders::is_in_use(&install_dir()) {
        anyhow::bail!("Обновлять нечего: Vigil не установлен.");
    }
    install_admin_autostart(&GuardConfig::default(), &install_dir(), for_user)?;
    for _ in 0..3 {
        if window_appears() {
            return Ok(());
        }
        // The task may still have counted as running.
        let _ = run_admin_task();
    }
    anyhow::bail!("Vigil установлен, но не запустился. Откройте его из меню «Пуск».")
}

/// Waits up to 5 s for the window of the installed copy, hidden or not.
fn window_appears() -> bool {
    (0..50).any(|_| {
        thread::sleep(Duration::from_millis(100));
        unsafe { !FindWindowW(wide_null("FalconGuardTacticalWindow").as_ptr(), std::ptr::null()).is_null() }
    })
}

fn uninstall(for_user: Option<&str>) -> Result<()> {
    setup::check_user(for_user)?;
    if !is_process_elevated() {
        anyhow::bail!("Для удаления нужны права администратора.");
    }
    post_to_running_window(WM_CLOSE, 999);
    if !wait_for_previous_instance() {
        anyhow::bail!("Vigil не закрылся, поэтому ничего не удалено. Перезагрузите компьютер и попробуйте снова.");
    }
    let problems = setup::remove_everything(Homes::of_this_user);
    if problems.is_empty() {
        setup::inform("Vigil удалён.");
        Ok(())
    } else {
        anyhow::bail!("Vigil удалён, но не удалось убрать: {}.", problems.join(", "))
    }
}

fn show_error(text: &str) {
    let text = wide_text(text);
    let title = wide_null("Vigil");
    unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_ICONERROR);
    }
}

/// Asking Windows who has the guarded files open is by far the most expensive thing Vigil does, about
/// 40 ms of processor time. It only matters for what the audit log and the kernel's reports miss,
/// so it is done seldom while both are known to work, and all the time while the log does not.
fn pause_between_polls(audit_covers: bool, trace_hears: bool) -> Duration {
    match (audit_covers, trace_hears) {
        (true, true) => Duration::from_secs(10),
        (true, false) => Duration::from_secs(1),
        (false, _) => Duration::ZERO,
    }
}

fn run_protection_worker(ctx: Arc<AppContext>) {
    let mut responder = IncidentResponder::new(Some(Arc::clone(&ctx)));

    let init_cfg = ctx.config.read().unwrap().clone();
    let init_targets = ctx.targets.read().unwrap().clone();
    let mut kernel_audit = KernelAuditWatcher::initialize(&init_cfg, &init_targets, &ctx.base_dir);
    let mut audit_wanted = init_cfg.use_kernel_audit_when_elevated;
    ctx.kernel_audit_active
        .store(kernel_audit.is_active(), Ordering::Relaxed);

    // Hears of reads at once and reacts in its own thread; the audit log comes a second later.
    let start_trace = |cfg: &GuardConfig, targets: &crate::canary::WatchedTargets, responder: &IncidentResponder, guard: Option<&InstantGuard>| {
        let (ctx, mut responder) = (Arc::clone(&ctx), responder.clone());
        let (settings, warner, mut browsers) = (Arc::clone(&ctx), responder.clone(), BrowserGuard::new());
        FileTrace::start(
            filetrace::SESSION,
            WatchList::new(cfg, targets),
            Box::new(move |pid, path, of_app| {
                let cfg = ctx.config.read().unwrap().clone();
                responder.evaluate_and_respond(&cfg, pid, None, path, "FileTrace", of_app);
            }),
            Box::new(move |event| {
                if browsers.concerns(event) {
                    let cfg = settings.config.read().unwrap().clone();
                    browsers.look_at(&cfg, event, &warner);
                }
            }),
            guard.map(InstantGuard::reports),
        )
    };
    let start_guard = |responder: &IncidentResponder| {
        let (settings, watcher) = (Arc::clone(&ctx), responder.clone());
        let (ctx, responder) = (Arc::clone(&ctx), responder.clone());
        InstantGuard::start(
            Box::new(move |pid, path| watcher.suspect_at_decoy(&settings.config.read().unwrap(), pid, path)),
            Arc::new(move |pid, path| {
                let cfg = ctx.config.read().unwrap().clone();
                responder.clone().evaluate_and_respond(&cfg, pid, None, path, "InstantFreeze", false);
            }),
        )
    };
    let mut guard: Option<InstantGuard> = None;
    const TRACE_RETRY: Duration = Duration::from_secs(30);
    let mut trace: Option<FileTrace> = None;
    let mut trace_started: Option<Instant> = None;

    const APP_CHECK_INTERVAL: Duration = Duration::from_secs(1);
    let mut last_poll: Option<Instant> = None;
    let mut last_app_check: Option<Instant> = None;
    let mut browser_poll = BrowserPoll::default();
    let learner = Arc::clone(&ctx);
    thread::spawn(move || learn_publishers(&learner));
    let mut last_file_list = Some(Instant::now());
    // Whether the guarded folders exist is asked on the disk, too much for every pass.
    const SYNC_INTERVAL: Duration = Duration::from_secs(1);
    let mut last_sync: Option<Instant> = None;
    let is_due = |last: Option<Instant>, interval: Duration| {
        last.map_or(true, |at| at.elapsed() >= interval)
    };

    while ctx.running.load(Ordering::Relaxed) {
        let current_cfg = ctx.config.read().unwrap().clone();
        if current_cfg.use_kernel_audit_when_elevated != audit_wanted {
            audit_wanted = current_cfg.use_kernel_audit_when_elevated;
            kernel_audit.shut_down();
            let targets = ctx.targets.read().unwrap().clone();
            kernel_audit = KernelAuditWatcher::initialize(&current_cfg, &targets, &ctx.base_dir);
            ctx.kernel_audit_active
                .store(kernel_audit.is_active(), Ordering::Relaxed);
        }
        if current_cfg.protection_enabled {
            let use_audit =
                kernel_audit.is_active() && current_cfg.use_kernel_audit_when_elevated;
            let audit_covers = use_audit && kernel_audit.covers_everything();
            let trace_hears = trace.as_ref().is_some_and(FileTrace::hears);
            // The audit log and the kernel's reports go by folder; only the polling needs the files.
            let list_age = Duration::from_secs(if audit_covers && trace_hears { 30 } else { 10 });
            if is_due(last_file_list, list_age) {
                last_file_list = Some(Instant::now());
                ctx.refresh_targets();
            }
            let targets = ctx.targets.read().unwrap().clone();

            if is_due(last_poll, pause_between_polls(audit_covers, trace_hears)) {
                last_poll = Some(Instant::now());
                let check_apps = is_due(last_app_check, APP_CHECK_INTERVAL);
                if check_apps {
                    last_app_check = last_poll;
                }
                poll_open_files(
                    &current_cfg,
                    // Asking who uses a decoy would break the lock on it.
                    if guard.is_some() { &[] } else { targets.canary_files.as_slice() },
                    &targets.protected_groups,
                    &mut responder,
                    check_apps,
                );
            }
            browser_poll.run_if_due(
                &current_cfg,
                &targets,
                &mut responder,
                use_audit && kernel_audit.covers_browsers(),
            );

            let wants_guard =
                current_cfg.instant_freeze && current_cfg.response_for(false) != ResponseMode::Alert;
            if !use_audit || trace.as_ref().is_some_and(FileTrace::is_dead) {
                // Without the reports nobody may be made to wait.
                guard = None;
                trace = None;
            }
            if trace.is_some() && wants_guard != guard.is_some() {
                (guard, trace, trace_started) = (None, None, None);
            }
            if use_audit {
                let sync = is_due(last_sync, SYNC_INTERVAL);
                match &trace {
                    Some(trace) if sync => trace.watch(WatchList::new(&current_cfg, &targets)),
                    None if is_due(trace_started, TRACE_RETRY) => {
                        trace_started = Some(Instant::now());
                        guard = if wants_guard { start_guard(&responder) } else { None };
                        trace = start_trace(&current_cfg, &targets, &responder, guard.as_ref());
                        if trace.is_none() {
                            guard = None;
                        }
                    }
                    _ => {}
                }
                // Before the first report nobody may be made to wait either.
                if let Some(guard) = guard.as_ref().filter(|_| trace.as_ref().is_some_and(FileTrace::hears)) {
                    guard.watch(&targets.canary_files);
                }
                if sync {
                    last_sync = Some(Instant::now());
                    kernel_audit.sync_watched_prefixes(&current_cfg, &targets);
                }
                kernel_audit.poll_security_events(&current_cfg, &mut responder);
            }
        } else if guard.is_some() {
            (guard, trace, trace_started) = (None, None, None);
        }

        let sleep_ms = current_cfg.poll_interval_ms.clamp(60, 1000);
        // When Windows' audit is live we have just drained its signal above, so waiting on it now
        // wakes us the moment a new guarded read is reported — in milliseconds, not after the whole
        // poll delay. Without audit, a plain sleep.
        let audit_live = current_cfg.protection_enabled
            && kernel_audit.is_active()
            && current_cfg.use_kernel_audit_when_elevated;
        if audit_live {
            kernel_audit.wait_for_events(Duration::from_millis(sleep_ms));
        } else {
            thread::sleep(Duration::from_millis(sleep_ms));
        }
    }
    drop(guard);
    drop(trace);
    kernel_audit.shut_down();
}

/// Notes who signed the allowed programs, now and whenever new ones are added, and looks for
/// messengers in unusual places. In its own thread,
/// because reading large programs takes a while.
fn learn_publishers(ctx: &AppContext) {
    let mut again = true;
    let mut seen = Vec::new();
    let mut warned = Vec::new();
    while ctx.running.load(Ordering::Relaxed) {
        let cfg = ctx.config.read().unwrap().clone();
        let found = cfg.find_publishers(again);
        again = false;
        if !found.is_empty() {
            let mut cfg = ctx.config.write().unwrap();
            for (entry, names) in found {
                // The user may have decided about this program in the meantime.
                let known = cfg.publishers.entry(entry).or_default();
                if known.is_empty() {
                    *known = names;
                }
            }
            let _ = cfg.save(&ctx.config_path);
        }
        for second in 0..30 {
            if !ctx.running.load(Ordering::Relaxed) {
                return;
            }
            if second % 5 == 0 {
                guard_running_messengers(ctx, &mut seen, &mut warned);
            }
            thread::sleep(Duration::from_secs(1));
        }
    }
}

/// Telegram can lie in any folder. While it runs its folder is known, and gets guarded.
/// `seen`: programs already dealt with, because checking a signature takes a while. `warned`: those
/// the user left unguarded and has been told about; kept apart, so that they can be guarded again.
fn guard_running_messengers(ctx: &AppContext, seen: &mut Vec<PathBuf>, warned: &mut Vec<PathBuf>) {
    for exe in responder::running_messengers() {
        let (advice, unguarded) = {
            let cfg = ctx.config.read().unwrap();
            (cfg.how_to_guard_again(&exe), cfg.unguarded_session_of(&exe).is_some())
        };
        if let Some(advice) = advice {
            if !warned.contains(&exe) {
                warned.push(exe.clone());
                if config::is_telegram(&exe) {
                    let place = exe.parent().unwrap_or(&exe).display();
                    ctx.notify_once(&format!("unguarded {place}"), "Telegram работает без охраны", &format!("{place}\n{advice}"), true);
                }
            }
            // Once the user brings it back, it is to be looked at afresh.
            seen.retain(|known| known != &exe);
            continue;
        }
        if !unguarded || seen.contains(&exe) {
            continue;
        }
        seen.push(exe.clone());
        let place = exe.parent().unwrap_or(&exe).display().to_string();
        if !config::is_telegram(&exe) {
            ctx.notify_once(
                &format!("unsigned {place}"),
                "Копия Telegram без охраны",
                &format!("{place}\nНа ней нет подписи Telegram. Если вы ей доверяете, добавьте её на вкладке «Защита»."),
                true,
            );
            continue;
        }
        let added = {
            // The user may have changed the list in the meantime.
            let mut cfg = ctx.config.write().unwrap();
            let session = cfg.unguarded_session_of(&exe);
            let added = session.is_some_and(|session| cfg.guard_session(&exe, session));
            if added {
                let _ = cfg.save(&ctx.config_path);
            }
            added
        };
        if added {
            ctx.request_gui_repaint();
        }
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

    let decoy_target = targets.test_decoy().context("Все ловушки выключены")?;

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
        let count = poll_open_files(
            cfg,
            &targets.canary_files,
            &targets.protected_groups,
            &mut responder,
            true,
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
