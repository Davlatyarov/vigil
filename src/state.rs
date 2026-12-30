use crate::autostart::{current_user_sid, is_autostart_enabled, set_autostart};
use crate::decoys::Answer;
use crate::canary::{deploy_and_collect_targets, WatchedTargets};
use crate::clipper::ClipperShield;
use crate::config::GuardConfig;
use crate::incidents::IncidentStore;
use crate::monitor::is_process_elevated;
use crate::tray::send_tray_notification;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    LoadIconW, LoadImageW, SetForegroundWindow, ShowWindow, HICON, IDI_APPLICATION, IMAGE_ICON,
    LR_DEFAULTSIZE, LR_SHARED, SW_RESTORE, SW_SHOWNORMAL,
};

pub struct AppContext {
    pub running: AtomicBool,
    pub base_dir: PathBuf,
    pub config_path: PathBuf,
    pub config: RwLock<GuardConfig>,
    pub targets: RwLock<WatchedTargets>,
    pub incidents: Mutex<IncidentStore>,
    pub clipper: Arc<ClipperShield>,
    pub tray_hwnd: AtomicIsize,
    pub gui_hwnd: AtomicIsize,
    pub selected_incident_id: AtomicU64,
    pub is_elevated: bool,
    pub kernel_audit_active: AtomicBool,
    /// The user wants to know whether there is a new version, and what came of it.
    pub update_asked: AtomicBool,
    pub update_note: Mutex<String>,
    /// Changed decoys the user has been told about.
    told_changed: Mutex<Vec<PathBuf>>,
    /// Programs of our own checks. As long as we keep them, Windows gives their PIDs to nobody else.
    own_tests: Mutex<Vec<std::process::Child>>,
}

impl AppContext {
    pub fn new(
        base_dir: PathBuf,
        config_path: PathBuf,
        cfg: GuardConfig,
        targets: WatchedTargets,
    ) -> Arc<Self> {
        let incidents_path = cfg.resolved_incidents_file(&base_dir);
        let store = IncidentStore::load(&incidents_path);
        let first_id = store.records.first().map(|r| r.id).unwrap_or(0);

        Arc::new(Self {
            running: AtomicBool::new(true),
            base_dir,
            config_path,
            config: RwLock::new(cfg),
            targets: RwLock::new(targets),
            incidents: Mutex::new(store),
            clipper: Arc::new(ClipperShield::new()),
            tray_hwnd: AtomicIsize::new(0),
            gui_hwnd: AtomicIsize::new(0),
            selected_incident_id: AtomicU64::new(first_id),
            is_elevated: is_process_elevated(),
            kernel_audit_active: AtomicBool::new(false),
            update_asked: AtomicBool::new(false),
            update_note: Mutex::new("Новая версия ещё не искалась".to_string()),
            told_changed: Mutex::new(Vec::new()),
            own_tests: Mutex::new(Vec::new()),
        })
    }

    /// Starts the harmless program of a check.
    pub fn spawn_own_test(&self, args: &[&str]) {
        use std::os::windows::process::CommandExt;
        // Locked before it starts, so that it cannot be caught before we know it.
        let mut tests = self.own_tests.lock().unwrap();
        let child = Command::new("powershell.exe")
            .creation_flags(0x0800_0000)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        tests.extend(child);
    }

    /// Goes by the process itself and not by its name, which a thief could take as well.
    pub fn is_own_test(&self, pid: u32) -> bool {
        self.own_tests.lock().unwrap().iter().any(|child| child.id() == pid)
    }

    pub fn update_config<F: FnOnce(&mut GuardConfig)>(&self, mutator: F) {
        let updated_cfg = {
            let mut guard = self.config.write().unwrap();
            mutator(&mut guard);
            let _ = guard.save(&self.config_path);
            guard.clone()
        };

        if is_autostart_enabled() {
            let _ = set_autostart(true, updated_cfg.response_mode);
        }

        if let Ok(new_targets) = deploy_and_collect_targets(&updated_cfg, &self.base_dir) {
            if let Ok(mut t_guard) = self.targets.write() {
                *t_guard = new_targets;
            }
        }

        crate::tray::refresh_tray_tooltip(self);
        self.request_gui_repaint();
    }

    /// Finds files that appeared in the guarded folders since the last look, and puts back decoys
    /// that somebody deleted.
    pub fn refresh_targets(&self) {
        // Holding the settings keeps `update_config` from storing a newer list in between.
        let cfg = self.config.read().unwrap();
        if let Ok(targets) = deploy_and_collect_targets(&cfg, &self.base_dir) {
            *self.targets.write().unwrap() = targets;
        }
        drop(cfg);
        self.tell_about_changed_decoys();
    }

    /// If `exe` has moved into the folder of this decoy, which was meant for it, the folder is its
    /// own from now on. Whether `exe` can be believed is for the caller to decide.
    pub fn leave_folder_to_owner(&self, decoy: &Path, exe: &str) -> bool {
        let targets = self.targets.read().unwrap();
        let Some(folder) = crate::decoys::folder_owned_by(&targets.among_programs, decoy, exe) else {
            return false;
        };
        crate::decoys::give_up(&crate::folders::data(&self.base_dir).join(crate::ledger::FILE_NAME), folder);
        true
    }

    fn tell_about_changed_decoys(&self) {
        let changed = self.targets.read().unwrap().changed_decoys.clone();
        let new: Vec<PathBuf> = {
            let mut told = self.told_changed.lock().unwrap();
            let new = changed.iter().filter(|path| !told.contains(path)).cloned().collect();
            *told = changed;
            new
        };
        let Some(path) = new.first() else {
            return;
        };
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let text = match new.len() {
            1 => format!("Файл «{name}» кто-то изменил. Он пока охраняется. Откройте Vigil и ответьте, ваш ли это файл."),
            n => format!("Изменены ловушки: {n}, среди них «{name}». Они пока охраняются. Откройте Vigil и ответьте, ваши ли это файлы."),
        };
        self.notify_once(&format!("changed {}", path.display()), "Ловушку изменили", &text, true);
        self.request_gui_repaint();
    }

    /// Does what the user decided about a changed decoy; returns what to tell them.
    pub fn answer_changed_decoy(&self, path: &Path, answer: Answer) -> String {
        let done = crate::decoys::answer(&crate::folders::data(&self.base_dir).join(crate::ledger::FILE_NAME), path, answer);
        self.refresh_targets();
        match done {
            Ok(Some(now)) if answer == Answer::MineRename => {
                let name = now.file_name().unwrap_or_default().to_string_lossy().into_owned();
                format!("Файл теперь называется «{name}», на его месте новая ловушка")
            }
            Ok(Some(_)) => "Файл остался вашим, Vigil его больше не охраняет как ловушку".to_string(),
            Ok(None) => "Изменённый файл в корзине, ловушка снова на месте".to_string(),
            Err(e) => format!("Не получилось: {e}"),
        }
    }

    pub fn request_gui_repaint(&self) {
        let raw = self.gui_hwnd.load(Ordering::Relaxed);
        if raw != 0 {
            unsafe {
                crate::gui::refresh(raw as HWND);
            }
        }
    }

    pub fn show_main_window(&self) {
        let raw = self.gui_hwnd.load(Ordering::Relaxed);
        if raw != 0 {
            let hwnd = raw as HWND;
            unsafe {
                ShowWindow(hwnd, SW_RESTORE);
                ShowWindow(hwnd, SW_SHOWNORMAL);
                SetForegroundWindow(hwnd);
                crate::gui::refresh(hwnd);
            }
        }
    }

    /// For what is good to know but no reason to disturb the user again, even after a restart.
    pub fn notify_once(&self, key: &str, title: &str, body: &str, is_warning: bool) {
        {
            let mut cfg = self.config.write().unwrap();
            // Whoever switches notifications off does not want to get this one later either.
            if cfg.told.iter().any(|told| told == key) {
                return;
            }
            cfg.told.push(key.to_string());
            let _ = cfg.save(&self.config_path);
        }
        self.notify(title, body, is_warning);
    }

    pub fn notify(&self, title: &str, body: &str, is_warning: bool) {
        let enabled = self
            .config
            .read()
            .map(|c| c.enable_notifications)
            .unwrap_or(true);
        if enabled {
            send_tray_notification(self, title, body, is_warning);
        }
    }

    /// Spawns a safe simulated unauthorized reader process against one of the active decoy files
    /// so the user can test Vigil live from the GUI with one click.
    pub fn trigger_simulated_attack(self: &Arc<Self>) {
        // Ensure protection is enabled and at least one decoy exists
        let decoy_opt = {
            let targets = self.targets.read().unwrap();
            targets.test_decoy().cloned()
        };

        let Some(decoy_file) = decoy_opt else {
            send_tray_notification(
                self,
                "Все ловушки выключены",
                "Включите хотя бы одну на вкладке «Защита», страница «Ловушки и буфер».",
                true,
            );
            return;
        };

        let ctx = Arc::clone(self);
        std::thread::spawn(move || {
            let escaped = decoy_file.to_string_lossy().replace('\'', "''");
            let ps_cmd = format!(
                "$fs = [System.IO.File]::Open('{escaped}', [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite); \
                 Start-Sleep -Seconds 6; \
                 $fs.Close()"
            );

            ctx.spawn_own_test(&["-WindowStyle", "Hidden", "-NoProfile", "-NonInteractive", "-Command", &ps_cmd]);
        });
    }

    /// Relaunches Vigil with Administrator rights via Windows UAC (`runas`) to enable NTFS Kernel Audit.
    pub fn relaunch_as_admin(&self) {
        // Pass `--elevated-relaunch` so the new instance waits briefly for the old mutex to close
        if self.run_self_elevated("--elevated-relaunch") {
            self.running.store(false, Ordering::SeqCst);
            let gui = self.gui_hwnd.load(Ordering::Relaxed);
            if gui != 0 {
                unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW(
                        gui as HWND,
                        windows_sys::Win32::UI::WindowsAndMessaging::WM_CLOSE,
                        999, // force exit code
                        0,
                    );
                }
            }
        }
    }

    /// Turns the logon task on or off in a separate elevated process (UAC prompt).
    /// When turning on, that process also replaces this instance with the elevated one.
    pub fn request_admin_autostart(&self, enable: bool) -> bool {
        let Some(sid) = current_user_sid() else {
            return false;
        };
        let cmd = if enable { "admin-on" } else { "admin-off" };
        self.run_self_elevated(&format!("--autostart {cmd} --for-user {sid}"))
    }

    /// Returns `false` if the user declined the UAC prompt.
    fn run_self_elevated(&self, params: &str) -> bool {
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let clean_exe = exe.to_string_lossy().trim_start_matches(r"\\?\").to_string();
        let verb = wide_null("runas");
        let file = wide_null(&clean_exe);
        let dir = wide_null(&self.base_dir.to_string_lossy());
        let params = wide_null(params);
        let res = unsafe {
            ShellExecuteW(
                self.gui_hwnd.load(Ordering::Relaxed) as HWND,
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                dir.as_ptr(),
                SW_SHOWNORMAL,
            )
        };
        // ShellExecuteW returns > 32 on success
        res as isize > 32
    }
}

/// Loads the embedded brand icon (`RT_GROUP_ICON` ID = 1) from our own PE executable resources.
pub fn load_brand_icon(size: i32) -> HICON {
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let handle = LoadImageW(
            hinst,
            1usize as *const u16,
            IMAGE_ICON,
            size,
            size,
            if size == 0 {
                LR_DEFAULTSIZE | LR_SHARED
            } else {
                LR_SHARED
            },
        );
        if !handle.is_null() {
            handle as HICON
        } else {
            let fallback = LoadIconW(hinst, 1usize as *const u16);
            if !fallback.is_null() {
                fallback
            } else {
                LoadIconW(std::ptr::null_mut(), IDI_APPLICATION)
            }
        }
    }
}

pub fn reveal_in_explorer(file_path: &str) {
    let _ = Command::new("explorer.exe")
        .arg(format!("/select,\"{}\"", file_path))
        .spawn();
}

pub fn open_folder_in_explorer(folder_path: &std::path::Path) {
    let _ = Command::new("explorer.exe").arg(folder_path).spawn();
}

/// For texts that the user gets to see.
pub fn wide_text(s: &str) -> Vec<u16> {
    wide_null(&crate::lang::t(s))
}

pub fn wide_null(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

#[cfg(test)]
mod own_test_tests {
    use super::*;

    #[test]
    fn only_the_program_we_started_counts_as_our_check() {
        let dir = std::env::temp_dir().join(format!("vigil-own-test-{}", std::process::id()));
        let ctx = AppContext::new(dir.clone(), dir.join("config.toml"), GuardConfig::bare_for_tests(), Default::default());
        let args = ["-NoProfile", "-NonInteractive", "-Command", "exit"];
        let mut stranger = Command::new("powershell.exe").args(args).stdin(Stdio::null()).spawn().unwrap();
        ctx.spawn_own_test(&args);
        let ours = ctx.own_tests.lock().unwrap()[0].id();
        assert!(ctx.is_own_test(ours));
        assert!(!ctx.is_own_test(stranger.id()), "a program with the same name");
        let _ = stranger.wait();
        let _ = ctx.own_tests.lock().unwrap()[0].wait();
        assert!(ctx.is_own_test(ours), "late event from a check that is over");
    }
}
