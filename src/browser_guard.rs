//! Notices thieves that let the browser itself hand over its data. Its files are then read by the
//! browser, which is allowed to, so what counts is who starts it, how, and who opens its memory.
//! An unknown program that starts it in secret or takes control of it is stopped. In all other cases
//! Vigil only warns: programs may have honest reasons.

use crate::canary::clean_win_path;
use crate::config::{is_admin_only, GuardConfig};
use crate::responder::{query_process_identity, running_processes, IncidentResponder};
use crate::signature::{self, Signature};
use crate::state::wide_null;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, FALSE, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
};
use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

/// What the kernel tells about processes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ProcessEvent {
    Started { by: u32, pid: u32 },
    Opened { by: u32, target: u32, access: u32 },
}

/// Cheap first look; the rules of the settings decide.
const PROGRAMS: [&str; 7] =
    ["chrome.exe", "msedge.exe", "brave.exe", "browser.exe", "opera.exe", "firefox.exe", "vivaldi.exe"];

#[derive(Default)]
pub struct BrowserGuard {
    /// Running browsers with their programs, in lower case.
    browsers: HashMap<u32, String>,
    /// Programs that may open the memory of a browser.
    cleared: HashSet<u32>,
}

impl BrowserGuard {
    pub fn new() -> Self {
        let mut guard = Self::default();
        for (pid, _, name) in running_processes() {
            if PROGRAMS.contains(&name.as_str()) {
                guard.note(pid);
            }
        }
        guard
    }

    fn note(&mut self, pid: u32) -> Option<String> {
        let path = query_process_identity(pid)?.0.to_lowercase();
        PROGRAMS.contains(&path.rsplit('\\').next()?).then(|| self.browsers.insert(pid, path.clone()));
        self.browsers.get(&pid).cloned()
    }

    /// Whether `event` is worth a closer look, which needs the settings.
    pub fn concerns(&mut self, event: ProcessEvent) -> bool {
        match event {
            ProcessEvent::Started { pid, .. } => {
                // Windows uses numbers again.
                self.cleared.remove(&pid);
                self.browsers.remove(&pid);
                self.note(pid).is_some()
            }
            ProcessEvent::Opened { by, target, access } => {
                access & (PROCESS_VM_READ | PROCESS_VM_WRITE) != 0
                    && by != target
                    && self.browsers.contains_key(&target)
                    && !self.cleared.contains(&by)
            }
        }
    }

    pub fn look_at(&mut self, cfg: &GuardConfig, event: ProcessEvent, responder: &IncidentResponder) {
        let (by, pid) = match event {
            ProcessEvent::Started { by, pid } => (by, pid),
            ProcessEvent::Opened { by, target, .. } => (by, target),
        };
        let guarded = self
            .browsers
            .get(&pid)
            .filter(|_| cfg.protection_enabled)
            .and_then(|browser| Some((browser.clone(), cfg.data_of_browser(browser)?.to_path_buf())));
        let Some((browser, profiles)) = guarded else {
            // An antivirus opens a browser thousands of times: look at it once.
            if matches!(event, ProcessEvent::Opened { .. })
                && query_process_identity(by).is_none_or(|(path, _)| is_admin_only(&path.to_lowercase()))
            {
                self.cleared.insert(by);
            }
            return;
        };
        let actor = query_process_identity(by).map(|(path, _)| path.to_lowercase());
        // The browser itself, its updater, and what the user trusts.
        if actor.as_ref().is_some_and(|a| cfg.is_globally_trusted(a) || cfg.data_of_browser(a) == Some(&profiles)) {
            self.cleared.insert(by);
            return;
        }
        let known = actor.as_ref().is_none_or(|a| is_known(a));
        let (detector, (what, grave)) = match event {
            ProcessEvent::Opened { .. } if known => {
                self.cleared.insert(by);
                return;
            }
            ProcessEvent::Opened { .. } => ("BrowserMemory", ("Неизвестная программа открыла память браузера", false)),
            ProcessEvent::Started { .. } => {
                let Some(what) = start_of(pid).and_then(|start| start.suspicion(known, &profiles)) else {
                    return;
                };
                ("BrowserStart", what)
            }
        };
        if grave && !known {
            responder.stop(cfg, by, detector, Path::new(&browser), what);
        } else {
            responder.warn(cfg, by, detector, Path::new(&browser), what);
        }
    }
}

/// Installed or signed. The helpers of .NET are signed too, but thieves like to hide in them.
fn is_known(exe_lower: &str) -> bool {
    !exe_lower.contains(r"\microsoft.net\")
        && (is_admin_only(exe_lower) || matches!(signature::check(exe_lower), Signature::Valid(_)))
}

/// How a browser was started.
#[derive(Default, Debug)]
struct Start {
    /// Without the program itself.
    args: Vec<String>,
    /// The window is hidden, or on a desktop that the user does not see.
    hidden: bool,
}

impl Start {
    /// What is wrong with it, and whether there is hardly an honest reason for it.
    fn suspicion(&self, starter_is_known: bool, profiles: &Path) -> Option<(&'static str, bool)> {
        // Firefox writes its options with one dash, and what they are set to as the next word.
        let name_of = |arg: &'_ str| arg.trim_start_matches('-').split('=').next().unwrap_or("").to_lowercase();
        let value = |name: &str| self.args.iter().find_map(|arg| arg.strip_prefix(name)?.strip_prefix('='));
        let takes_next = |arg: &str| arg.starts_with('-') && matches!(name_of(arg).as_str(), "profile" | "p");
        let firefox_profile = self
            .args
            .windows(2)
            .find(|two| two[0].starts_with('-') && name_of(&two[0]) == "profile")
            .map(|two| two[1].as_str());
        // With a folder of its own it does not get at the user's data. The folder may be a link.
        let elsewhere = value("--user-data-dir").or(firefox_profile).is_some_and(|dir| {
            let real = |dir: &Path| {
                let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
                PathBuf::from(clean_win_path(&dir).to_string_lossy().to_lowercase())
            };
            !real(Path::new(dir)).starts_with(real(profiles))
        });
        // Helpers of a browser that is already running.
        if elsewhere || value("--type").is_some() {
            return None;
        }
        let has = |name: &str| self.args.iter().any(|arg| arg.starts_with('-') && name_of(arg) == name);
        if ["remote-debugging-port", "remote-debugging-pipe", "marionette"].into_iter().any(has) {
            return Some(("Браузер запущен так, что им можно управлять извне", true));
        }
        if starter_is_known {
            return None;
        }
        let off_screen = value("--window-position").is_some_and(|at| {
            at.split(',').filter_map(|n| n.trim().parse::<i32>().ok()).any(|n| n <= -1000)
        });
        if self.hidden || has("headless") || off_screen {
            return Some(("Неизвестная программа тайно запустила браузер", true));
        }
        // Programs do open web pages.
        let opens_page = self
            .args
            .iter()
            .enumerate()
            .any(|(i, arg)| !arg.starts_with('-') && !(i > 0 && takes_next(&self.args[i - 1])));
        (!opens_page).then_some(("Неизвестная программа запустила браузер", false))
    }
}

/// Reads from the new process how it was started.
fn start_of(pid: u32) -> Option<Start> {
    type Query = unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;
    unsafe {
        let query: Query = std::mem::transmute(GetProcAddress(
            GetModuleHandleW(wide_null("ntdll.dll").as_ptr()),
            c"NtQueryInformationProcess".as_ptr().cast(),
        )?);
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if handle.is_null() {
            return None;
        }
        // PROCESS_BASIC_INFORMATION: the second field is the address of the PEB.
        let mut basic = [0u64; 6];
        let ok = query(handle, 0, basic.as_mut_ptr().cast(), size_of::<[u64; 6]>() as u32, std::ptr::null_mut());
        let start = if ok == 0 { read_start(handle, basic[1]) } else { None };
        CloseHandle(handle);
        start
    }
}

unsafe fn read_start(process: HANDLE, peb: u64) -> Option<Start> {
    unsafe fn read<T: Copy>(process: HANDLE, at: u64) -> Option<T> {
        let mut value: T = zeroed();
        let ok = ReadProcessMemory(process, at as *const _, (&mut value as *mut T).cast(), size_of::<T>(), std::ptr::null_mut());
        (at != 0 && ok != 0).then_some(value)
    }
    let text = |at: u64| -> Option<String> {
        let len = read::<u16>(process, at)? as usize;
        let mut units = vec![0u16; len / 2];
        let from = read::<u64>(process, at + 8)?;
        let ok = len == 0
            || ReadProcessMemory(process, from as *const _, units.as_mut_ptr().cast(), len, std::ptr::null_mut()) != 0;
        ok.then(|| String::from_utf16_lossy(&units))
    };
    // RTL_USER_PROCESS_PARAMETERS
    let params: u64 = read(process, peb + 0x20)?;
    const USES_SHOW_WINDOW: u32 = 1;
    let flags: u32 = read(process, params + 0xA4)?;
    let show: u32 = read(process, params + 0xA8)?;
    let desktop = text(params + 0xC0).unwrap_or_default().trim_end_matches('\0').to_lowercase();
    let desktop = desktop.rsplit('\\').next().unwrap_or("");
    Some(Start {
        args: split(&text(params + 0x70)?),
        hidden: flags & USES_SHOW_WINDOW != 0 && show == 0 || !matches!(desktop, "" | "default"),
    })
}

fn split(command_line: &str) -> Vec<String> {
    unsafe {
        let mut count = 0;
        let list = CommandLineToArgvW(wide_null(command_line).as_ptr(), &mut count);
        if list.is_null() {
            return Vec::new();
        }
        let args = std::slice::from_raw_parts(list, count as usize).iter().skip(1).map(|&arg| {
            let len = (0..).take_while(|&i| *arg.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(arg, len))
        });
        let args = args.collect();
        LocalFree(list.cast());
        args
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_programs_are_looked_at_once() {
        let mut guard = BrowserGuard::default();
        guard.browsers.insert(1, r"c:\x\brave.exe".into());
        let event = ProcessEvent::Opened { by: 4, target: 1, access: PROCESS_VM_READ };
        assert!(guard.concerns(event));
        guard.look_at(&GuardConfig::bare_for_tests(), event, &IncidentResponder::new(None));
        assert!(!guard.concerns(event));
    }
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    #[test]
    fn tells_a_thief_from_a_program_that_opens_a_page() {
        let profiles = Path::new(r"C:\Users\x\AppData\Local\Google\Chrome\User Data");
        let judge = |line: &str, hidden, known| {
            Start { args: split(&format!("\"C:\\a b\\chrome.exe\" {line}")), hidden }.suspicion(known, profiles).is_some()
        };
        let own = r#"--user-data-dir="C:\Users\x\AppData\Local\Google\Chrome\User Data""#;
        // Thieves, even when they start it through a tool of Windows.
        assert!(judge("--remote-debugging-port=9222 --headless", true, true));
        assert!(judge(&format!("--remote-debugging-pipe {own}"), false, true));
        assert!(judge("--window-position=-2400,-2400 https://example.com", false, false));
        assert!(judge("https://example.com", true, false));
        assert!(judge("--headless=new --profile-directory=Default https://example.com", false, false));
        assert!(judge("", false, false));
        assert!(judge("-headless https://example.com", false, false));
        assert!(judge("--marionette -P default", false, true));
        assert!(judge("-P default", false, false));
        // Others.
        assert!(!judge("https://example.com", false, false));
        assert!(!judge("--single-argument https://example.com", false, false));
        assert!(!judge("", false, true));
        assert!(!judge("--no-startup-window", true, true));
        assert!(!judge(r"--remote-debugging-port=9222 --user-data-dir=C:\temp\robot", true, false));
        assert!(!judge("--type=renderer", true, false));
        assert!(!judge("-osint -url https://example.com", false, false));
        assert!(!judge(r"-profile C:\temp\robot -headless --marionette", true, false));
        // What gets a program stopped, and what only a warning.
        let grave = |line: &str, hidden| Start { args: split(&format!("chrome.exe {line}")), hidden }.suspicion(false, profiles).unwrap().1;
        assert!(grave("https://example.com", true) && grave("--remote-debugging-port=1", false) && !grave("", false));
    }

    #[test]
    fn reads_how_a_process_was_started() {
        let mut child = Command::new("ping.exe")
            .creation_flags(0x0800_0000)
            .args(["-n", "20", "-4", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let start = start_of(child.id());
        let _ = child.kill();
        let _ = child.wait();
        let start = start.unwrap();
        assert_eq!(start.args, ["-n", "20", "-4", "127.0.0.1"]);
        assert!(!start.hidden);
    }

    #[test]
    fn only_the_memory_of_browsers_counts() {
        let mut guard = BrowserGuard { browsers: [(50, "chrome.exe".into())].into(), cleared: [7].into() };
        let opened = |by, target, access| ProcessEvent::Opened { by, target, access };
        assert!(guard.concerns(opened(6, 50, 0x1010)) && guard.concerns(opened(6, 50, 0x1F_FFFF)));
        assert!(!guard.concerns(opened(6, 50, 0x1000)));
        assert!(!guard.concerns(opened(6, 51, 0x1010)));
        assert!(!guard.concerns(opened(7, 50, 0x1010)));
    }

    /// Warns about what happens to the browser whose program and profiles are given.
    #[test]
    #[ignore = "needs admin rights, VIGIL_BROWSER and VIGIL_PROFILES"]
    fn guard_a_browser_for_a_while() {
        use crate::filetrace::{FileTrace, WatchList};
        let var = |name| PathBuf::from(std::env::var(name).unwrap());
        let profiles = var("VIGIL_PROFILES");
        let mut cfg = GuardConfig::bare_for_tests();
        cfg.log_file = profiles.with_extension("log");
        cfg.enable_notifications = false;
        cfg.protected_apps = vec![crate::config::ProtectedAppRule {
            name: "browser".into(),
            category: crate::config::BROWSERS.into(),
            enabled: true,
            is_custom: false,
            directory: profiles.clone(),
            allowed_executables: vec![format!("{}\\", var("VIGIL_BROWSER").parent().unwrap().display()).to_lowercase()],
        }];
        let responder = IncidentResponder::new(None);
        let mut guard = BrowserGuard::new();
        let counts = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let seen = std::sync::Arc::clone(&counts);
        let trace = FileTrace::start(
            &format!("VigilBrowserTest{}", std::process::id()),
            WatchList::default(),
            Box::new(|_, _, _| {}),
            Box::new(move |event| {
                *seen.lock().unwrap().entry(std::mem::discriminant(&event)).or_insert(0u32) += 1;
                if guard.concerns(event) {
                    let name = |pid| query_process_identity(pid).map(|(path, _)| path);
                    let (by, how) = match event {
                        ProcessEvent::Started { by, pid } => (by, format!("{:?}", start_of(pid))),
                        ProcessEvent::Opened { by, access, .. } => (by, format!("{access:x}")),
                    };
                    println!("event {event:?} by {:?}: {how}", name(by));
                    guard.look_at(&cfg, event, &responder);
                }
            }),
            None,
        )
        .expect("session");
        std::fs::write(profiles.with_extension("ready"), "").unwrap();
        std::thread::sleep(std::time::Duration::from_secs(45));
        let mut times: [windows_sys::Win32::Foundation::FILETIME; 4] = unsafe { zeroed() };
        let [created, exited, kernel, user] = &mut times;
        unsafe {
            use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
            GetProcessTimes(GetCurrentProcess(), created, exited, kernel, user);
        }
        println!("events: CPU {} ms", (kernel.dwLowDateTime as u64 + user.dwLowDateTime as u64) / 10_000);
        println!("events: {}, of processes {:?}", trace.events(), counts.lock().unwrap().values().collect::<Vec<_>>());
    }
}
