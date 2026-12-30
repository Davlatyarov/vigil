//! Hears about reads of guarded files directly from the kernel (ETW), within milliseconds. The
//! Security log tells the same about a second later and stays in use for what is missed here:
//! mapped files, short names, links, and everything without a fresh open.

use crate::browser_guard::ProcessEvent;
use crate::canary::{is_browser_secret, is_extension_data, is_sensitive_protected_file, WatchedTargets};
use crate::config::GuardConfig;
use crate::instant::Reports;
use crate::state::wide_null;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::Path;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Diagnostics::Etw::*;
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_HIGHEST,
};

pub const SESSION: &str = "VigilFileTrace";
/// Microsoft-Windows-Kernel-File
const KERNEL_FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
/// Microsoft-Windows-Kernel-Process
const KERNEL_PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
/// Some versions of Windows 11 leave out the start of processes. The first thread of a process tells
/// the same, and is made by the one that really started it, whatever parent it gave the process.
const THREAD_KEYWORD: u64 = 0x20;
const THREAD_START: u16 = 3;
/// Microsoft-Windows-Kernel-Audit-API-Calls
const KERNEL_API: GUID = GUID::from_u128(0xe02a841c_75a3_4fa7_afc8_ae09cf9b7f23);
const OPEN_PROCESS: u16 = 5;
const KEYWORDS: u64 = 0x80 | 0x100; // create, read
const CREATE: u16 = 12;
const READ: u16 = 15;
/// `FlushTimer` counts milliseconds; missing in windows-sys.
const USE_MS_FLUSH_TIMER: u32 = 0x10;
const FLUSH_MS: u32 = 10;
/// Some program somewhere always opens a file or starts a thread.
const SILENCE: Duration = Duration::from_secs(15);
/// A read counts only this soon after the open: the kernel reuses the addresses of file objects.
/// Later reads are left to the Security log.
const OPEN_IS_FRESH: Duration = Duration::from_secs(2);

/// What is guarded, in the form in which file events can be compared with it.
#[derive(Default, Clone, PartialEq)]
pub struct WatchList {
    /// The files themselves, not their folder: other files there may belong to the user.
    decoys: HashSet<String>,
    /// Guarded folders, and whether they belong to a browser.
    folders: Vec<(String, bool)>,
}

impl WatchList {
    pub fn new(cfg: &GuardConfig, targets: &WatchedTargets) -> Self {
        Self {
            decoys: targets.canary_files.iter().map(|f| f.to_string_lossy().to_lowercase()).collect(),
            folders: cfg
                .protected_apps
                .iter()
                .filter(|r| r.enabled && r.directory.exists())
                .map(|r| {
                    let dir = r.directory.to_string_lossy().trim_end_matches('\\').to_lowercase();
                    (format!("{dir}\\"), r.is_browser())
                })
                .collect(),
        }
    }

    fn folder(&self, path_lower: &str) -> Option<bool> {
        self.folders.iter().find(|(dir, _)| path_lower.starts_with(dir)).map(|(_, browser)| *browser)
    }

    /// Cheap first look, without touching the file.
    fn may_concern(&self, path_lower: &str) -> bool {
        self.decoys.contains(path_lower) || self.folder(path_lower).is_some()
    }

    /// `None`: nothing to guard. Otherwise whether the file belongs to a protected program.
    pub fn is_app_file(&self, path_lower: &str) -> Option<bool> {
        if self.decoys.contains(path_lower) {
            return Some(false);
        }
        let path = Path::new(path_lower);
        let secret = if self.folder(path_lower)? {
            is_browser_secret(path) || is_extension_data(path)
        } else {
            is_sensitive_protected_file(path)
        };
        secret.then_some(true)
    }
}

/// Called with the reader, the file, and whether the file belongs to a protected program.
type OnRead = Box<dyn FnMut(u32, &Path, bool) + Send>;
type OnProcess = Box<dyn FnMut(ProcessEvent) + Send>;

struct Listener {
    list: Arc<RwLock<WatchList>>,
    /// `\Device\HarddiskVolume3\` and the drive letter it stands for.
    drives: Vec<(String, String)>,
    /// Guarded files just opened, by file object, with the program that opened them.
    opened: HashMap<u64, (u32, String, Instant)>,
    on_read: OnRead,
    on_process: OnProcess,
    /// Decoys are reported as soon as they are opened.
    reports: Option<Reports>,
    heard: Arc<Mutex<Option<Instant>>>,
    #[cfg(test)]
    events: Arc<AtomicU64>,
}

fn process_event(provider: &GUID, id: u16, by: u32, data: &[u8]) -> Option<ProcessEvent> {
    let number = |at: usize| Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?));
    if provider.data1 == KERNEL_PROCESS.data1 && id == THREAD_START {
        Some(ProcessEvent::Started { by, pid: number(0)? }).filter(|_| number(0) != Some(by))
    } else if provider.data1 == KERNEL_API.data1 && id == OPEN_PROCESS && number(8)? == 0 {
        Some(ProcessEvent::Opened { by, target: number(0)?, access: number(4)? })
    } else {
        None
    }
}

impl Listener {
    fn event(&mut self, id: u16, pid: u32, data: &[u8]) {
        #[cfg(test)]
        self.events.fetch_add(1, Ordering::Relaxed);
        let pointer = |at: usize| Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?));
        match id {
            CREATE => {
                let Some(object) = pointer(8) else { return };
                let path = data.get(32..).and_then(|name| self.dos_path(name));
                if let (Some(reports), Some(path)) = (&self.reports, &path) {
                    let path_lower = path.to_lowercase();
                    if self.list.read().unwrap().decoys.contains(&path_lower) {
                        let options = data.get(20..24).map_or(0, |o| u32::from_le_bytes(o.try_into().unwrap()));
                        reports.opened(pid, &path_lower, options);
                    }
                }
                match path {
                    Some(path) if pid != std::process::id() && self.list.read().unwrap().may_concern(&path.to_lowercase()) => {
                        self.opened.insert(object, (pid, path, Instant::now()));
                    }
                    _ => {
                        self.opened.remove(&object);
                    }
                }
            }
            READ if !self.opened.is_empty() => {
                let Some(object) = pointer(16) else { return };
                if self.opened.get(&object).is_none_or(|(opener, ..)| *opener != pid) {
                    return;
                }
                // One look per open is enough; browsers read their own files all the time.
                let Some((_, path, at)) = self.opened.remove(&object) else { return };
                if at.elapsed() > OPEN_IS_FRESH {
                    return;
                }
                let of_app = self.list.read().unwrap().is_app_file(&path.to_lowercase());
                if let Some(of_app) = of_app {
                    (self.on_read)(pid, Path::new(&path), of_app);
                }
            }
            _ => {}
        }
    }

    /// The path with a drive letter.
    fn dos_path(&self, name: &[u8]) -> Option<String> {
        let units = name.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0);
        let path: String = char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        with_letter(&path, &self.drives)
    }
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    let record = &*record;
    let listener = &mut *(record.UserContext as *mut Listener);
    *listener.heard.lock().unwrap() = Some(Instant::now());
    let pid = record.EventHeader.ProcessId;
    let descriptor = &record.EventHeader.EventDescriptor;
    if record.UserData.is_null() || pid <= 4 {
        return;
    }
    let data = std::slice::from_raw_parts(record.UserData as *const u8, record.UserDataLength as usize);
    let provider = &record.EventHeader.ProviderId;
    // Of ourselves we only want to know what we open: a lock on a decoy has to let us pass.
    if pid == std::process::id() && (provider.data1 != KERNEL_FILE.data1 || descriptor.Id != CREATE || listener.reports.is_none()) {
        return;
    }
    if provider.data1 != KERNEL_FILE.data1 {
        if let Some(event) = process_event(provider, descriptor.Id, pid, data) {
            (listener.on_process)(event);
        }
    } else if descriptor.Version > 0 {
        // Version 1 of the events has been in use since Windows 8.
        listener.event(descriptor.Id, pid, data);
    }
}

/// `C:\file` for `\Device\HarddiskVolume3\file`, if a drive stands for that device.
fn with_letter(path: &str, drives: &[(String, String)]) -> Option<String> {
    drives.iter().find_map(|(device, drive)| {
        let start = path.get(..device.len())?;
        start.eq_ignore_ascii_case(device).then(|| format!("{drive}{}", &path[device.len()..]))
    })
}

/// The audit log names files on some drives, mostly further ones, by their device.
pub fn with_drive_letter(path: String) -> String {
    if !path.starts_with(r"\Device\") {
        return path;
    }
    with_letter(&path, &drives()).unwrap_or(path)
}

fn drives() -> Vec<(String, String)> {
    (b'A'..=b'Z')
        .filter_map(|letter| {
            let drive = format!("{}:", letter as char);
            let mut buf = [0u16; 512];
            let len = unsafe {
                QueryDosDeviceW(wide_null(&drive).as_ptr(), buf.as_mut_ptr(), buf.len() as u32)
            };
            let end = buf.iter().position(|&c| c == 0)?;
            (len > 0).then(|| {
                (format!("{}\\", String::from_utf16_lossy(&buf[..end])), format!("{drive}\\"))
            })
        })
        .collect()
}

#[repr(C)]
struct Properties {
    head: EVENT_TRACE_PROPERTIES,
    name: [u16; 128],
}

fn properties() -> Properties {
    let mut p: Properties = unsafe { zeroed() };
    p.head.Wnode.BufferSize = size_of::<Properties>() as u32;
    p.head.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p.head.Wnode.ClientContext = 1;
    p.head.BufferSize = 32; // KB
    p.head.MinimumBuffers = 32;
    p.head.MaximumBuffers = 128;
    p.head.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | USE_MS_FLUSH_TIMER;
    p.head.FlushTimer = FLUSH_MS;
    p.head.LoggerNameOffset = std::mem::offset_of!(Properties, name) as u32;
    p
}

fn is_silent(started: Instant, heard: Option<Instant>, now: Instant) -> bool {
    now.saturating_duration_since(heard.unwrap_or(started)) > SILENCE
}

fn stop_session(name: &str) {
    let mut p = properties();
    unsafe {
        ControlTraceW(zeroed(), wide_null(name).as_ptr(), &mut p.head, EVENT_TRACE_CONTROL_STOP);
    }
}

pub struct FileTrace {
    session: String,
    list: Arc<RwLock<WatchList>>,
    thread: Option<JoinHandle<()>>,
    started: Instant,
    heard: Arc<Mutex<Option<Instant>>>,
    #[cfg(test)]
    events: Arc<AtomicU64>,
}

impl FileTrace {
    /// Needs admin rights; `None` if Windows does not allow it.
    pub fn start(
        session: &str,
        list: WatchList,
        on_read: OnRead,
        on_process: OnProcess,
        reports: Option<Reports>,
    ) -> Option<Self> {
        // One left by a run that ended abruptly keeps the name taken.
        stop_session(session);
        let name = wide_null(session);
        let mut p = properties();
        unsafe {
            let mut handle = zeroed();
            if StartTraceW(&mut handle, name.as_ptr(), &mut p.head) != ERROR_SUCCESS {
                return None;
            }
            let enable = |provider: &GUID, keywords| {
                let (on, level) = (EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION as u8);
                EnableTraceEx2(handle, provider, on, level, keywords, 0, 0, std::ptr::null()) == ERROR_SUCCESS
            };
            // Without the other two it still hears about files.
            enable(&KERNEL_PROCESS, THREAD_KEYWORD);
            enable(&KERNEL_API, 0);
            if !enable(&KERNEL_FILE, KEYWORDS) {
                stop_session(session);
                return None;
            }
        }
        let list = Arc::new(RwLock::new(list));
        let heard = Arc::new(Mutex::new(None));
        #[cfg(test)]
        let events = Arc::new(AtomicU64::new(0));
        let mut listener = Box::new(Listener {
            list: Arc::clone(&list),
            drives: drives(),
            opened: HashMap::new(),
            on_read,
            on_process,
            reports,
            heard: Arc::clone(&heard),
            #[cfg(test)]
            events: Arc::clone(&events),
        });
        let (ready, opened) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || unsafe {
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
            let mut name = name;
            let mut log: EVENT_TRACE_LOGFILEW = zeroed();
            log.LoggerName = name.as_mut_ptr();
            log.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            log.Anonymous2.EventRecordCallback = Some(on_event);
            log.Context = &mut *listener as *mut Listener as *mut c_void;
            let trace = OpenTraceW(&mut log);
            let ok = trace.Value != u64::MAX;
            let _ = ready.send(ok);
            if ok {
                // Returns when the session is stopped.
                ProcessTrace(&trace, 1, std::ptr::null(), std::ptr::null());
                CloseTrace(trace);
            }
        });
        let trace = Self {
            session: session.to_string(),
            list,
            thread: Some(thread),
            started: Instant::now(),
            heard,
            #[cfg(test)]
            events,
        };
        opened.recv().unwrap_or(false).then_some(trace)
    }

    pub fn watch(&self, list: WatchList) {
        if *self.list.read().unwrap() != list {
            *self.list.write().unwrap() = list;
        }
    }

    /// The session has ended, for example because another program stopped it, or Windows accepts
    /// it but passes nothing on. The latter does happen, and only silence shows it.
    pub fn is_dead(&self) -> bool {
        self.thread.as_ref().is_none_or(|t| t.is_finished())
            || is_silent(self.started, *self.heard.lock().unwrap(), Instant::now())
    }

    /// Reports do arrive.
    pub fn hears(&self) -> bool {
        self.heard.lock().unwrap().is_some() && !self.is_dead()
    }

    #[cfg(test)]
    pub fn events(&self) -> u64 {
        self.events.load(Ordering::Relaxed)
    }
}

impl Drop for FileTrace {
    fn drop(&mut self) {
        stop_session(&self.session);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ResponseMode;
    use crate::responder::IncidentResponder;
    use std::path::PathBuf;
    use std::sync::mpsc;

    fn listener(decoy: &str) -> (Listener, mpsc::Receiver<(u32, PathBuf, bool)>) {
        let (tx, rx) = mpsc::channel();
        let list = WatchList { decoys: [decoy.to_string()].into(), folders: Vec::new() };
        let l = Listener {
            list: Arc::new(RwLock::new(list)),
            drives: vec![(r"\Device\HarddiskVolume3\".into(), r"C:\".into())],
            opened: HashMap::new(),
            on_read: Box::new(move |pid, path, app| tx.send((pid, path.to_path_buf(), app)).unwrap()),
            on_process: Box::new(|_| {}),
            reports: None,
            heard: Arc::default(),
            events: Arc::default(),
        };
        (l, rx)
    }

    fn create(object: u64, path: &str) -> Vec<u8> {
        let mut data = vec![0u8; 8];
        data.extend(object.to_le_bytes());
        data.extend([0u8; 16]);
        data.extend(path.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        data
    }

    fn read(object: u64) -> Vec<u8> {
        let mut data = vec![0u8; 16];
        data.extend(object.to_le_bytes());
        data.extend([0u8; 24]);
        data
    }

    #[test]
    fn a_device_gets_its_drive_letter() {
        let (device, drive) = drives().into_iter().find(|(_, drive)| drive == r"C:\").unwrap();
        assert_eq!(with_drive_letter(format!("{device}Мой файл.txt")), format!("{drive}Мой файл.txt"));
        for same in [r"D:\file", r"\Device\NoSuchVolume\file"] {
            assert_eq!(with_drive_letter(same.into()), same);
        }
    }

    #[test]
    fn process_events_are_understood() {
        let data = |numbers: [u32; 3]| numbers.into_iter().flat_map(u32::to_le_bytes).collect::<Vec<u8>>();
        let started = process_event(&KERNEL_PROCESS, 3, 10, &data([20, 0, 0]));
        // A program made a thread for itself.
        assert_eq!(process_event(&KERNEL_PROCESS, 3, 20, &data([20, 0, 0])), None);
        assert_eq!(started, Some(ProcessEvent::Started { by: 10, pid: 20 }));
        let opened = process_event(&KERNEL_API, 5, 10, &data([20, 0x1010, 0]));
        assert_eq!(opened, Some(ProcessEvent::Opened { by: 10, target: 20, access: 0x1010 }));
        // Refused, something else, cut off.
        assert_eq!(process_event(&KERNEL_API, 5, 10, &data([20, 0x1010, 0xC000_0022])), None);
        assert_eq!(process_event(&KERNEL_API, 2, 10, &data([20, 0, 0])), None);
        assert_eq!(process_event(&KERNEL_API, 5, 10, &[1, 2, 3]), None);
    }

    #[test]
    fn only_a_read_by_the_opener_counts_and_only_once() {
        let (mut l, rx) = listener(r"c:\ловушка\seed.txt");
        let target = r"\Device\HarddiskVolume3\Ловушка\Seed.txt";
        l.event(CREATE, 10, &create(1, target));
        assert!(rx.try_recv().is_err(), "opening alone is no read");
        l.event(READ, 11, &read(1));
        l.event(READ, 10, &read(2));
        assert!(rx.try_recv().is_err());
        l.event(READ, 10, &read(1));
        l.event(READ, 10, &read(1));
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), [(10, PathBuf::from(r"C:\Ловушка\Seed.txt"), false)]);
        // The address now belongs to a different file.
        l.event(CREATE, 10, &create(1, target));
        l.event(CREATE, 10, &create(1, r"\Device\HarddiskVolume3\other.txt"));
        l.event(READ, 10, &read(1));
        l.event(READ, 10, &[0; 3]);
        assert!(rx.try_recv().is_err());
    }

    /// Which ways of taking a file the trace notices.
    #[test]
    #[ignore = "needs admin rights"]
    fn show_which_reads_are_noticed() {
        use std::os::windows::process::CommandExt;
        let dir = std::env::current_exe().unwrap().with_file_name(format!("trace-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ways = [
            ("read", "[void][IO.File]::ReadAllBytes($f)"),
            ("CopyFile", "[IO.File]::Copy($f, $f + '.copy')"),
            ("cmd copy", "cmd /c copy $f ($f + '.copy')"),
            ("mapped", "$m=[IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile($f); [void]$m.CreateViewAccessor().ReadByte(0)"),
            ("listing only", "[void](Get-Item $f).Length; [void][IO.File]::GetAttributes($f)"),
        ];
        let files: Vec<PathBuf> = (0..ways.len()).map(|i| dir.join(format!("{i}.txt"))).collect();
        for file in &files {
            std::fs::write(file, vec![7u8; 100_000]).unwrap();
        }
        let targets = WatchedTargets { canary_files: files.clone(), ..Default::default() };
        let list = WatchList::new(&GuardConfig::bare_for_tests(), &targets);
        let (tx, rx) = mpsc::channel();
        let trace = FileTrace::start(
            &format!("VigilFileTraceTest{}", std::process::id()),
            list,
            Box::new(move |_, path, _| tx.send(path.to_path_buf()).unwrap()),
            Box::new(|_| {}),
            None,
        )
        .expect("session");
        let mut noticed = Vec::new();
        for ((way, script), file) in ways.iter().zip(&files) {
            let out = std::process::Command::new("powershell.exe")
                .creation_flags(0x0800_0000)
                .args(["-NoProfile", "-NonInteractive", "-Command"])
                .arg(format!("$ErrorActionPreference='Stop'; $f='{}'; {script}", file.display()))
                .output()
                .unwrap();
            std::thread::sleep(Duration::from_millis(300));
            let hit = rx.try_iter().any(|f| f == *file);
            println!("{way}: ran {}, noticed {hit}", out.status.success());
            noticed.push(hit);
        }
        drop(trace);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(noticed[0] && !noticed[4]);
    }

    #[test]
    fn silence_counts_as_the_end() {
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        assert!(!is_silent(start, None, after(10)));
        assert!(is_silent(start, None, after(16)));
        assert!(!is_silent(start, Some(after(100)), after(110)));
        assert!(is_silent(start, Some(after(100)), after(116)));
    }

    fn files_below(dir: &Path) -> Vec<PathBuf> {
        let entries = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path());
        entries.flat_map(|p| if p.is_dir() { files_below(&p) } else { vec![p] }).collect()
    }

    /// Guards the files in VIGIL_GUARD_DIR for a while, so that an imitation can be run against it.
    #[test]
    #[ignore = "needs admin rights and VIGIL_GUARD_DIR; freezes programs that read the files there"]
    fn guard_a_folder_for_a_while() {
        let dir = PathBuf::from(std::env::var("VIGIL_GUARD_DIR").unwrap());
        let mut cfg = GuardConfig::bare_for_tests();
        cfg.response_mode = ResponseMode::Suspend;
        cfg.log_file = dir.with_extension("log");
        let targets = WatchedTargets {
            canary_files: files_below(&dir),
            ..Default::default()
        };
        let mut r = IncidentResponder::new(None);
        let list = WatchList::new(&cfg, &targets);
        let trace = FileTrace::start(
            "VigilFileTraceTest",
            list,
            Box::new(move |pid, path, app| {
                r.evaluate_and_respond(&cfg, pid, None, path, "FileTrace", app);
            }),
            Box::new(|_| {}),
            None,
        )
        .expect("session");
        std::fs::write(dir.with_extension("ready"), "").unwrap();
        std::thread::sleep(Duration::from_secs(std::env::var("VIGIL_GUARD_SECONDS").map_or(40, |s| s.parse().unwrap())));
        println!("events: {}", trace.events());
    }

    /// Watches the real guarded files of this computer without touching any program.
    #[test]
    #[ignore = "needs admin rights and VIGIL_CHECK_CONFIG"]
    fn show_what_the_trace_reports() {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
        let cpu = || unsafe {
            let mut t = [zeroed(); 4];
            let [a, b, k, u] = &mut t;
            GetProcessTimes(GetCurrentProcess(), a, b, k, u);
            (k.dwLowDateTime as u64 + u.dwLowDateTime as u64) / 10_000
        };
        let path = PathBuf::from(std::env::var("VIGIL_CHECK_CONFIG").unwrap());
        let mut cfg = GuardConfig::load_or_create(&path).unwrap();
        cfg.response_mode = ResponseMode::Alert;
        cfg.enable_notifications = false;
        cfg.log_file = path.with_file_name(format!("trace-{}.log", std::process::id()));
        // The installed Vigil reads a byte of its guarded files now and then.
        cfg.user_exclusions.push(r"C:\Program Files\Vigil\Vigil.exe".into());
        let list = WatchList::new(&cfg, &WatchedTargets::default());
        let mut r = IncidentResponder::new(None);
        let looked = Arc::new(AtomicU64::new(0));
        let (count, log) = (Arc::clone(&looked), cfg.log_file.clone());
        let trace = FileTrace::start(
            &format!("VigilFileTraceTest{}", std::process::id()),
            list,
            Box::new(move |pid, path, app| {
                count.fetch_add(1, Ordering::Relaxed);
                r.evaluate_and_respond(&cfg, pid, None, path, "FileTrace", app);
            }),
            Box::new(|_| {}),
            None,
        )
        .expect("session");
        let (before, start) = (cpu(), Instant::now());
        std::thread::sleep(Duration::from_secs(25));
        let spent = cpu() - before;
        println!(
            "events {}, reads of guarded files {}, CPU {spent} ms in {:?}",
            trace.events(),
            looked.load(Ordering::Relaxed),
            start.elapsed()
        );
        println!("{}", std::fs::read_to_string(log).unwrap_or_else(|_| "no alarms".into()));
    }
}
