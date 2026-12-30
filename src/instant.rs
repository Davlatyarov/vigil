//! Stops a thief while it is still opening a decoy, before it has read anything.
//!
//! Vigil holds an exclusive lock (oplock) on every decoy. When a program opens one, Windows makes it
//! wait inside the call and tells us. Who it is Windows does not say here, but the kernel reports
//! every open with the program (see `filetrace`), and that report comes while the program is still
//! waiting. Nobody is guessed at: without a report the program is let go after a moment, and the
//! detectors that wait for a read do their work as before.
//!
//! Opening is not reading: a file is also opened to be deleted, renamed or to look at its
//! permissions. The report tells how it is opened, and only what looks like reading is stopped here.
//!
//! A program that is frozen while it waits stays inside the call: it never gets the file. Others can
//! open it meanwhile, and once the program is let run again its call goes on as if nothing was.

use crate::responder::{control_process, ProcessAction};
use crate::state::wide_null;
use std::collections::{HashMap, HashSet};
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_IO_PENDING, FALSE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_REQUEST_OPLOCK, OPLOCK_LEVEL_CACHE_HANDLE, OPLOCK_LEVEL_CACHE_READ, OPLOCK_LEVEL_CACHE_WRITE,
    REQUEST_OPLOCK_CURRENT_VERSION, REQUEST_OPLOCK_INPUT_BUFFER, REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
    REQUEST_OPLOCK_OUTPUT_BUFFER,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_HIGHEST,
};
use windows_sys::Win32::System::IO::{
    CreateIoCompletionPort, DeviceIoControl, GetQueuedCompletionStatus, PostQueuedCompletionStatus, OVERLAPPED,
};

/// Nobody waits longer than this, whatever happens.
const HOLD: Duration = Duration::from_millis(120);
/// If only harmless programs were reported by then, it was one of them.
const HOLD_HARMLESS: Duration = Duration::from_millis(45);
/// The report may come a little earlier than the news from the lock.
const RECENT: Duration = Duration::from_millis(60);
const REARM: Duration = Duration::from_secs(1);
/// Right after a lock was broken: a decoy without one is only guarded the slower way.
const REARM_SOON: Duration = Duration::from_millis(25);
const SOON: Duration = Duration::from_secs(3);
/// Judging may take a while, for example if a signature has to be checked. An honest program must
/// not stand still for that.
const JUDGE: Duration = Duration::from_secs(3);

/// How a file is opened: the options of NtCreateFile, with what to do if it exists in the top byte.
fn is_for_reading(options: u32) -> bool {
    const OPEN: u32 = 1;
    const OPEN_IF: u32 = 3;
    /// One of these is there when a program opens a file in the usual way.
    const NO_FOLDER: u32 = 0x40;
    const FOLDER_TOO: u32 = 0x4000;
    const DELETE_ON_CLOSE: u32 = 0x1000;
    // Deleting and renaming concern a link itself and not what it leads to. Copying does too, but
    // then it is also said how the data will be read.
    const THE_LINK_ITSELF: u32 = 0x20_0000;
    const HOW_TO_READ: u32 = 0x4 | 0x10 | 0x20 | 0x800;
    matches!(options >> 24, OPEN | OPEN_IF)
        && options & (NO_FOLDER | FOLDER_TOO) != 0
        && options & DELETE_ON_CLOSE == 0
        && (options & THE_LINK_ITSELF == 0 || options & NO_FOLDER != 0 && options & HOW_TO_READ != 0)
}

/// Whether a program that opens this decoy is to be stopped; if so, when it was started.
pub type Suspect = Box<dyn Fn(u32, &Path) -> Option<u64> + Send>;
/// Decides about a program that has opened a decoy for reading.
pub type Judge = Arc<dyn Fn(u32, &Path) + Send + Sync>;

struct Lock {
    /// A handle, as a number so that it can be passed between threads.
    file: usize,
    path: PathBuf,
    path_lower: String,
    /// Given up while Windows may still write to the buffers below.
    closed: bool,
    waiting: OVERLAPPED,
    request: REQUEST_OPLOCK_INPUT_BUFFER,
    answer: REQUEST_OPLOCK_OUTPUT_BUFFER,
}

impl Lock {
    fn let_go(&mut self) {
        if !self.closed {
            self.closed = true;
            unsafe { CloseHandle(self.file as HANDLE) };
        }
    }
}

// The pointers inside are only for Windows.
unsafe impl Send for Lock {}

/// Lets those who wait for the file go on. Closing can hang like opening, and the others must not
/// wait for that.
fn release(mut lock: Box<Lock>) {
    std::thread::spawn(move || lock.let_go());
}

/// `HANDLE` is a pointer and so not `Send`; a completion port may be used from any thread.
struct Port(HANDLE);
unsafe impl Send for Port {}
unsafe impl Sync for Port {}

impl Port {
    fn wake(&self) {
        unsafe { PostQueuedCompletionStatus(self.0, 0, 0, std::ptr::null()) };
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

struct Opened {
    path_lower: String,
    pid: u32,
    for_reading: bool,
    at: Instant,
}

struct Shared {
    port: Port,
    decoys: Mutex<Vec<PathBuf>>,
    opened: Mutex<Vec<Opened>>,
    /// By the address of `waiting`, which is what Windows gives back.
    locks: Mutex<HashMap<usize, Box<Lock>>>,
    /// Decoys that are being locked at the moment.
    locking: Mutex<HashSet<PathBuf>>,
    stop: AtomicBool,
    broken: AtomicU64,
}

/// Where the kernel's reports of opened decoys go.
#[derive(Clone)]
pub struct Reports(Arc<Shared>);

impl Reports {
    /// Reports of Vigil's own opens belong here too, so that it does not wait for itself.
    pub fn opened(&self, pid: u32, path_lower: &str, options: u32) {
        self.0.opened.lock().unwrap().push(Opened {
            path_lower: path_lower.to_string(),
            pid,
            for_reading: is_for_reading(options),
            at: Instant::now(),
        });
        self.0.port.wake();
    }
}

pub struct InstantGuard {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl InstantGuard {
    pub fn start(suspect: Suspect, judge: Judge) -> Option<Self> {
        let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, std::ptr::null_mut(), 0, 1) };
        if port.is_null() {
            return None;
        }
        let shared = Arc::new(Shared {
            port: Port(port),
            decoys: Mutex::default(),
            opened: Mutex::default(),
            locks: Mutex::default(),
            locking: Mutex::default(),
            stop: AtomicBool::new(false),
            broken: AtomicU64::new(0),
        });
        let theirs = Arc::clone(&shared);
        let thread = std::thread::spawn(move || {
            unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST) };
            Worker { shared: theirs, broken: Vec::new(), recent: Vec::new(), suspect, judge }.run();
        });
        Some(Self { shared, thread: Some(thread) })
    }

    pub fn reports(&self) -> Reports {
        Reports(Arc::clone(&self.shared))
    }

    pub fn watch(&self, decoys: &[PathBuf]) {
        let mut now = self.shared.decoys.lock().unwrap();
        if *now != decoys {
            *now = decoys.to_vec();
            self.shared.port.wake();
        }
    }

    /// Decoys under lock, and how often a lock was broken.
    #[cfg(test)]
    pub fn counts(&self) -> (u64, u64) {
        let locking = self.shared.locking.lock().unwrap().clone();
        let locks = self.shared.locks.lock().unwrap();
        let armed = locks.values().filter(|lock| !lock.closed && !locking.contains(&lock.path)).count();
        (armed as u64, self.shared.broken.load(Ordering::Relaxed))
    }
}

impl Drop for InstantGuard {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        self.shared.port.wake();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Broken {
    lock: Box<Lock>,
    at: Instant,
    seen: Vec<(u32, bool)>,
}

struct Worker {
    shared: Arc<Shared>,
    broken: Vec<Broken>,
    recent: Vec<Opened>,
    suspect: Suspect,
    judge: Judge,
}

impl Worker {
    fn run(mut self) {
        let mut arranged: Option<Instant> = None;
        let mut last_broken: Option<Instant> = None;
        let mut wanted = Vec::new();
        while !self.shared.stop.load(Ordering::Relaxed) {
            let changed = {
                let now = self.shared.decoys.lock().unwrap();
                let changed = *now != wanted;
                if changed {
                    wanted.clone_from(&now);
                }
                changed
            };
            let soon = last_broken.is_some_and(|at| at.elapsed() < SOON);
            let pause = if soon { REARM_SOON } else { REARM };
            if changed || arranged.is_none_or(|at| at.elapsed() >= pause) {
                self.arrange(&wanted);
                arranged = Some(Instant::now());
            }
            let patience = if !self.broken.is_empty() {
                5
            } else if soon {
                REARM_SOON.as_millis() as u32
            } else {
                250
            };
            self.take_news(patience);
            if !self.broken.is_empty() {
                last_broken = Some(Instant::now());
            }
            self.look_at_broken();
        }
        // Letting go is all that matters now. Windows may still write to the buffers.
        let locks = std::mem::take(&mut *self.shared.locks.lock().unwrap());
        for (_, lock) in locks {
            let lock = Box::leak(lock);
            std::thread::spawn(move || lock.let_go());
        }
        for broken in self.broken {
            release(broken.lock);
        }
    }

    fn arrange(&mut self, wanted: &[PathBuf]) {
        let mut locks = self.shared.locks.lock().unwrap();
        let mut locking = self.shared.locking.lock().unwrap();
        for lock in locks.values_mut() {
            if !lock.closed && !wanted.contains(&lock.path) && !locking.contains(&lock.path) {
                lock.let_go();
            }
        }
        // Whoever waits for a decoy still has our handle in the way.
        let held = self.broken.iter().map(|broken| &broken.lock.path);
        let have: HashSet<&PathBuf> =
            locks.values().filter(|lock| !lock.closed).map(|lock| &lock.path).chain(held).collect();
        for path in wanted {
            if !have.contains(path) && locking.insert(path.clone()) {
                let (shared, path) = (Arc::clone(&self.shared), path.clone());
                std::thread::spawn(move || {
                    lock(&shared, &path);
                    shared.locking.lock().unwrap().remove(&path);
                });
            }
        }
    }

    /// Waits for up to `patience` ms, then takes everything that has arrived.
    fn take_news(&mut self, mut patience: u32) {
        loop {
            let (mut bytes, mut key, mut waiting) = (0u32, 0usize, std::ptr::null_mut::<OVERLAPPED>());
            let ok = unsafe {
                GetQueuedCompletionStatus(self.shared.port.0, &mut bytes, &mut key, &mut waiting, patience)
            };
            patience = 0;
            if waiting.is_null() {
                if ok == FALSE {
                    break;
                }
                continue; // only woken
            }
            let news = self.shared.locks.lock().unwrap().remove(&(waiting as usize));
            if let Some(lock) = news.filter(|lock| !lock.closed) {
                self.shared.broken.fetch_add(1, Ordering::Relaxed);
                self.broken.push(Broken { lock, at: Instant::now(), seen: Vec::new() });
            }
        }
        self.recent.retain(|opened| opened.at.elapsed() < RECENT + HOLD);
        self.recent.append(&mut self.shared.opened.lock().unwrap());
    }

    fn look_at_broken(&mut self) {
        let mut still = Vec::new();
        for mut broken in std::mem::take(&mut self.broken) {
            let since = broken.at.checked_sub(RECENT).unwrap_or(broken.at);
            let mut suspects = Vec::new();
            let reports = self.recent.iter().filter(|o| o.path_lower == broken.lock.path_lower && o.at >= since);
            for Opened { pid, for_reading, .. } in reports {
                if !broken.seen.contains(&(*pid, *for_reading)) {
                    broken.seen.push((*pid, *for_reading));
                    if *for_reading && *pid != std::process::id() {
                        suspects.extend((self.suspect)(*pid, &broken.lock.path).map(|started| (*pid, started)));
                    }
                }
            }
            let ours = broken.seen.iter().any(|(pid, _)| *pid == std::process::id());
            if !suspects.is_empty() {
                self.stop(broken.lock, &suspects);
            } else if ours {
                release(broken.lock);
            } else if broken.at.elapsed() >= if broken.seen.is_empty() { HOLD } else { HOLD_HARMLESS } {
                release(broken.lock);
            } else {
                still.push(broken);
            }
        }
        self.broken = still;
    }

    fn stop(&self, lock: Box<Lock>, suspects: &[(u32, u64)]) {
        let frozen: Vec<_> = suspects
            .iter()
            .filter(|(pid, started)| control_process(*pid, *started, ProcessAction::Suspend).is_ok())
            .copied()
            .collect();
        let path = lock.path.clone();
        release(lock);
        for (pid, started) in frozen {
            let (path, judge) = (path.clone(), Arc::clone(&self.judge));
            std::thread::spawn(move || {
                let (done, judged) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    judge(pid, &path);
                    let _ = done.send(());
                });
                let _ = judged.recv_timeout(JUDGE);
                // Whoever is to stay frozen has been frozen a second time meanwhile.
                let _ = control_process(pid, started, ProcessAction::Resume);
            });
        }
    }
}

/// Takes the lock on one decoy. In a thread of its own: opening a file can hang for as long as
/// another program, perhaps a frozen one, keeps it to itself.
fn lock(shared: &Shared, path: &Path) {
    unsafe {
        let file = CreateFileW(
            wide_null(&path.to_string_lossy()).as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        );
        if file == INVALID_HANDLE_VALUE {
            return;
        }
        let mut lock = Box::new(Lock {
            file: file as usize,
            path: path.to_path_buf(),
            path_lower: path.to_string_lossy().to_lowercase(),
            closed: false,
            waiting: zeroed(),
            request: REQUEST_OPLOCK_INPUT_BUFFER {
                StructureVersion: REQUEST_OPLOCK_CURRENT_VERSION as u16,
                StructureLength: size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u16,
                RequestedOplockLevel: OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE | OPLOCK_LEVEL_CACHE_WRITE,
                Flags: REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
            },
            answer: zeroed(),
        });
        let waiting: *mut OVERLAPPED = &mut lock.waiting;
        let request: *const REQUEST_OPLOCK_INPUT_BUFFER = &lock.request;
        let answer: *mut REQUEST_OPLOCK_OUTPUT_BUFFER = &mut lock.answer;
        // Known before it is asked for, because it can be broken at once.
        shared.locks.lock().unwrap().insert(waiting as usize, lock);
        let asked = !CreateIoCompletionPort(file, shared.port.0, 0, 0).is_null()
            && DeviceIoControl(
                file,
                FSCTL_REQUEST_OPLOCK,
                request.cast(),
                size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u32,
                answer.cast(),
                size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>() as u32,
                std::ptr::null_mut(),
                waiting,
            ) == FALSE
            && GetLastError() == ERROR_IO_PENDING;
        if !asked || shared.stop.load(Ordering::Relaxed) {
            // Somebody has the file open, or the disk knows no such locks.
            let lock = shared.locks.lock().unwrap().remove(&(waiting as usize));
            if let Some(mut lock) = lock {
                lock.let_go();
                if asked {
                    std::mem::forget(lock);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::responder::query_process_identity;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;

    /// What CreateFile and DeleteFile pass on.
    const READING: u32 = 0x0100_0060;
    const DELETING: u32 = 0x0120_0040;

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vigil-instant-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // The kernel knows no short names.
        crate::canary::clean_win_path(&dir)
    }

    /// A program that does `script` with the file `$f` once a line is sent to it.
    fn program(file: &Path, script: &str) -> Child {
        let script = format!("$f='{}'; 'ready'; [void][Console]::In.ReadLine(); {script}", file.display());
        let mut child = Command::new("powershell.exe")
            .creation_flags(0x0800_0000)
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let mut out = BufReader::with_capacity(1, child.stdout.take().unwrap());
        out.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ready");
        child.stdout = Some(out.into_inner());
        child
    }

    /// Tells the guard about the program the way the kernel does, for as long as needed.
    fn report(guard: &InstantGuard, pid: u32, file: &Path, options: u32) {
        let before = guard.counts().1;
        let start = Instant::now();
        while guard.counts().1 == before && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(guard.counts().1 > before, "the lock was not broken");
        guard.reports().opened(pid, &file.to_string_lossy().to_lowercase(), options);
    }

    fn guard(files: &[PathBuf], freeze: bool) -> (InstantGuard, mpsc::Receiver<u32>) {
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let guard = InstantGuard::start(
            Box::new(|pid, _| query_process_identity(pid).map(|(_, started)| started)),
            Arc::new(move |pid, _| {
                let started = query_process_identity(pid).unwrap().1;
                if freeze {
                    control_process(pid, started, ProcessAction::Suspend).unwrap();
                }
                tx.lock().unwrap().send(pid).unwrap();
            }),
        )
        .unwrap();
        guard.watch(files);
        let start = Instant::now();
        while guard.counts().0 < files.len() as u64 {
            assert!(start.elapsed() < Duration::from_secs(5), "locked {} of {}", guard.counts().0, files.len());
            std::thread::sleep(Duration::from_millis(5));
        }
        (guard, rx)
    }

    fn go(child: &mut Child) {
        child.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
    }

    #[test]
    fn a_thief_gets_nothing() {
        let dir = folder("thief");
        let file = dir.join("key_datas");
        std::fs::write(&file, b"secret").unwrap();
        let (guard, caught) = guard(std::slice::from_ref(&file), true);
        let mut thief = program(&file, "$b=[IO.File]::ReadAllText($f); [IO.File]::WriteAllText($f + '.stolen', $b)");
        go(&mut thief);
        report(&guard, thief.id(), &file, READING);
        let pid = caught.recv_timeout(Duration::from_secs(3));
        // Were it not frozen, this would be enough for it.
        std::thread::sleep(Duration::from_millis(500));
        let (running, stolen) = (thief.try_wait().unwrap().is_none(), dir.join("key_datas.stolen").exists());
        let _ = thief.kill();
        let _ = thief.wait();
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(pid, Ok(thief.id()));
        assert!(running && !stolen, "running {running}, stolen {stolen}");
    }

    #[test]
    fn deleting_or_looking_is_no_theft() {
        let dir = folder("delete");
        let files = [dir.join("a.txt"), dir.join("b.txt")];
        for file in &files {
            std::fs::write(file, b"secret").unwrap();
        }
        let (guard, caught) = guard(&files, true);
        let mut cleaner = program(&files[0], "[IO.File]::Delete($f); 'done'");
        go(&mut cleaner);
        report(&guard, cleaner.id(), &files[0], DELETING);
        assert!(cleaner.wait().unwrap().success());
        assert!(!files[0].exists(), "it could finish its work");
        let before = guard.counts().1;
        let mut viewer = program(&files[1], "[void](Get-Item $f).Length; [void][IO.File]::GetAttributes($f)");
        go(&mut viewer);
        assert!(viewer.wait().unwrap().success());
        assert_eq!(guard.counts().1, before, "looking at size and dates holds nobody up");
        assert!(caught.try_recv().is_err());
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_a_report_nobody_is_stopped() {
        let dir = folder("unknown");
        let file = dir.join("a.txt");
        std::fs::write(&file, b"secret").unwrap();
        let (guard, caught) = guard(std::slice::from_ref(&file), true);
        let mut reader = program(&file, "[IO.File]::ReadAllText($f)");
        go(&mut reader);
        let mut text = String::new();
        reader.stdout.take().unwrap().read_to_string(&mut text).unwrap();
        assert!(text.contains("secret"));
        let _ = reader.wait();
        // Vigil itself: reported, and let go sooner.
        let start = Instant::now();
        while guard.counts().0 < 1 || std::fs::metadata(&file).is_err() {
            std::thread::sleep(Duration::from_millis(5));
            assert!(start.elapsed() < Duration::from_secs(5));
        }
        std::thread::sleep(REARM);
        let (start, own) = (Instant::now(), guard.reports());
        let name = file.to_string_lossy().to_lowercase();
        let reporter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            own.opened(std::process::id(), &name, READING);
        });
        assert_eq!(std::fs::read(&file).unwrap(), b"secret");
        println!("our own read took {:?}", start.elapsed());
        assert!(start.elapsed() < HOLD);
        reporter.join().unwrap();
        assert!(caught.try_recv().is_err());
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_program_found_honest_goes_on() {
        let dir = folder("honest");
        let file = dir.join("a.txt");
        std::fs::write(&file, b"secret").unwrap();
        let (guard, judged) = guard(std::slice::from_ref(&file), false);
        let mut backup = program(&file, "[IO.File]::Copy($f, $f + '.copy')");
        let start = Instant::now();
        go(&mut backup);
        report(&guard, backup.id(), &file, READING);
        assert_eq!(judged.recv_timeout(Duration::from_secs(3)), Ok(backup.id()));
        assert!(backup.wait().unwrap().success());
        println!("the copy took {:?}", start.elapsed());
        assert_eq!(std::fs::read(dir.join("a.txt.copy")).unwrap(), b"secret");
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Several thieves at several decoys at once: each lock is let go on its own.
    #[test]
    fn many_at_once() {
        let dir = folder("many");
        let files: Vec<PathBuf> = (0..5).map(|i| dir.join(format!("{i}.txt"))).collect();
        for file in &files {
            std::fs::write(file, b"secret").unwrap();
        }
        let (guard, caught) = guard(&files, true);
        let mut thieves: Vec<Child> = files
            .iter()
            .map(|file| program(file, "$b=[IO.File]::ReadAllText($f); [IO.File]::WriteAllText($f + '.stolen', $b)"))
            .collect();
        thieves.iter_mut().for_each(go);
        let start = Instant::now();
        while guard.counts().1 < 5 && start.elapsed() < Duration::from_millis(90) {
            for (thief, file) in thieves.iter().zip(&files) {
                guard.reports().opened(thief.id(), &file.to_string_lossy().to_lowercase(), READING);
            }
            std::thread::sleep(Duration::from_millis(3));
        }
        for (thief, file) in thieves.iter().zip(&files) {
            guard.reports().opened(thief.id(), &file.to_string_lossy().to_lowercase(), READING);
        }
        let mut pids: Vec<u32> = (0..5).filter_map(|_| caught.recv_timeout(Duration::from_secs(2)).ok()).collect();
        std::thread::sleep(Duration::from_millis(300));
        let stolen = files.iter().filter(|f| f.with_extension("txt.stolen").exists()).count();
        let mut wanted: Vec<u32> = thieves.iter().map(Child::id).collect();
        for thief in &mut thieves {
            let _ = thief.kill();
            let _ = thief.wait();
        }
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
        pids.sort();
        wanted.sort();
        assert_eq!((pids, stolen), (wanted, 0));
    }

    #[test]
    fn it_is_told_what_a_file_is_opened_for() {
        assert!(is_for_reading(READING));
        assert!(!is_for_reading(DELETING));
        assert!(!is_for_reading(0x0120_4040), "deleting, too");
        assert!(!is_for_reading(0x0120_0020), "renaming in Windows 11");
        assert!(is_for_reading(0x0120_0060), "reading a link as a file");
        assert!(is_for_reading(0x0120_0044), "copying");
        assert!(is_for_reading(0x0100_0040), "overlapped");
        assert!(is_for_reading(0x0100_4020), "Cygwin");
        assert!(!is_for_reading(0x0120_4020), "renaming");
        assert!(!is_for_reading(0x0100_0020), "ls -l");
        assert!(!is_for_reading(0x0100_0000), "looking at permissions");
        assert!(!is_for_reading(0x0500_0060), "writing it anew");
        assert!(!is_for_reading(0x0100_1060), "deleting on close");
    }

    #[test]
    fn show_whether_asking_for_users_breaks_a_lock() {
        let dir = folder("quiet");
        let file = dir.join("a.txt");
        std::fs::write(&file, b"secret").unwrap();
        let (guard, _caught) = guard(std::slice::from_ref(&file), true);
        let users = crate::monitor::find_file_users(std::slice::from_ref(&file));
        assert!(file.exists() && std::fs::metadata(&file).is_ok());
        println!("asking who uses it broke {} locks: {users:?}", guard.counts().1);
        drop(guard);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The whole way with the real reports of the kernel, for different ways of taking a file.
    #[test]
    #[ignore = "needs admin rights"]
    fn show_who_is_stopped_with_the_kernel_reporting() {
        use crate::canary::WatchedTargets;
        use crate::config::{GuardConfig, ResponseMode};
        use crate::filetrace::{FileTrace, WatchList};
        use crate::responder::IncidentResponder;
        const STEAL: &str = "[IO.File]::WriteAllBytes($f + '.stolen', $b)";
        let ways = [
            ("read", true, format!("$b=[IO.File]::ReadAllBytes($f); {STEAL}")),
            ("copy", true, "[IO.File]::Copy($f, $f + '.stolen')".to_string()),
            ("cmd type", true, "cmd /c \"type `\"$f`\" > `\"$f.stolen`\"\"".to_string()),
            ("no sharing", true, format!("$s=[IO.File]::Open($f,'Open','Read','None'); $b=New-Object byte[] 6; [void]$s.Read($b,0,6); {STEAL}")),
            ("mapped", true, format!("$m=[IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile($f); $b=New-Object byte[] 6; [void]$m.CreateViewAccessor().ReadArray(0,$b,0,6); {STEAL}")),
            ("overlapped", true, format!("$s=New-Object IO.FileStream $f,'Open','Read','ReadWrite',4096,$true; $b=New-Object byte[] 6; [void]$s.Read($b,0,6); {STEAL}")),
            ("rename", false, "[IO.File]::Move($f, $f + '.moved')".to_string()),
            ("delete", false, "[IO.File]::Delete($f)".to_string()),
            ("permissions", false, "[void](Get-Acl $f)".to_string()),
            ("icacls", false, "[void](icacls $f)".to_string()),
            // It looks inside for a script or a link.
            ("bash ls", true, "[void](& 'C:\\Program Files\\Git\\usr\\bin\\ls.exe' -la $f)".to_string()),
            ("bash cat", true, "& 'C:\\Program Files\\Git\\usr\\bin\\cat.exe' $f > ($f + '.stolen')".to_string()),
            ("size", false, "[void](Get-Item $f).Length".to_string()),
        ];
        let dir = folder("kernel");
        let files: Vec<PathBuf> = (0..ways.len()).map(|i| dir.join(format!("{i}.txt"))).collect();
        for file in &files {
            std::fs::write(file, b"secret").unwrap();
        }
        let mut cfg = GuardConfig::bare_for_tests();
        cfg.response_mode = ResponseMode::Suspend;
        cfg.enable_notifications = false;
        cfg.log_file = dir.join("test.log");
        let targets = WatchedTargets { canary_files: files.clone(), ..Default::default() };
        for instant in [true, false] {
            for file in &files {
                let _ = std::fs::remove_file(format!("{}.stolen", file.display()));
                let _ = std::fs::remove_file(format!("{}.moved", file.display()));
                std::fs::write(file, b"secret").unwrap();
            }
            let responder = IncidentResponder::new(None);
            let caught = Arc::new(Mutex::new(Vec::<(u32, &'static str, Instant)>::new()));
            let guard = instant.then(|| {
                let (cfg, watcher) = (cfg.clone(), responder.clone());
                let (cfg2, judge, list) = (cfg.clone(), responder.clone(), Arc::clone(&caught));
                let guard = InstantGuard::start(
                    Box::new(move |pid, path| watcher.suspect_at_decoy(&cfg, pid, path)),
                    Arc::new(move |pid, path| {
                        if judge.clone().evaluate_and_respond(&cfg2, pid, None, path, "InstantFreeze", false) {
                            list.lock().unwrap().push((pid, "at once", Instant::now()));
                        }
                    }),
                )
                .unwrap();
                guard.watch(&files);
                guard
            });
            let (cfg, mut later, list) = (cfg.clone(), responder.clone(), Arc::clone(&caught));
            let trace = FileTrace::start(
                &format!("VigilInstantTest{}", std::process::id()),
                WatchList::new(&cfg, &targets),
                Box::new(move |pid, path, app| {
                    if later.evaluate_and_respond(&cfg, pid, None, path, "FileTrace", app) {
                        list.lock().unwrap().push((pid, "after a read", Instant::now()));
                    }
                }),
                Box::new(|_| {}),
                guard.as_ref().map(InstantGuard::reports),
            )
            .expect("session");
            std::thread::sleep(Duration::from_millis(500));
            println!("--- instant {instant}, locks {:?}", guard.as_ref().map(InstantGuard::counts));
            for ((way, thief, script), file) in ways.iter().zip(&files) {
                let mut child = program(file, script);
                let start = Instant::now();
                go(&mut child);
                std::thread::sleep(Duration::from_millis(900));
                let running = child.try_wait().unwrap().is_none();
                let all = std::mem::take(&mut *caught.lock().unwrap());
                let first = all.first().map(|(_, how, at)| format!("{how} in {:?}", *at - start));
                let stolen = std::fs::read(format!("{}.stolen", file.display())).map_or(0, |b| b.len());
                println!("{way:12} thief {thief:5} stopped {running:5} {first:?} stolen {stolen}");
                // Together with what it has started, which may be frozen.
                let _ = Command::new("taskkill.exe").args(["/F", "/T", "/PID", &child.id().to_string()]).output();
                let killed = Instant::now();
                while child.try_wait().unwrap().is_none() {
                    assert!(killed.elapsed() < Duration::from_secs(5), "{way}: {} is stuck", child.id());
                    std::thread::sleep(Duration::from_millis(10));
                }
                if instant {
                    assert!(*thief || (!running && all.is_empty()), "{way} is harmless");
                }
            }
            println!("events {}", trace.events());
            assert!(trace.hears(), "Windows passes nothing on");
            println!("locks {:?}", guard.as_ref().map(InstantGuard::counts));
            drop(guard);
            drop(trace);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
