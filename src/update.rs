//! Finds, checks and installs new versions. A new version counts only if its description is signed
//! with the key of whoever makes Vigil: neither the site it comes from nor the connection has to be
//! trusted. `package.ps1` writes the description.

use crate::autostart::current_user_sid;
use crate::setup::{is_installed_copy, VERSION};
use crate::state::{wide_null, AppContext};
use anyhow::{bail, ensure, Context, Result};
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Networking::WinHttp::*;
use windows_sys::Win32::UI::WindowsAndMessaging::{IsIconic, IsWindowVisible};
use windows_sys::Win32::Security::Cryptography::{
    BCryptDestroyKey, BCryptHash, BCryptImportKeyPair, BCryptVerifySignature, BCRYPT_ECCPUBLIC_BLOB,
    BCRYPT_ECDSA_P256_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_SHA256_ALG_HANDLE,
};

const SOURCE: &str = "https://github.com/Davlatyarov/vigil/releases/latest/download/";
/// Each kind of processor has its own program. Versions up to 2.14 know only the first pair of names.
#[cfg(not(target_arch = "aarch64"))]
const DESCRIPTION: &str = "update.txt";
#[cfg(not(target_arch = "aarch64"))]
const PROGRAM: &str = "Vigil-Setup.exe";
#[cfg(target_arch = "aarch64")]
const DESCRIPTION: &str = "update-arm64.txt";
#[cfg(target_arch = "aarch64")]
const PROGRAM: &str = "Vigil-Setup-ARM64.exe";
/// The public half of the key, as two numbers of 32 bytes each.
const KEY: &str = include_str!("../assets/update-key.txt");

const MARK: &str = "vigil-update=1\n";
const MAX_DESCRIPTION: u64 = 4 << 10;
const MAX_PROGRAM: u64 = 64 << 20;

pub const DOWNLOADED: &str = "Vigil.update.exe";
pub const TRIED: &str = "update-tried.txt";

/// Opening the window again soon is no reason to look again.
const PAUSE: Duration = Duration::from_secs(3600);
/// If a version could not be installed, it is not tried again at every start.
const AGAIN: Duration = Duration::from_secs(7 * 24 * 3600);

#[derive(Debug, PartialEq)]
struct Release {
    version: String,
    size: u64,
    sha256: String,
}

/// Looks for a new version when the user opens the window, and installs it once the window is closed
/// again, so that Vigil neither disturbs nor vanishes in front of the user. When the user asks,
/// it is installed at once. In its own thread.
pub fn keep_up_to_date(ctx: &AppContext) {
    if !ctx.is_elevated || !is_installed_copy(&ctx.base_dir) {
        return;
    }
    let dir = crate::folders::data(&ctx.base_dir);
    let (mut was_open, mut looked) = (false, None::<Instant>);
    let mut ready: Option<(PathBuf, String)> = None;
    while ctx.running.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(500));
        let asked = ctx.update_asked.swap(false, Ordering::Relaxed);
        let open = is_window_open(ctx);
        let opened = open && !std::mem::replace(&mut was_open, open);
        let (wanted, stays, source) = {
            let cfg = ctx.config.read().unwrap();
            (cfg.auto_update, cfg.minimize_to_tray, cfg.update_url.clone())
        };
        let source = source.as_deref().unwrap_or(SOURCE);
        let note = |text: String| {
            *ctx.update_note.lock().unwrap() = text;
            ctx.request_gui_repaint();
        };
        if ready.is_none() {
            if !(asked || wanted && opened && looked.is_none_or(|at| at.elapsed() > PAUSE)) {
                continue;
            }
            looked = Some(Instant::now());
            // Left from the last time; the program in it has ended long ago.
            let _ = fs::remove_file(dir.join(DOWNLOADED));
            note("Ищу новую версию".to_string());
            let found = look(source, KEY).and_then(|release| match release {
                Some(release) if is_newer(&release.version, VERSION) => {
                    if !asked && tried_lately(&dir, &release.version) {
                        bail!("версия {} не установилась", release.version);
                    }
                    note(format!("Скачиваю версию {}", release.version));
                    let program = download(source, &release, &dir)?;
                    let text = format!("Версия {} установится, когда вы закроете окно", release.version);
                    ready = Some((program, release.version));
                    Ok(text)
                }
                Some(_) => Ok("У вас последняя версия".to_string()),
                None => Ok("Новых версий в интернете пока нет".to_string()),
            });
            note(found.unwrap_or_else(|e| {
                looked = None;
                format!("Не удалось обновить: {e:#}")
            }));
        }
        if is_good_moment(asked, wanted, is_window_open(ctx), stays) {
            if let Some((program, version)) = ready.take() {
                note(format!("Ставлю версию {version}"));
                if let Err(e) = install(&program, &version, &dir) {
                    note(format!("Не удалось обновить: {e:#}"));
                }
            }
        }
    }
}

/// `stays`: Vigil goes on when its window is closed. If not, there is no better moment later.
fn is_good_moment(asked: bool, wanted: bool, open: bool, stays: bool) -> bool {
    asked || wanted && (!open || !stays)
}

fn install(program: &Path, version: &str, dir: &Path) -> Result<()> {
    fs::write(dir.join(TRIED), version)?;
    let sid = current_user_sid().context("Не удалось определить пользователя")?;
    Command::new(program).args(["--update", "--for-user", &sid]).spawn()?;
    Ok(())
}

fn is_window_open(ctx: &AppContext) -> bool {
    let window = ctx.gui_hwnd.load(Ordering::Relaxed) as HWND;
    !window.is_null() && unsafe { IsWindowVisible(window) != 0 && IsIconic(window) == 0 }
}

fn tried_lately(dir: &Path, version: &str) -> bool {
    let file = dir.join(TRIED);
    fs::read_to_string(&file).is_ok_and(|tried| tried == version)
        && file.metadata().and_then(|m| m.modified()).is_ok_and(|at| at.elapsed().is_ok_and(|ago| ago < AGAIN))
}

/// The newest version there; `None` if nothing has been published.
fn look(source: &str, key: &str) -> Result<Option<Release>> {
    let mut text = Vec::new();
    let found = get(&format!("{source}{DESCRIPTION}"), MAX_DESCRIPTION, &mut |part| {
        text.extend_from_slice(part);
        Ok(())
    })?;
    if !found {
        return Ok(None);
    }
    let text = String::from_utf8(text).context("описание версии повреждено")?;
    read_description(&text, key).map(Some)
}

fn read_description(text: &str, key: &str) -> Result<Release> {
    let (signed, signature) = text.split_once("signature=").context("описание версии повреждено")?;
    let signature = from_hex(signature.trim()).context("описание версии повреждено")?;
    ensure!(is_signed(signed.as_bytes(), &signature, key), "подпись новой версии неверна");
    // Only now does it count what it says.
    let value = |name: &str| signed.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix('='));
    ensure!(suits(value("arch"), PROCESSOR), "эта версия для другого процессора");
    let release = (|| {
        signed.starts_with(MARK).then_some(())?;
        Some(Release {
            version: value("version").filter(|v| numbers(v).is_some())?.to_string(),
            size: value("size")?.parse().ok().filter(|size| *size <= MAX_PROGRAM)?,
            sha256: value("sha256").filter(|h| h.len() == 64)?.to_lowercase(),
        })
    })();
    release.context("описание версии повреждено")
}

/// The signed description used by the tests names no processor.
const PROCESSOR: &str = if cfg!(test) { "x86_64" } else { std::env::consts::ARCH };

/// Whether a program for `arch` runs on this kind of processor. The description names only ARM.
fn suits(arch: Option<&str>, this: &str) -> bool {
    arch == (this == "aarch64").then_some("arm64")
}

/// Into the folder of Vigil, which only administrators can write to.
fn download(source: &str, release: &Release, dir: &Path) -> Result<PathBuf> {
    let path = dir.join(DOWNLOADED);
    let mut file = File::create(&path)?;
    let mut data = Vec::with_capacity(release.size as usize);
    let loaded = get(&format!("{source}{PROGRAM}"), release.size, &mut |part| {
        data.extend_from_slice(part);
        Ok(())
    });
    let checked = loaded.and_then(|found| {
        ensure!(found, "файл новой версии не найден");
        ensure!(
            data.len() as u64 == release.size && to_hex(&sha256(&data)) == release.sha256,
            "файл новой версии повреждён"
        );
        file.write_all(&data)?;
        Ok(file.sync_all()?)
    });
    drop(file);
    if let Err(e) = checked {
        let _ = fs::remove_file(&path);
        return Err(e);
    }
    Ok(path)
}

fn numbers(version: &str) -> Option<[u32; 3]> {
    let parts: Option<Vec<u32>> = version.split('.').map(|part| part.parse().ok()).collect();
    parts?.try_into().ok()
}

fn is_newer(version: &str, than: &str) -> bool {
    numbers(version) > numbers(than)
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() || text.len() % 2 != 0 {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hash = [0u8; 32];
    let status = unsafe {
        BCryptHash(BCRYPT_SHA256_ALG_HANDLE, std::ptr::null(), 0, data.as_ptr(), data.len() as u32, hash.as_mut_ptr(), 32)
    };
    assert_eq!(status, 0);
    hash
}

/// ECDSA with the curve P-256 and SHA-256.
fn is_signed(data: &[u8], signature: &[u8], key: &str) -> bool {
    let Some(point) = from_hex(key.trim()).filter(|point| point.len() == 64 && signature.len() == 64) else {
        return false;
    };
    let mut blob = BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes().to_vec();
    blob.extend(32u32.to_le_bytes());
    blob.extend(point);
    let hash = sha256(data);
    unsafe {
        let mut handle = std::ptr::null_mut();
        let ok = BCryptImportKeyPair(
            BCRYPT_ECDSA_P256_ALG_HANDLE,
            std::ptr::null_mut(),
            BCRYPT_ECCPUBLIC_BLOB,
            &mut handle,
            blob.as_ptr(),
            blob.len() as u32,
            0,
        ) == 0;
        if !ok {
            return false;
        }
        let status = BCryptVerifySignature(handle, std::ptr::null(), hash.as_ptr(), 32, signature.as_ptr(), 64, 0);
        BCryptDestroyKey(handle);
        status == 0
    }
}

struct Http(*mut c_void);

impl Http {
    fn new(handle: *mut c_void) -> Result<Self> {
        if handle.is_null() {
            return Err(std::io::Error::last_os_error()).context("нет связи");
        }
        Ok(Self(handle))
    }
}

impl Drop for Http {
    fn drop(&mut self) {
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

/// Loads a file of at most `limit` bytes; `false` if there is none. Sends nothing but the request.
fn get(url: &str, limit: u64, take: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<bool> {
    let (scheme, rest) = url.split_once("://").context("неверный адрес обновлений")?;
    let (server, path) = rest.split_once('/').context("неверный адрес обновлений")?;
    let (host, port) = match server.split_once(':') {
        Some((host, port)) => (host, port.parse().ok()),
        None => (server, Some(if scheme == "https" { 443 } else { 80 })),
    };
    let port: u16 = port.context("неверный адрес обновлений")?;
    // Without encryption only from this computer, to try things out.
    ensure!(scheme == "https" || scheme == "http" && host == "127.0.0.1", "неверный адрес обновлений");
    let done = |ok: i32| {
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("нет связи");
        }
        Ok(())
    };
    unsafe {
        let null = std::ptr::null::<u16>;
        let session = Http::new(WinHttpOpen(wide_null("Vigil").as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null(), null(), 0))?;
        done(WinHttpSetTimeouts(session.0, 10_000, 10_000, 10_000, 30_000))?;
        let connection = Http::new(WinHttpConnect(session.0, wide_null(host).as_ptr(), port, 0))?;
        let flags = if scheme == "https" { WINHTTP_FLAG_SECURE } else { 0 };
        let (verb, path) = (wide_null("GET"), wide_null(&format!("/{path}")));
        let request = Http::new(WinHttpOpenRequest(connection.0, verb.as_ptr(), path.as_ptr(), null(), null(), std::ptr::null(), flags))?;
        done(WinHttpSendRequest(request.0, null(), 0, std::ptr::null(), 0, 0, 0))?;
        done(WinHttpReceiveResponse(request.0, std::ptr::null_mut()))?;
        let (mut status, mut size) = (0u32, 4u32);
        done(WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status as *mut u32).cast(),
            &mut size,
            std::ptr::null_mut(),
        ))?;
        match status {
            200 => {}
            404 => return Ok(false),
            _ => bail!("сайт ответил кодом {status}"),
        }
        let mut buf = vec![0u8; 64 << 10];
        let mut total = 0u64;
        let start = Instant::now();
        loop {
            let mut read = 0;
            done(WinHttpReadData(request.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut read))?;
            if read == 0 {
                return Ok(true);
            }
            total += u64::from(read);
            ensure!(total <= limit, "файл новой версии повреждён");
            ensure!(start.elapsed() < Duration::from_secs(900), "нет связи");
            take(&buf[..read as usize])?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    /// Made for this test with `update-key.ps1`; its other half is gone.
    const TEST_KEY: &str = include_str!("../assets/test/update-key.txt");
    const TEST_DESCRIPTION: &str = include_str!("../assets/test/update.txt");
    const TEST_PROGRAM: &[u8] = b"not really a program";

    fn serve(files: Vec<(&'static str, Vec<u8>)>) -> String {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}/new/", server.local_addr().unwrap());
        thread::spawn(move || {
            for stream in server.incoming() {
                let mut stream = stream.unwrap();
                let mut request = [0u8; 2048];
                let n = stream.read(&mut request).unwrap();
                let request = String::from_utf8_lossy(&request[..n]).into_owned();
                let file = files.iter().find(|(name, _)| request.starts_with(&format!("GET /new/{name} ")));
                let (code, body) = file.map_or(("404 Not Found", &[][..]), |(_, body)| ("200 OK", body));
                let head = format!("HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(body));
            }
        });
        address
    }

    #[test]
    fn only_a_signed_description_counts() {
        let good = TEST_DESCRIPTION.replace("\r\n", "\n");
        let release = read_description(&good, TEST_KEY).unwrap();
        assert_eq!((release.version.as_str(), release.size), ("9.8.7", TEST_PROGRAM.len() as u64));
        for bad in [
            good.replace("9.8.7", "9.8.8"),
            good.replace("size=", "size=1"),
            good.replace("signature=", "signature=00"),
            good.split("signature=").next().unwrap().to_string(),
            String::new(),
        ] {
            assert!(read_description(&bad, TEST_KEY).is_err(), "{bad}");
        }
        // Signed, but by somebody else.
        assert!(read_description(&good, KEY).is_err());
        assert_eq!(from_hex(KEY.trim()).unwrap().len(), 64);
    }

    #[test]
    fn a_program_for_another_processor_is_refused() {
        assert!(suits(None, "x86_64") && suits(Some("arm64"), "aarch64"));
        assert!(!suits(Some("arm64"), "x86_64") && !suits(None, "aarch64") && !suits(Some("x"), "aarch64"));
    }

    #[test]
    fn newer_means_a_higher_number() {
        assert!(is_newer("2.11.0", "2.9.9") && is_newer("3.0.0", "2.99.0"));
        assert!(!is_newer("2.11.0", "2.11.0") && !is_newer("2.9.0", "2.11.0") && !is_newer("x", "2.11.0"));
    }

    #[test]
    fn loads_a_new_version_and_refuses_a_damaged_one() {
        let dir = std::env::temp_dir().join(format!("vigil-update-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let description = TEST_DESCRIPTION.replace("\r\n", "\n").into_bytes();
        assert_eq!(look(&serve(vec![]), TEST_KEY).unwrap(), None);

        let good = serve(vec![(DESCRIPTION, description.clone()), (PROGRAM, TEST_PROGRAM.to_vec())]);
        let release = look(&good, TEST_KEY).unwrap().unwrap();
        let program = download(&good, &release, &dir).unwrap();
        assert_eq!(fs::read(&program).unwrap(), TEST_PROGRAM);
        assert!(!tried_lately(&dir, "9.8.7"));
        fs::write(dir.join(TRIED), "9.8.7").unwrap();
        assert!(tried_lately(&dir, "9.8.7") && !tried_lately(&dir, "9.8.8"));

        let mut other = TEST_PROGRAM.to_vec();
        other[0] ^= 1;
        for bad in [other, TEST_PROGRAM[1..].to_vec(), vec![0; 1 << 20]] {
            let bad = serve(vec![(PROGRAM, bad)]);
            assert!(download(&bad, &release, &dir).is_err());
            assert!(!program.exists());
        }
        assert!(download(&serve(vec![]), &release, &dir).is_err());
        assert!(get("http://example.com/x", 1, &mut |_| Ok(())).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[ignore = "asks github.com"]
    fn an_encrypted_connection_works() {
        let mut size = 0;
        assert!(get("https://github.com/robots.txt", 1 << 20, &mut |part| {
            size += part.len();
            Ok(())
        })
        .unwrap());
        assert!(size > 100);
        assert!(!get("https://github.com/no-such-page-here/x/y", 1 << 20, &mut |_| Ok(())).unwrap());
    }

    #[test]
    fn an_update_waits_until_the_window_is_closed() {
        assert!(!is_good_moment(false, true, true, true));
        assert!(is_good_moment(false, true, false, true));
        assert!(is_good_moment(false, true, true, false), "closing the window would end Vigil");
        assert!(is_good_moment(true, false, true, true), "asked for");
        assert!(!is_good_moment(false, false, false, true), "switched off meanwhile");
    }
}
