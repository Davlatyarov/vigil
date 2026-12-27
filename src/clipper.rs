use crate::config::{GuardConfig, ResponseMode};
use crate::incidents::{IncidentRecord, IncidentStatus};
use crate::responder::{
    format_local_timestamp, query_process_image_path, suspend_process_by_pid,
    terminate_process_by_pid,
};
use crate::state::AppContext;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{HANDLE, HGLOBAL, HWND};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardOwner, GetOpenClipboardWindow,
    OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

const CF_UNICODETEXT_VAL: u32 = 13;

#[derive(Clone)]
struct TrustedCryptoCopy {
    text: String,
    kind: &'static str,
    copied_at: Instant,
}

struct ClipperInner {
    last_trusted: Option<TrustedCryptoCopy>,
    self_written_text: Option<String>,
    active_bait: Option<(&'static str, String)>,
    bait_caught: bool,
    last_alert_at: Option<Instant>,
    pub last_status_note: String,
}

pub struct ClipperShield {
    self_pid: u32,
    probe_running: AtomicBool,
    inner: Mutex<ClipperInner>,
}

impl ClipperShield {
    pub fn new() -> Self {
        let self_pid = unsafe { GetCurrentProcessId() };
        Self {
            self_pid,
            probe_running: AtomicBool::new(false),
            inner: Mutex::new(ClipperInner {
                last_trusted: None,
                self_written_text: None,
                active_bait: None,
                bait_caught: false,
                last_alert_at: None,
                last_status_note: "Ожидание копирования крипто-адресов / seed-фраз".to_string(),
            }),
        }
    }

    pub fn status_note(&self) -> String {
        self.inner
            .lock()
            .map(|g| g.last_status_note.clone())
            .unwrap_or_default()
    }

    pub fn is_probe_running(&self) -> bool {
        self.probe_running.load(Ordering::Relaxed)
    }

    /// Event-driven handler invoked on `WM_CLIPBOARDUPDATE` (0% CPU idle overhead).
    pub fn on_clipboard_update(&self, ctx: &Arc<AppContext>) {
        let cfg = ctx.config.read().unwrap().clone();
        let probe_active = self.probe_running.load(Ordering::Relaxed);
        if (!cfg.protection_enabled || !cfg.anti_clipper_enabled) && !probe_active {
            return;
        }

        let owner_pid = query_clipboard_writer_pid();
        if owner_pid == self.self_pid {
            return;
        }

        let fg_pid = query_foreground_pid();

        // Only inspect reasonably short text clipboards (<= 1024 chars); huge copies cost 0 allocations
        let Some(raw_text) = read_clipboard_short_text(1024) else {
            return;
        };
        let trimmed = raw_text.trim();
        if trimmed.is_empty() {
            return;
        }

        let mut hijacked_restore: Option<(String, &'static str, String, bool)> = None;

        {
            let mut st = self.inner.lock().unwrap();

            // Ignore echoes of text we just wrote ourselves
            if let Some(ref ours) = st.self_written_text {
                if ours.trim() == trimmed {
                    return;
                }
            }

            // 1. Check if an active Canary Bait Probe was modified by a hidden Clipper!
            if let Some((bait_kind, ref bait_addr)) = st.active_bait {
                if trimmed != bait_addr && (owner_pid != fg_pid || detect_crypto_kind(trimmed).is_some()) {
                    st.bait_caught = true;
                    st.last_status_note = format!(
                        "ПЕРЕХВАТ НА ПРИМАНКЕ ({bait_kind})! Подмена на: {}",
                        abbreviate_secret(trimmed)
                    );
                    hijacked_restore = Some((
                        String::new(), // bait probe thread will restore original user clipboard
                        bait_kind,
                        trimmed.to_string(),
                        true,
                    ));
                }
                if hijacked_restore.is_none() {
                    return;
                }
            }

            // 2. Normal Real-Time User Wallet Protection
            if hijacked_restore.is_none() {
                if let Some(new_kind) = detect_crypto_kind(trimmed) {
                    let mut is_hijack = false;
                    let mut restore_addr = String::new();
                    let mut orig_kind = new_kind;

                    if let Some(ref prev) = st.last_trusted {
                        if prev.text != trimmed {
                            let elapsed = prev.copied_at.elapsed();
                            let owner_whitelisted = if owner_pid != 0 {
                                query_process_image_path(owner_pid)
                                    .map(|p| {
                                        cfg.is_process_allowed(
                                            &p.to_lowercase(),
                                            Path::new("clipboard_guard"),
                                        )
                                    })
                                    .unwrap_or(false)
                            } else {
                                false
                            };

                            // Case A: Background process (PID != foreground window PID) silently wrote a crypto wallet!
                            if owner_pid != 0
                                && owner_pid != fg_pid
                                && !owner_whitelisted
                                && elapsed < Duration::from_secs(45)
                            {
                                is_hijack = true;
                                restore_addr = prev.text.clone();
                                orig_kind = prev.kind;
                            }
                            // Case B: Stealth NULL-owner clipper (`OpenClipboard(NULL)`) mutated wallet within 2.6 seconds!
                            else if owner_pid == 0 && elapsed < Duration::from_millis(2600) {
                                is_hijack = true;
                                restore_addr = prev.text.clone();
                                orig_kind = prev.kind;
                            }
                        }
                    }

                    if is_hijack {
                        // Rate-limit rapid-fire duplicate alerts within 1.5s
                        let recently_alerted = st
                            .last_alert_at
                            .map(|t| t.elapsed() < Duration::from_millis(1500))
                            .unwrap_or(false);
                        st.last_alert_at = Some(Instant::now());
                        st.self_written_text = Some(restore_addr.clone());
                        st.last_status_note = format!(
                            "АТАКА ОТРАЖЕНА ({orig_kind})! Ваш адрес сохранён, подмена заблокирована."
                        );
                        if !recently_alerted {
                            hijacked_restore =
                                Some((restore_addr, orig_kind, trimmed.to_string(), false));
                        } else {
                            let tray = ctx.tray_hwnd.load(Ordering::Relaxed) as HWND;
                            let _ = write_clipboard_text(tray, &restore_addr);
                            return;
                        }
                    } else {
                        // Legitimate user copy from active foreground app -> arm shield for this wallet!
                        st.last_trusted = Some(TrustedCryptoCopy {
                            text: trimmed.to_string(),
                            kind: new_kind,
                            copied_at: Instant::now(),
                        });
                        st.last_status_note = format!(
                            "Охраняется скопированный {} ({})",
                            new_kind,
                            abbreviate_secret(trimmed)
                        );
                        ctx.request_gui_repaint();
                    }
                }
            }
        }

        // Handle confirmed Clipper attack outside mutex lock
        if let Some((restore_text, crypto_kind, attacker_wallet, from_bait)) = hijacked_restore {
            if !restore_text.is_empty() {
                let tray = ctx.tray_hwnd.load(Ordering::Relaxed) as HWND;
                let _ = write_clipboard_text(tray, &restore_text);
            }
            record_and_neutralize_clipper(
                ctx,
                &cfg,
                owner_pid,
                crypto_kind,
                &attacker_wallet,
                from_bait,
            );
        }
    }

    /// Active 3-coin Canary Bait Probe: places synthetic USDT-TRC20, ETH, and BTC addresses
    /// into the clipboard for ~1.1s to flush out any hidden Clipper malware, then restores user's clipboard!
    pub fn start_canary_bait_probe(self: &Arc<Self>, ctx: Arc<AppContext>) {
        if self.probe_running.swap(true, Ordering::SeqCst) {
            return;
        }
        let shield = Arc::clone(self);
        thread::spawn(move || {
            let tray = ctx.tray_hwnd.load(Ordering::Relaxed) as HWND;
            let saved_clipboard = read_clipboard_short_text(32_768);

            {
                let mut st = shield.inner.lock().unwrap();
                st.bait_caught = false;
                st.last_status_note =
                    "Сканирование буфера приманками (USDT / ETH / BTC)...".to_string();
            }
            ctx.request_gui_repaint();

            let baits: [(&'static str, &'static str); 3] = [
                ("USDT TRC-20", "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"),
                ("ETH / EVM", "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"),
                ("Bitcoin BTC", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"),
            ];

            let mut caught = false;
            for (kind, bait_addr) in baits {
                {
                    let mut st = shield.inner.lock().unwrap();
                    if st.bait_caught {
                        caught = true;
                        break;
                    }
                    st.self_written_text = Some(bait_addr.to_string());
                    st.active_bait = Some((kind, bait_addr.to_string()));
                }
                let _ = write_clipboard_text(tray, bait_addr);
                thread::sleep(Duration::from_millis(380));

                if shield.inner.lock().unwrap().bait_caught {
                    caught = true;
                    break;
                }
            }

            // Clear bait state and restore user's original clipboard cleanly
            {
                let mut st = shield.inner.lock().unwrap();
                st.active_bait = None;
                st.self_written_text = saved_clipboard.clone();
                if !caught {
                    st.last_status_note =
                        "Проверка завершена: скрытых клипперов в системе не обнаружено!".to_string();
                }
            }

            if let Some(orig) = saved_clipboard {
                let _ = write_clipboard_text(tray, &orig);
            } else {
                let _ = clear_clipboard_safe(tray);
            }

            shield.probe_running.store(false, Ordering::SeqCst);
            ctx.request_gui_repaint();

            if !caught {
                ctx.notify(
                    "FALCON GUARD // БУФЕР ЧИСТ",
                    "Проверка приманками BTC / ETH / USDT завершена — скрытых клипперов не обнаружено.",
                    false,
                );
            }
        });
    }

    /// Safe Live Clipper Attack Demo:
    /// 1. Arms clipboard with a demo user ETH wallet `0x1111...AAAA`.
    /// 2. Spawns a background PowerShell process that attempts to overwrite it with `0xDEAD...BEEF`.
    /// 3. FalconGuard catches & terminates the clipper and restores `0x1111...AAAA` automatically!
    pub fn trigger_simulated_clipper_attack(&self, ctx: &Arc<AppContext>) {
        let demo_user_wallet = "0x111122223333444455556666777788889999AAAA";
        let tray = ctx.tray_hwnd.load(Ordering::Relaxed) as HWND;

        {
            let mut st = self.inner.lock().unwrap();
            st.self_written_text = Some(demo_user_wallet.to_string());
            st.last_trusted = Some(TrustedCryptoCopy {
                text: demo_user_wallet.to_string(),
                kind: "ETH / EVM (0x...)",
                copied_at: Instant::now(),
            });
            st.last_status_note = format!(
                "Демо: скопирован ваш кошелёк {}...",
                abbreviate_secret(demo_user_wallet)
            );
        }
        let _ = write_clipboard_text(tray, demo_user_wallet);
        ctx.request_gui_repaint();

        thread::spawn(move || {
            thread::sleep(Duration::from_millis(280));
            // Simulated background clipper using WinForms Clipboard (sets real HWND owner on its PID)
            // and staying alive briefly so FalconGuard can inspect and terminate its process!
            let ps_clipper = "Add-Type -AssemblyName System.Windows.Forms; \
                              [System.Windows.Forms.Clipboard]::SetText('0xDEAD00009999888877776666555544443333BEEF'); \
                              Start-Sleep -Seconds 6";

            let _ = Command::new("powershell.exe")
                .creation_flags(0x0800_0000)
                .args([
                    "-Sta",
                    "-WindowStyle",
                    "Hidden",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    ps_clipper,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        });
    }
}

fn record_and_neutralize_clipper(
    ctx: &Arc<AppContext>,
    cfg: &GuardConfig,
    pid: u32,
    crypto_kind: &'static str,
    attacker_wallet: &str,
    from_bait: bool,
) {
    let resolved_path = if pid != 0 && pid != 4 {
        query_process_image_path(pid).unwrap_or_else(|| format!("<unknown_pid_{pid}>"))
    } else {
        "<stealth_clipper_null_hwnd>".to_string()
    };

    let proc_short = Path::new(&resolved_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| resolved_path.clone());

    let status = if pid == 0 || pid == 4 {
        IncidentStatus::AlertOnly
    } else {
        match cfg.response_mode {
            ResponseMode::Alert => IncidentStatus::AlertOnly,
            ResponseMode::Suspend => match suspend_process_by_pid(pid) {
                Ok(()) => IncidentStatus::Suspended,
                Err(e) => IncidentStatus::ActionFailed(e),
            },
            ResponseMode::Terminate => match terminate_process_by_pid(pid) {
                Ok(()) => IncidentStatus::Terminated,
                Err(e) => IncidentStatus::ActionFailed(e),
            },
        }
    };

    let category = if from_bait {
        format!("Anti-Clipper: Ловушка ({crypto_kind})")
    } else {
        format!("Anti-Clipper: Защита {crypto_kind}")
    };

    let target_desc = if from_bait {
        format!("Подмена приманки на кошелёк хакера: {attacker_wallet}")
    } else {
        format!(
            "Попытка подмены на: {} (Ваш адрес восстановлен!)",
            attacker_wallet
        )
    };

    let timestamp = format_local_timestamp();
    let status_label = status.label_ru();

    let rec = IncidentRecord {
        id: 0,
        timestamp: timestamp.clone(),
        pid,
        process_name: proc_short.clone(),
        process_path: resolved_path.clone(),
        target_path: target_desc.clone(),
        category: category.clone(),
        detector: "AntiClipperWM".to_string(),
        status,
    };

    let log_path = cfg.resolved_log_file(&ctx.base_dir);
    let log_line = format!(
        "[{timestamp}] [ANTI-CLIPPER] {category}\n  -> Detail:  {target_desc}\n  -> PID:     {pid}\n  -> Process: {resolved_path}\n  -> Action:  {status_label}\n"
    );
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = f.write_all(log_line.as_bytes());
    }

    let inc_path = cfg.resolved_incidents_file(&ctx.base_dir);
    let mut new_id = 0;
    if let Ok(mut store) = ctx.incidents.lock() {
        store.push_record(rec, &inc_path);
        if let Some(first) = store.records.first() {
            new_id = first.id;
        }
    }
    if new_id > 0 {
        ctx.selected_incident_id.store(new_id, Ordering::Relaxed);
    }

    crate::tray::refresh_tray_tooltip(ctx);
    ctx.notify(
        "FALCON GUARD // ПЕРЕХВАЧЕН КЛИППЕР!",
        &format!(
            "Процесс: {proc_short} (PID {pid})\nХакерский адрес: {}\nВаш адрес защищён! Статус: {status_label}",
            abbreviate_secret(attacker_wallet)
        ),
        true,
    );
    ctx.request_gui_repaint();
}

// ============================================================================
// ZERO-DEPENDENCY CRYPTO WALLET & SEED PHRASE DETECTOR
// ============================================================================

pub fn detect_crypto_kind(s: &str) -> Option<&'static str> {
    let len = s.len();
    if !(26..=260).contains(&len) {
        return None;
    }

    // 1. ETH / BSC / Polygon / Arbitrum (0x + 40 hex chars)
    if len == 42 && (s.starts_with("0x") || s.starts_with("0X")) {
        if s[2..].bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some("ETH / EVM (0x...)");
        }
    }

    // 2. USDT TRC-20 / TRON (T + 33 Base58 chars)
    if len == 34 && s.starts_with('T') && is_base58(s) {
        return Some("USDT TRC-20 / TRON");
    }

    // 3. Bitcoin Bech32 (bc1 + 25..87 lowercase bech32 chars)
    if (28..=90).contains(&len) && s.starts_with("bc1") && is_bech32_lower(&s[3..]) {
        return Some("Bitcoin (BTC)");
    }

    // 4. Bitcoin Legacy / P2SH (1 or 3 + 25..34 Base58 chars)
    if (26..=35).contains(&len) && (s.starts_with('1') || s.starts_with('3')) && is_base58(s) {
        return Some("Bitcoin (BTC)");
    }

    // 5. TON Wallet (UQ or EQ + 46 URL-safe Base64 chars = 48 chars)
    if len == 48
        && (s.starts_with("UQ") || s.starts_with("EQ"))
        && s[2..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Some("TON Wallet");
    }

    // 6. Litecoin (ltc1... or L/M Base58)
    if (43..=64).contains(&len) && s.starts_with("ltc1") && is_bech32_lower(&s[4..]) {
        return Some("Litecoin (LTC)");
    }
    if (26..=34).contains(&len) && (s.starts_with('L') || s.starts_with('M')) && is_base58(s) {
        return Some("Litecoin (LTC)");
    }

    // 7. Monero (4 or 8 + 94 Base58 chars = 95 chars)
    if len == 95 && (s.starts_with('4') || s.starts_with('8')) && is_base58(s) {
        return Some("Monero (XMR)");
    }

    // 8. Solana (43..44 Base58 chars with mixed upper + lower + digits)
    if (43..=44).contains(&len)
        && is_base58(s)
        && s.bytes().any(|b| b.is_ascii_uppercase())
        && s.bytes().any(|b| b.is_ascii_lowercase())
        && s.bytes().any(|b| b.is_ascii_digit())
    {
        return Some("Solana (SOL)");
    }

    // 9. 12-word or 24-word BIP-39 Seed Phrase
    if s.contains(' ') {
        let words: Vec<&str> = s.split_whitespace().collect();
        if (words.len() == 12 || words.len() == 24)
            && words
                .iter()
                .all(|w| (3..=9).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase()))
        {
            return Some("Seed-фраза (12/24 слова)");
        }
    }

    None
}

fn is_base58(s: &str) -> bool {
    s.bytes().all(|b| {
        matches!(
            b,
            b'1'..=b'9'
                | b'A'..=b'H'
                | b'J'..=b'N'
                | b'P'..=b'Z'
                | b'a'..=b'k'
                | b'm'..=b'z'
        )
    })
}

fn is_bech32_lower(s: &str) -> bool {
    s.bytes()
        .all(|b| matches!(b, b'0' | b'2'..=b'9' | b'a' | b'c'..=b'h' | b'j'..=b'n' | b'p'..=b'z'))
}

fn abbreviate_secret(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 16 {
        s.to_string()
    } else {
        let head: String = chars[..8].iter().collect();
        let tail: String = chars[chars.len() - 6..].iter().collect();
        format!("{head}...{tail}")
    }
}

// ============================================================================
// WIN32 CLIPBOARD HELPERS
// ============================================================================

fn query_clipboard_writer_pid() -> u32 {
    unsafe {
        let mut pid: u32 = 0;
        let owner = GetClipboardOwner();
        if !owner.is_null() {
            GetWindowThreadProcessId(owner, &mut pid);
        }
        if pid == 0 {
            let open_wnd = GetOpenClipboardWindow();
            if !open_wnd.is_null() {
                GetWindowThreadProcessId(open_wnd, &mut pid);
            }
        }
        pid
    }
}

fn query_foreground_pid() -> u32 {
    unsafe {
        let mut pid: u32 = 0;
        let fg = GetForegroundWindow();
        if !fg.is_null() {
            GetWindowThreadProcessId(fg, &mut pid);
        }
        pid
    }
}

fn open_clipboard_retry(owner: HWND) -> bool {
    unsafe {
        for _ in 0..5 {
            if OpenClipboard(owner) != 0 {
                return true;
            }
            thread::sleep(Duration::from_millis(6));
        }
        false
    }
}

fn read_clipboard_short_text(max_u16_units: usize) -> Option<String> {
    unsafe {
        if !open_clipboard_retry(std::ptr::null_mut()) {
            return None;
        }
        let hdata: HANDLE = GetClipboardData(CF_UNICODETEXT_VAL);
        if hdata.is_null() {
            CloseClipboard();
            return None;
        }

        let byte_size = GlobalSize(hdata as HGLOBAL);
        if byte_size == 0 || byte_size > (max_u16_units + 2) * 2 {
            CloseClipboard();
            return None;
        }

        let ptr = GlobalLock(hdata as HGLOBAL) as *const u16;
        if ptr.is_null() {
            CloseClipboard();
            return None;
        }

        let max_len = (byte_size / 2).min(max_u16_units);
        let slice = std::slice::from_raw_parts(ptr, max_len);
        let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let out = String::from_utf16_lossy(&slice[..len]);

        GlobalUnlock(hdata as HGLOBAL);
        CloseClipboard();
        Some(out)
    }
}

fn write_clipboard_text(owner: HWND, text: &str) -> bool {
    unsafe {
        if !open_clipboard_retry(owner) {
            return false;
        }
        EmptyClipboard();

        let mut wide: Vec<u16> = text.encode_utf16().collect();
        wide.push(0);
        let byte_len = wide.len() * 2;

        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem.is_null() {
            CloseClipboard();
            return false;
        }

        let dst = GlobalLock(hmem) as *mut u16;
        if dst.is_null() {
            CloseClipboard();
            return false;
        }

        std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
        GlobalUnlock(hmem);

        let res = SetClipboardData(CF_UNICODETEXT_VAL, hmem as HANDLE);
        CloseClipboard();
        !res.is_null()
    }
}

fn clear_clipboard_safe(owner: HWND) -> bool {
    unsafe {
        if !open_clipboard_retry(owner) {
            return false;
        }
        EmptyClipboard();
        CloseClipboard();
        true
    }
}
