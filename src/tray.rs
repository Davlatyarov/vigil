use crate::autostart::{is_admin_autostart_enabled, is_autostart_enabled, set_autostart};
use crate::config::ResponseMode;
use crate::state::{load_brand_icon, open_folder_in_explorer, wide_null, wide_text, AppContext};
use anyhow::{bail, Result};
use std::mem::{size_of, zeroed};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::DataExchange::{
    AddClipboardFormatListener, RemoveClipboardFormatListener,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_WARNING, NIM_ADD,
    NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    GetCursorPos, LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
    SetForegroundWindow, TrackPopupMenu, IDI_APPLICATION, MF_CHECKED, MF_GRAYED, MF_SEPARATOR,
    MF_STRING, MF_UNCHECKED, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_CLIPBOARDUPDATE,
    WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP,
    WM_USER, WNDCLASSW,
};

/// NIN_BALLOONUSERCLICK.
const NOTIFICATION_CLICKED: u32 = WM_USER + 5;
const WM_TRAYICON: u32 = WM_USER + 42;
const TRAY_ICON_ID: u32 = 1;

const IDM_OPEN_APP: usize = 2001;
const IDM_TOGGLE_SHIELD: usize = 2002;
const IDM_MODE_TERMINATE: usize = 2010;
const IDM_MODE_SUSPEND: usize = 2011;
const IDM_MODE_ALERT: usize = 2012;
const IDM_SIMULATE_ATTACK: usize = 2020;
const IDM_OPEN_DECOYS: usize = 2021;
const IDM_PROBE_CLIPPER: usize = 2022;
const IDM_TOGGLE_AUTOSTART: usize = 2030;
const IDM_EXIT: usize = 2099;

static TRAY_CTX: OnceLock<Arc<AppContext>> = OnceLock::new();
static TASKBAR_CREATED_MSG: OnceLock<u32> = OnceLock::new();

/// Creates and registers the hidden Win32 tray host window and adds our custom PE brand icon to the Windows 11 tray.
pub fn init_system_tray(ctx: Arc<AppContext>, show_startup_toast: bool) -> Result<HWND> {
    let _ = TRAY_CTX.set(Arc::clone(&ctx));

    unsafe {
        let tb_msg = RegisterWindowMessageW(wide_null("TaskbarCreated").as_ptr());
        let _ = TASKBAR_CREATED_MSG.set(tb_msg);

        let hinst = GetModuleHandleW(std::ptr::null());
        let class_name = wide_null("CanaryGuardTrayHostClass");
        let win_title = wide_null("VigilTray");
        let icon = load_brand_icon(32);

        let mut wc: WNDCLASSW = zeroed();
        wc.lpfnWndProc = Some(tray_wnd_proc);
        wc.hInstance = hinst;
        wc.hIcon = icon;
        wc.lpszClassName = class_name.as_ptr();

        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            win_title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );

        if hwnd.is_null() {
            bail!("Failed to create tray host window");
        }

        ctx.tray_hwnd.store(hwnd as isize, Ordering::SeqCst);
        let _ = AddClipboardFormatListener(hwnd);
        add_or_restore_tray_icon(&ctx, hwnd);

        if show_startup_toast {
            ctx.notify(
                "Vigil включён",
                "Защита работает. Чтобы открыть окно, нажмите на значок возле часов.",
                false,
            );
        }

        Ok(hwnd)
    }
}

pub fn remove_system_tray(ctx: &AppContext) {
    let raw = ctx.tray_hwnd.swap(0, Ordering::SeqCst);
    if raw != 0 {
        unsafe {
            let _ = RemoveClipboardFormatListener(raw as HWND);
            let mut nid: NOTIFYICONDATAW = zeroed();
            nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = raw as HWND;
            nid.uID = TRAY_ICON_ID;
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }
}

unsafe fn add_or_restore_tray_icon(ctx: &AppContext, hwnd: HWND) {
    let mut nid: NOTIFYICONDATAW = zeroed();
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_ID;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_TRAYICON;
    nid.hIcon = load_brand_icon(32);
    if nid.hIcon.is_null() {
        nid.hIcon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
    }
    let tip = format_tooltip(ctx);
    copy_wide_fixed(&tip, &mut nid.szTip);
    Shell_NotifyIconW(NIM_ADD, &nid);
}

pub fn refresh_tray_tooltip(ctx: &AppContext) {
    let raw = ctx.tray_hwnd.load(Ordering::Relaxed);
    if raw == 0 {
        return;
    }
    let tip = format_tooltip(ctx);
    unsafe {
        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = raw as HWND;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_TIP;
        copy_wide_fixed(&tip, &mut nid.szTip);
        Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
}

pub fn send_tray_notification(ctx: &AppContext, title: &str, body: &str, is_warning: bool) {
    let raw = ctx.tray_hwnd.load(Ordering::Relaxed);
    if raw == 0 {
        send_ephemeral_toast(title, body, is_warning);
        return;
    }
    let tip = format_tooltip(ctx);
    unsafe {
        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = raw as HWND;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_INFO | NIF_TIP;
        nid.dwInfoFlags = if is_warning { NIIF_WARNING } else { NIIF_INFO };
        copy_wide_fixed(&tip, &mut nid.szTip);
        copy_wide_fixed(title, &mut nid.szInfoTitle);
        copy_wide_fixed(body, &mut nid.szInfo);
        Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
}

pub fn send_ephemeral_toast(title: &str, body: &str, is_warning: bool) {
    unsafe {
        let class_wide = wide_null("STATIC");
        let name_wide = wide_null("VigilToast");
        let hinst = GetModuleHandleW(std::ptr::null());
        let hwnd = CreateWindowExW(
            0,
            class_wide.as_ptr(),
            name_wide.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            return;
        }

        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 99;
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO;
        nid.hIcon = load_brand_icon(32);
        nid.dwInfoFlags = if is_warning { NIIF_WARNING } else { NIIF_INFO };
        copy_wide_fixed("Vigil", &mut nid.szTip);
        copy_wide_fixed(title, &mut nid.szInfoTitle);
        copy_wide_fixed(body, &mut nid.szInfo);

        Shell_NotifyIconW(NIM_ADD, &nid);
        std::thread::sleep(std::time::Duration::from_millis(650));
        Shell_NotifyIconW(NIM_DELETE, &nid);
        DestroyWindow(hwnd);
    }
}

fn format_tooltip(ctx: &AppContext) -> String {
    let (active, mode) = ctx
        .config
        .read()
        .map(|c| (c.protection_enabled, c.response_mode))
        .unwrap_or((true, ResponseMode::Terminate));
    let count = ctx.incidents.lock().map(|s| s.records.len()).unwrap_or(0);
    if active {
        format!(
            "Vigil: защита включена ({})\nЗаписей в журнале: {}",
            mode_label_ru(mode),
            count
        )
    } else {
        format!("Vigil: защита на паузе\nЗаписей в журнале: {}", count)
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if Some(&msg) == TASKBAR_CREATED_MSG.get() && msg != 0 {
        if let Some(ctx) = TRAY_CTX.get() {
            add_or_restore_tray_icon(ctx, hwnd);
        }
        return 0;
    }

    match msg {
        WM_CLIPBOARDUPDATE => {
            if let Some(ctx) = TRAY_CTX.get() {
                ctx.clipper.on_clipboard_update(ctx);
            }
            0
        }
        WM_TRAYICON => {
            let event = (lparam as u32) & 0xFFFF;
            if event == WM_RBUTTONUP || event == WM_CONTEXTMENU {
                show_tray_context_menu(hwnd);
            } else if [WM_LBUTTONUP, WM_LBUTTONDBLCLK, NOTIFICATION_CLICKED].contains(&event) {
                if let Some(ctx) = TRAY_CTX.get() {
                    ctx.show_main_window();
                }
            }
            0
        }
        WM_COMMAND => {
            let cmd_id = wparam & 0xFFFF;
            if let Some(ctx) = TRAY_CTX.get() {
                match cmd_id {
                    IDM_OPEN_APP => ctx.show_main_window(),
                    IDM_TOGGLE_SHIELD => {
                        ctx.update_config(|c| c.protection_enabled = !c.protection_enabled);
                    }
                    IDM_MODE_TERMINATE => {
                        ctx.update_config(|c| c.response_mode = ResponseMode::Terminate);
                    }
                    IDM_MODE_SUSPEND => {
                        ctx.update_config(|c| c.response_mode = ResponseMode::Suspend);
                    }
                    IDM_MODE_ALERT => {
                        ctx.update_config(|c| c.response_mode = ResponseMode::Alert);
                    }
                    IDM_SIMULATE_ATTACK => {
                        ctx.show_main_window();
                        ctx.trigger_simulated_attack();
                    }
                    IDM_PROBE_CLIPPER => {
                        ctx.clipper.start_canary_bait_probe(Arc::clone(ctx));
                    }
                    IDM_OPEN_DECOYS => {
                        if let Ok(t) = ctx.targets.read() {
                            open_folder_in_explorer(&t.canary_root);
                        }
                    }
                    IDM_TOGGLE_AUTOSTART if is_admin_autostart_enabled() => {
                        ctx.request_admin_autostart(false);
                    }
                    IDM_TOGGLE_AUTOSTART => {
                        let next = !is_autostart_enabled();
                        let mode = ctx
                            .config
                            .read()
                            .map(|c| c.response_mode)
                            .unwrap_or(ResponseMode::Terminate);
                        let _ = set_autostart(next, mode);
                        ctx.request_gui_repaint();
                    }
                    IDM_EXIT => {
                        ctx.running.store(false, Ordering::SeqCst);
                        remove_system_tray(ctx);
                        let gui = ctx.gui_hwnd.load(Ordering::Relaxed);
                        if gui != 0 {
                            DestroyWindow(gui as HWND);
                        }
                        DestroyWindow(hwnd);
                    }
                    _ => {}
                }
            }
            0
        }
        WM_DESTROY => {
            if let Some(ctx) = TRAY_CTX.get() {
                if !ctx.running.load(Ordering::Relaxed) {
                    PostQuitMessage(0);
                }
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn show_tray_context_menu(hwnd: HWND) {
    let Some(ctx) = TRAY_CTX.get() else {
        return;
    };

    let hmenu = CreatePopupMenu();
    if hmenu.is_null() {
        return;
    }

    let (active, mode) = ctx
        .config
        .read()
        .map(|c| (c.protection_enabled, c.response_mode))
        .unwrap_or((true, ResponseMode::Terminate));
    let count = ctx.incidents.lock().map(|s| s.records.len()).unwrap_or(0);
    let autostart = is_admin_autostart_enabled() || is_autostart_enabled();

    let m_open = wide_text("Открыть Vigil");
    AppendMenuW(hmenu, MF_STRING, IDM_OPEN_APP, m_open.as_ptr());

    let status_txt = if active {
        format!("Защита включена, записей в журнале: {count}")
    } else {
        "Защита на паузе".to_string()
    };
    let m_stat = wide_text(&status_txt);
    AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, m_stat.as_ptr());
    AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());

    let m_shield = wide_text(if active {
        "Поставить на паузу"
    } else {
        "Включить защиту"
    });
    AppendMenuW(hmenu, MF_STRING, IDM_TOGGLE_SHIELD, m_shield.as_ptr());
    AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());

    let m_term = wide_text("Нарушителя завершать");
    let m_susp = wide_text("Нарушителя замораживать");
    let m_alrt = wide_text("Только сообщать");

    AppendMenuW(
        hmenu,
        MF_STRING | if mode == ResponseMode::Terminate { MF_CHECKED } else { MF_UNCHECKED },
        IDM_MODE_TERMINATE,
        m_term.as_ptr(),
    );
    AppendMenuW(
        hmenu,
        MF_STRING | if mode == ResponseMode::Suspend { MF_CHECKED } else { MF_UNCHECKED },
        IDM_MODE_SUSPEND,
        m_susp.as_ptr(),
    );
    AppendMenuW(
        hmenu,
        MF_STRING | if mode == ResponseMode::Alert { MF_CHECKED } else { MF_UNCHECKED },
        IDM_MODE_ALERT,
        m_alrt.as_ptr(),
    );

    AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());

    let m_sim = wide_text("Проверить ловушки");
    let m_clip = wide_text("Проверить буфер обмена");
    let m_dec = wide_text("Открыть папку с ловушками");
    let m_auto = wide_text("Запускать вместе с Windows");

    AppendMenuW(hmenu, MF_STRING, IDM_SIMULATE_ATTACK, m_sim.as_ptr());
    AppendMenuW(hmenu, MF_STRING, IDM_PROBE_CLIPPER, m_clip.as_ptr());
    AppendMenuW(hmenu, MF_STRING, IDM_OPEN_DECOYS, m_dec.as_ptr());
    AppendMenuW(
        hmenu,
        MF_STRING | if autostart { MF_CHECKED } else { MF_UNCHECKED },
        IDM_TOGGLE_AUTOSTART,
        m_auto.as_ptr(),
    );

    AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());

    let m_exit = wide_text("Выйти и отключить защиту");
    AppendMenuW(hmenu, MF_STRING, IDM_EXIT, m_exit.as_ptr());

    let mut pt: POINT = zeroed();
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(
        hmenu,
        TPM_BOTTOMALIGN | TPM_LEFTALIGN | TPM_RIGHTBUTTON,
        pt.x,
        pt.y,
        0,
        hwnd,
        std::ptr::null(),
    );
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(hmenu);
}

fn copy_wide_fixed(src: &str, dst: &mut [u16]) {
    if dst.is_empty() {
        return;
    }
    for slot in dst.iter_mut() {
        *slot = 0;
    }
    let max_chars = dst.len() - 1;
    for (i, ch) in crate::lang::t(src).encode_utf16().take(max_chars).enumerate() {
        dst[i] = ch;
    }
}

pub fn mode_label_ru(m: ResponseMode) -> &'static str {
    match m {
        ResponseMode::Alert => "только сообщать",
        ResponseMode::Suspend => "замораживать",
        ResponseMode::Terminate => "завершать",
    }
}
