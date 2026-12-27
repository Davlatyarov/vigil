use crate::autostart::{is_autostart_enabled, set_autostart};
use crate::canvas::{
    query_current_ram_mb, trim_process_working_set, FontBank, OffscreenCanvas, RectI,
    RendererCache, TextAlign,
};
use crate::config::ResponseMode;
use crate::incidents::{IncidentRecord, IncidentStatus};
use crate::responder::{control_process, ProcessAction};
use crate::state::{
    load_brand_icon, open_folder_in_explorer, reveal_in_explorer, wide_null, AppContext,
};
use crate::tray::remove_system_tray;
use anyhow::{bail, Result};
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use windows_sys::Win32::Foundation::{FALSE, HWND, LPARAM, LRESULT, MAX_PATH, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateSolidBrush, EndPaint, GetMonitorInfoW, InvalidateRect, MonitorFromWindow,
    MONITORINFO, PAINTSTRUCT,
};
use windows_sys::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::Shell::{
    SHBrowseForFolderW, SHGetPathFromIDListW, ShellExecuteW, BIF_NEWDIALOGSTYLE,
    BIF_RETURNONLYFSDIRS, BROWSEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetClientRect, GetCursorPos, GetMessageW, GetSystemMetrics, GetWindowRect,
    IsIconic, IsWindowVisible, IsZoomed, KillTimer, LoadCursorW, MessageBoxW, PostQuitMessage,
    RegisterClassW, SendMessageW, SetCursor, SetForegroundWindow, SetTimer, SetWindowPos,
    ShowWindow, TrackPopupMenu, TranslateMessage, CW_USEDEFAULT, ICON_BIG, ICON_SMALL, IDC_ARROW,
    IDC_HAND, IDNO, IDYES, MB_ICONQUESTION, MB_YESNOCANCEL, MF_GRAYED, MF_SEPARATOR, MF_STRING,
    MINMAXINFO, MSG, SM_CXSCREEN, SM_CYSCREEN, SW_HIDE, SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE,
    SW_SHOWNORMAL, TPM_LEFTALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, TPM_TOPALIGN, WM_CLOSE,
    WM_DESTROY, WM_DPICHANGED, WM_ERASEBKGND, WM_GETMINMAXINFO, WM_LBUTTONDOWN, WM_MOUSEMOVE,
    WM_MOUSEWHEEL, WM_NCACTIVATE, WM_NCCALCSIZE, WM_NCHITTEST, WM_NCPAINT, WM_PAINT, WM_RBUTTONUP,
    WM_SETCURSOR, WM_SETICON, WM_SIZE, WM_TIMER, WM_USER, WNDCLASSW, WS_MAXIMIZEBOX,
    WS_MINIMIZEBOX, WS_POPUP, WS_SYSMENU, WS_THICKFRAME,
};

// Win32 Hit-Test & Monitor constants
const HTCLIENT_VAL: LRESULT = 1;
const HTCAPTION_VAL: LRESULT = 2;
const HTLEFT_VAL: LRESULT = 10;
const HTRIGHT_VAL: LRESULT = 11;
const HTTOP_VAL: LRESULT = 12;
const HTTOPLEFT_VAL: LRESULT = 13;
const HTTOPRIGHT_VAL: LRESULT = 14;
const HTBOTTOM_VAL: LRESULT = 15;
const HTBOTTOMLEFT_VAL: LRESULT = 16;
const HTBOTTOMRIGHT_VAL: LRESULT = 17;
const MONITOR_DEFAULTTONEAREST_VAL: u32 = 2;
const SIZE_MINIMIZED_VAL: usize = 1;

// ============================================================================
// MODERN 8-BIT / NEO-PIXEL ARCADE PALETTE
// ============================================================================
const BG_BASE: u32 = 0x070A0F;
const BG_SCANLINE: u32 = 0x05080C;
const BG_GRID_DOT: u32 = 0x131D2B;
const BG_HUD_TOP: u32 = 0x04070B;
const BG_SIDEBAR: u32 = 0x05080D;
const BG_PANEL: u32 = 0x0D131C;
const BG_PANEL_HOVER: u32 = 0x141E2C;
const BG_PANEL_ALT: u32 = 0x090E15;
const BORDER_PIXEL: u32 = 0x1F2D3F;
const NEON_GREEN: u32 = 0x00FF66;
const NEON_GREEN_DARK: u32 = 0x062916;
const NEON_AMBER: u32 = 0xFFB000;
const NEON_RED: u32 = 0xFF2A55;
const NEON_CYAN: u32 = 0x00E5FF;
const TEXT_BRIGHT: u32 = 0xF1F7FF;
const TEXT_MID: u32 = 0x8BA0B8;
const TEXT_DIM: u32 = 0x52657C;

// 8x8 Hand-Crafted Pixel-Art Sidebar Icons
const ICON_SHIELD: [u8; 8] = [
    0b00111100, 0b01111110, 0b11011011, 0b11011011, 0b11111111, 0b01111110, 0b00111100,
    0b00011000,
];
const ICON_APPS: [u8; 8] = [
    0b11100111, 0b10100101, 0b11100111, 0b00000000, 0b00011000, 0b11100111, 0b10100101,
    0b11100111,
];
const ICON_TRAP: [u8; 8] = [
    0b00111100, 0b01000010, 0b11111111, 0b10111101, 0b11100111, 0b11100111, 0b11111111,
    0b01111110,
];
const ICON_SKULL: [u8; 8] = [
    0b00111100, 0b01111110, 0b11011011, 0b11011011, 0b01111110, 0b00101000, 0b00101000,
    0b00000000,
];
const ICON_STAR: [u8; 8] = [
    0b00011000, 0b00111100, 0b11111111, 0b01111110, 0b00111100, 0b01100110, 0b11000011,
    0b00000000,
];
const ICON_GEAR: [u8; 8] = [
    0b00100100, 0b01111110, 0b11000011, 0b01000010, 0b01000010, 0b11000011, 0b01111110,
    0b00100100,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum TabId {
    Dashboard = 0,
    ProtectedApps = 1,
    Traps = 2,
    Incidents = 3,
    Whitelist = 4,
    Settings = 5,
}

#[derive(Clone, PartialEq, Eq)]
enum UiAction {
    // Custom Frameless Window Controls
    WinMinimize,
    WinMaximizeRestore,
    WinClose,

    SwitchTab(TabId),
    ToggleProtection,
    SimulateAttack,
    SetMode(ResponseMode),
    ElevateAdmin,

    // Protected Apps
    AddCustomProtectedApp,
    RescanInstalledApps,
    ToggleProtectedApp(usize),
    AddExtraExeToProtectedApp(usize),
    RemoveProtectedApp(usize),

    // Canary Traps & Anti-Clipper
    ToggleAntiClipper,
    ProbeClipperBait,
    SimulateClipperAttack,
    ToggleDecoyWallets,
    ToggleDecoyCredentials,
    ToggleDecoyTelegram,
    ToggleDocumentsBaits,
    OpenDecoysFolder,

    // Incidents & Right-Click Whitelisting
    SelectIncident(u64),
    ClearIncidents,
    RevealIncidentFile(String),
    KillIncidentPid(u64),
    WhitelistIncidentApp {
        rec_id: u64,
        exe_path: String,
        relaunch: bool,
    },
    DeleteSingleIncident(u64),

    // Whitelist
    AddWhitelistExe,
    RemoveWhitelistIndex(usize),

    // Settings
    ToggleAutostart,
    ToggleNotifications,
    ToggleMinimizeToTray,
    ToggleKernelAuditSetting,
    ToggleFreezeInProtectedApps,
    CreateDesktopShortcut,
}

struct HitRegion {
    rect: RectI,
    action: UiAction,
}

struct IncidentRowHit {
    rect: RectI,
    record: IncidentRecord,
}

struct GuiRuntimeState {
    active_tab: TabId,
    mouse_x: i32,
    mouse_y: i32,
    hovered_hit_idx: Option<usize>,
    scroll_apps: i32,
    scroll_incidents: i32,
    scroll_whitelist: i32,
    hit_regions: Vec<HitRegion>,
    incident_rows: Vec<IncidentRowHit>,
    status_flash: Option<String>,
    ram_mb: f32,
}

static GUI_CTX: OnceLock<Arc<AppContext>> = OnceLock::new();
static GUI_STATE: OnceLock<Mutex<GuiRuntimeState>> = OnceLock::new();
static RENDER_CACHE: OnceLock<Mutex<RendererCache>> = OnceLock::new();

pub const WM_APP_SHOW_WINDOW: u32 = WM_USER + 77;

pub fn create_and_run_gui(ctx: Arc<AppContext>, start_hidden: bool) -> Result<()> {
    let _ = GUI_CTX.set(Arc::clone(&ctx));
    let _ = RENDER_CACHE.set(Mutex::new(RendererCache::default()));
    let _ = GUI_STATE.set(Mutex::new(GuiRuntimeState {
        active_tab: TabId::Dashboard,
        mouse_x: -1,
        mouse_y: -1,
        hovered_hit_idx: None,
        scroll_apps: 0,
        scroll_incidents: 0,
        scroll_whitelist: 0,
        hit_regions: Vec::with_capacity(64),
        incident_rows: Vec::with_capacity(16),
        status_flash: None,
        ram_mb: query_current_ram_mb(),
    }));

    unsafe {
        let _ = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);

        let hinst = GetModuleHandleW(std::ptr::null());
        let class_name = wide_null("FalconGuardTacticalWindow");
        let title = wide_null("FALCON GUARD // Anti-Stealer Shield");
        let big_icon = load_brand_icon(0);
        let small_icon = load_brand_icon(16);

        let mut wc: WNDCLASSW = zeroed();
        wc.lpfnWndProc = Some(gui_wnd_proc);
        wc.hInstance = hinst;
        wc.hIcon = big_icon;
        wc.hCursor = LoadCursorW(std::ptr::null_mut(), IDC_ARROW);
        wc.hbrBackground = CreateSolidBrush(crate::canvas::hex_colorref(BG_BASE));
        wc.lpszClassName = class_name.as_ptr();
        RegisterClassW(&wc);

        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let init_w = 1060;
        let init_h = 700;
        let pos_x = if screen_w > init_w {
            (screen_w - init_w) / 2
        } else {
            CW_USEDEFAULT
        };
        let pos_y = if screen_h > init_h {
            (screen_h - init_h) / 2
        } else {
            CW_USEDEFAULT
        };

        // Frameless modern custom window with native Windows snap, resize, and minimize/maximize support
        let style = WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU;

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            style,
            pos_x,
            pos_y,
            init_w,
            init_h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );

        if hwnd.is_null() {
            bail!("Failed to create FalconGuard GUI window");
        }

        SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, big_icon as isize);
        SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, small_icon as isize);
        configure_win11_frameless_dwm(hwnd);
        allow_uipi_show_window(hwnd);

        let dpi = get_window_dpi(hwnd);
        let scale = dpi as f32 / 96.0;
        let sw = (init_w as f32 * scale).round() as i32;
        let sh = (init_h as f32 * scale).round() as i32;
        let sx = ((screen_w - sw) / 2).max(16);
        let sy = ((screen_h - sh) / 2).max(16);
        // SWP_FRAMECHANGED (0x0020) triggers WM_NCCALCSIZE immediately so standard OS titlebar is stripped cleanly
        SetWindowPos(hwnd, std::ptr::null_mut(), sx, sy, sw, sh, 0x0020);

        ctx.gui_hwnd.store(hwnd as isize, Ordering::SeqCst);
        SetTimer(hwnd, 1, 1000, None);

        if start_hidden {
            ShowWindow(hwnd, SW_HIDE);
            trim_process_working_set();
        } else {
            ShowWindow(hwnd, SW_SHOWNORMAL);
        }

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        KillTimer(hwnd, 1);
        ctx.running.store(false, Ordering::SeqCst);
        remove_system_tray(&ctx);
    }

    Ok(())
}

unsafe fn allow_uipi_show_window(hwnd: HWND) {
    type ChangeWindowMessageFilterExFn =
        unsafe extern "system" fn(HWND, u32, u32, *mut core::ffi::c_void) -> i32;
    let u32_mod = GetModuleHandleW(wide_null("user32.dll").as_ptr());
    if !u32_mod.is_null() {
        if let Some(f) = GetProcAddress(u32_mod, b"ChangeWindowMessageFilterEx\0".as_ptr()) {
            let allow_fn: ChangeWindowMessageFilterExFn = std::mem::transmute(f);
            // 1 = MSGFLT_ALLOW (allows non-elevated Desktop shortcut click to bring elevated GUI to front)
            let _ = allow_fn(hwnd, WM_APP_SHOW_WINDOW, 1, std::ptr::null_mut());
        }
    }
}

unsafe fn configure_win11_frameless_dwm(hwnd: HWND) {
    #[repr(C)]
    struct Margins {
        left: i32,
        right: i32,
        top: i32,
        bottom: i32,
    }
    type DwmSetWindowAttributeFn =
        unsafe extern "system" fn(HWND, u32, *const core::ffi::c_void, u32) -> i32;
    type DwmExtendFrameIntoClientAreaFn =
        unsafe extern "system" fn(HWND, *const Margins) -> i32;

    let dwm_name = wide_null("dwmapi.dll");
    let hmod = LoadLibraryW(dwm_name.as_ptr());
    if hmod.is_null() {
        return;
    }

    if let Some(ext_ptr) = GetProcAddress(hmod, b"DwmExtendFrameIntoClientArea\0".as_ptr()) {
        let dwm_ext: DwmExtendFrameIntoClientAreaFn = std::mem::transmute(ext_ptr);
        // 1px bottom margin engages DWM shadow & composition without adding any visible white border
        let margins = Margins {
            left: 0,
            right: 0,
            top: 0,
            bottom: 1,
        };
        let _ = dwm_ext(hwnd, &margins);
    }

    if let Some(set_ptr) = GetProcAddress(hmod, b"DwmSetWindowAttribute\0".as_ptr()) {
        let dwm_set: DwmSetWindowAttributeFn = std::mem::transmute(set_ptr);
        let dark_on: i32 = 1;
        // 20 = DWMWA_USE_IMMERSIVE_DARK_MODE
        let _ = dwm_set(hwnd, 20, &dark_on as *const _ as *const _, 4);
        // 33 = DWMWA_WINDOW_CORNER_PREFERENCE -> 1 = DWMWCP_DONOTROUND (sharp 8-bit corners!)
        let no_round: i32 = 1;
        let _ = dwm_set(hwnd, 33, &no_round as *const _ as *const _, 4);
        // 34 = DWMWA_BORDER_COLOR -> dark tactical #1F2D3F COLORREF (eliminates white OS border!)
        let dark_border: u32 = crate::canvas::hex_colorref(BORDER_PIXEL);
        let _ = dwm_set(hwnd, 34, &dark_border as *const _ as *const _, 4);
    }
}

fn get_window_dpi(hwnd: HWND) -> u32 {
    unsafe {
        let d = GetDpiForWindow(hwnd);
        if d == 0 {
            96
        } else {
            d
        }
    }
}

unsafe extern "system" fn gui_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_APP_SHOW_WINDOW {
        if let Some(ctx) = GUI_CTX.get() {
            ctx.show_main_window();
        }
        return 0;
    }

    match msg {
        // Prevent legacy Win32 DefWindowProcW from painting a white 3D frame when window loses/gains focus!
        WM_NCACTIVATE => 1,
        WM_NCPAINT => 0,
        // Strip standard gray Windows OS caption/frame completely while preserving native snapping & resizing!
        WM_NCCALCSIZE => {
            if wparam != 0 {
                return 0;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_NCHITTEST => {
            let screen_x = (lparam & 0xFFFF) as i16 as i32;
            let screen_y = ((lparam >> 16) & 0xFFFF) as i16 as i32;

            let mut wr: RECT = zeroed();
            GetWindowRect(hwnd, &mut wr);
            let lx = screen_x - wr.left;
            let ly = screen_y - wr.top;
            let ww = wr.right - wr.left;
            let wh = wr.bottom - wr.top;

            let scale = get_window_dpi(hwnd) as f32 / 96.0;
            let border = (6.0 * scale).round() as i32;
            let title_h = (40.0 * scale).round() as i32;
            let controls_w = (146.0 * scale).round() as i32;

            if IsZoomed(hwnd) == 0 {
                let on_left = lx < border;
                let on_right = lx >= ww - border;
                let on_top = ly < border;
                let on_bottom = ly >= wh - border;

                if on_top && on_left {
                    return HTTOPLEFT_VAL;
                }
                if on_top && on_right {
                    return HTTOPRIGHT_VAL;
                }
                if on_bottom && on_left {
                    return HTBOTTOMLEFT_VAL;
                }
                if on_bottom && on_right {
                    return HTBOTTOMRIGHT_VAL;
                }
                if on_left {
                    return HTLEFT_VAL;
                }
                if on_right {
                    return HTRIGHT_VAL;
                }
                if on_top {
                    return HTTOP_VAL;
                }
                if on_bottom {
                    return HTBOTTOM_VAL;
                }
            }

            // Top custom HUD bar acts as native draggable/maximizable titlebar (except over the 3 window buttons!)
            if ly < title_h && lx < ww - controls_w {
                return HTCAPTION_VAL;
            }

            HTCLIENT_VAL
        }
        WM_GETMINMAXINFO => {
            let mmi = &mut *(lparam as *mut MINMAXINFO);
            let scale = get_window_dpi(hwnd) as f32 / 96.0;
            mmi.ptMinTrackSize.x = (960.0 * scale).round() as i32;
            mmi.ptMinTrackSize.y = (640.0 * scale).round() as i32;

            // Constrain maximized frameless window cleanly to monitor work area (never hides Windows 11 Taskbar!)
            let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST_VAL);
            if !hmon.is_null() {
                let mut mi: MONITORINFO = zeroed();
                mi.cbSize = size_of::<MONITORINFO>() as u32;
                if GetMonitorInfoW(hmon, &mut mi) != 0 {
                    mmi.ptMaxPosition.x = (mi.rcWork.left - mi.rcMonitor.left).abs();
                    mmi.ptMaxPosition.y = (mi.rcWork.top - mi.rcMonitor.top).abs();
                    mmi.ptMaxSize.x = mi.rcWork.right - mi.rcWork.left;
                    mmi.ptMaxSize.y = mi.rcWork.bottom - mi.rcWork.top;
                }
            }
            0
        }
        WM_ERASEBKGND => 1,
        WM_SIZE => {
            if wparam == SIZE_MINIMIZED_VAL {
                if let Some(rc_lock) = RENDER_CACHE.get() {
                    if let Ok(mut rc) = rc_lock.lock() {
                        rc.release_and_trim_ram();
                    }
                }
            } else {
                InvalidateRect(hwnd, std::ptr::null(), FALSE);
            }
            0
        }
        WM_DPICHANGED => {
            InvalidateRect(hwnd, std::ptr::null(), FALSE);
            0
        }
        WM_TIMER => {
            // Skip all rendering & RAM queries when window is hidden in tray or minimized!
            if IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
                return 0;
            }
            let ram = query_current_ram_mb();
            let mut should_repaint = false;
            if let Some(st_lock) = GUI_STATE.get() {
                if let Ok(mut st) = st_lock.lock() {
                    st.ram_mb = ram;
                    if st.active_tab == TabId::Dashboard {
                        should_repaint = true;
                    }
                }
            }
            if should_repaint {
                InvalidateRect(hwnd, std::ptr::null(), FALSE);
            }
            0
        }
        WM_MOUSEMOVE => {
            let mx = (lparam & 0xFFFF) as i16 as i32;
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let mut hover_changed = false;
            if let Some(st_lock) = GUI_STATE.get() {
                if let Ok(mut st) = st_lock.lock() {
                    st.mouse_x = mx;
                    st.mouse_y = my;
                    let new_idx = st.hit_regions.iter().rposition(|h| h.rect.contains(mx, my));
                    if new_idx != st.hovered_hit_idx {
                        st.hovered_hit_idx = new_idx;
                        hover_changed = true;
                    }
                }
            }
            // Repaint ONLY when hovered control actually changes -> ZERO memory/CPU spikes on mouse move!
            if hover_changed {
                InvalidateRect(hwnd, std::ptr::null(), FALSE);
            }
            0
        }
        WM_SETCURSOR => {
            let hit_code = (lparam & 0xFFFF) as u32;
            if hit_code == 1 {
                let use_hand = GUI_STATE
                    .get()
                    .and_then(|l| l.lock().ok().map(|s| s.hovered_hit_idx.is_some()))
                    .unwrap_or(false);
                let cursor = LoadCursorW(
                    std::ptr::null_mut(),
                    if use_hand { IDC_HAND } else { IDC_ARROW },
                );
                SetCursor(cursor);
                return 1;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_MOUSEWHEEL => {
            let delta = ((wparam >> 16) & 0xFFFF) as i16 as i32;
            let step = if delta > 0 { -1 } else { 1 };
            if let Some(st_lock) = GUI_STATE.get() {
                if let Ok(mut st) = st_lock.lock() {
                    match st.active_tab {
                        TabId::ProtectedApps => {
                            st.scroll_apps = (st.scroll_apps + step).max(0);
                        }
                        TabId::Incidents => {
                            st.scroll_incidents = (st.scroll_incidents + step).max(0);
                        }
                        TabId::Whitelist => {
                            st.scroll_whitelist = (st.scroll_whitelist + step).max(0);
                        }
                        _ => {}
                    }
                }
            }
            InvalidateRect(hwnd, std::ptr::null(), FALSE);
            0
        }
        WM_LBUTTONDOWN => {
            let mx = (lparam & 0xFFFF) as i16 as i32;
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let clicked_action = GUI_STATE.get().and_then(|st_lock| {
                let st = st_lock.lock().ok()?;
                st.hit_regions
                    .iter()
                    .rev()
                    .find(|h| h.rect.contains(mx, my))
                    .map(|h| h.action.clone())
            });

            if let Some(act) = clicked_action {
                handle_ui_action(hwnd, act);
                InvalidateRect(hwnd, std::ptr::null(), FALSE);
            }
            0
        }
        // Right-Click on any row in Threat Log -> instant Whitelist / Relaunch / Quarantine popup menu!
        WM_RBUTTONUP => {
            let mx = (lparam & 0xFFFF) as i16 as i32;
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let clicked_rec = GUI_STATE.get().and_then(|st_lock| {
                let st = st_lock.lock().ok()?;
                if st.active_tab != TabId::Incidents {
                    return None;
                }
                st.incident_rows
                    .iter()
                    .find(|row| row.rect.contains(mx, my))
                    .map(|row| row.record.clone())
            });

            if let Some(rec) = clicked_rec {
                if let Some(ctx) = GUI_CTX.get() {
                    ctx.selected_incident_id.store(rec.id, Ordering::Relaxed);
                }
                InvalidateRect(hwnd, std::ptr::null(), FALSE);
                show_incident_right_click_menu(hwnd, &rec);
                InvalidateRect(hwnd, std::ptr::null(), FALSE);
            }
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc: RECT = zeroed();
            GetClientRect(hwnd, &mut rc);
            let w = rc.right - rc.left;
            let h = rc.bottom - rc.top;

            if w > 0 && h > 0 {
                let dpi = get_window_dpi(hwnd);
                let scale = dpi as f32 / 96.0;
                if let Some(cache_lock) = RENDER_CACHE.get() {
                    if let Ok(mut cache) = cache_lock.lock() {
                        if cache.prepare(hdc, w, h, dpi) {
                            let RendererCache {
                                ref mut canvas,
                                ref fonts,
                                ..
                            } = *cache;
                            let c = canvas.as_mut().unwrap();
                            let f = fonts.as_ref().unwrap();
                            render_full_ui(hwnd, c, f, scale);
                            c.present(hdc);
                        }
                    }
                }
            }

            EndPaint(hwnd, &ps);
            0
        }
        WM_CLOSE => {
            if wparam == 999 {
                DestroyWindow(hwnd);
                return 0;
            }
            if let Some(ctx) = GUI_CTX.get() {
                let min_to_tray = ctx
                    .config
                    .read()
                    .map(|c| c.minimize_to_tray)
                    .unwrap_or(true);
                if min_to_tray && ctx.tray_hwnd.load(Ordering::Relaxed) != 0 {
                    ShowWindow(hwnd, SW_HIDE);
                    // Immediately free the 8MB offscreen GUI canvas when hidden in tray!
                    if let Some(rc_lock) = RENDER_CACHE.get() {
                        if let Ok(mut rc) = rc_lock.lock() {
                            rc.release_and_trim_ram();
                        }
                    }
                    if !ctx.first_close_notified.swap(true, Ordering::Relaxed) {
                        ctx.notify(
                            "FALCON GUARD // В ФОНЕ",
                            "Окно скрыто в трей, память очищена (~3 МБ). Защита продолжает работать!",
                            false,
                        );
                    }
                    return 0;
                }
                ctx.running.store(false, Ordering::SeqCst);
                remove_system_tray(ctx);
            }
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            if let Some(ctx) = GUI_CTX.get() {
                ctx.gui_hwnd.store(0, Ordering::SeqCst);
                ctx.running.store(false, Ordering::SeqCst);
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn show_incident_right_click_menu(hwnd: HWND, rec: &IncidentRecord) {
    let hmenu = CreatePopupMenu();
    if hmenu.is_null() {
        return;
    }

    let hdr = wide_null(&format!("Объект: {} (PID {})", rec.process_name, rec.pid));
    AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, hdr.as_ptr());
    AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());

    let m_wl = wide_null(&format!(
        "✓ Добавить «{}» в Белый список",
        rec.process_name
    ));
    let m_wl_run = wide_null(&format!(
        "▶ В Белый список и Запустить «{}» заново",
        rec.process_name
    ));
    let m_exp = wide_null("Показать файл в Проводнике");
    let m_kill = wide_null("Завершить процесс (Kill)");
    let m_del = wide_null("Удалить эту запись из журнала");

    AppendMenuW(hmenu, MF_STRING, 1, m_wl.as_ptr());
    AppendMenuW(hmenu, MF_STRING, 2, m_wl_run.as_ptr());
    AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
    AppendMenuW(hmenu, MF_STRING, 3, m_exp.as_ptr());
    if rec.status == IncidentStatus::Suspended || rec.status == IncidentStatus::AlertOnly {
        AppendMenuW(hmenu, MF_STRING, 4, m_kill.as_ptr());
    }
    AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
    AppendMenuW(hmenu, MF_STRING, 5, m_del.as_ptr());

    let mut pt: POINT = zeroed();
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    let chosen = TrackPopupMenu(
        hmenu,
        TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
        pt.x,
        pt.y,
        0,
        hwnd,
        std::ptr::null(),
    ) as usize;
    DestroyMenu(hmenu);

    match chosen {
        1 => handle_ui_action(
            hwnd,
            UiAction::WhitelistIncidentApp {
                rec_id: rec.id,
                exe_path: rec.process_path.clone(),
                relaunch: false,
            },
        ),
        2 => handle_ui_action(
            hwnd,
            UiAction::WhitelistIncidentApp {
                rec_id: rec.id,
                exe_path: rec.process_path.clone(),
                relaunch: true,
            },
        ),
        3 => handle_ui_action(hwnd, UiAction::RevealIncidentFile(rec.process_path.clone())),
        4 => handle_ui_action(hwnd, UiAction::KillIncidentPid(rec.id)),
        5 => handle_ui_action(hwnd, UiAction::DeleteSingleIncident(rec.id)),
        _ => {}
    }
}

fn handle_ui_action(hwnd: HWND, action: UiAction) {
    let Some(ctx) = GUI_CTX.get() else {
        return;
    };

    match action {
        UiAction::WinMinimize => unsafe {
            ShowWindow(hwnd, SW_MINIMIZE);
        },
        UiAction::WinMaximizeRestore => unsafe {
            if IsZoomed(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            } else {
                ShowWindow(hwnd, SW_MAXIMIZE);
            }
        },
        UiAction::WinClose => unsafe {
            SendMessageW(hwnd, WM_CLOSE, 0, 0);
        },
        UiAction::SwitchTab(tab) => {
            if let Some(st_lock) = GUI_STATE.get() {
                if let Ok(mut st) = st_lock.lock() {
                    st.active_tab = tab;
                    st.status_flash = None;
                }
            }
        }
        UiAction::ToggleProtection => {
            ctx.update_config(|c| c.protection_enabled = !c.protection_enabled);
        }
        UiAction::SimulateAttack => {
            ctx.update_config(|c| c.protection_enabled = true);
            ctx.trigger_simulated_attack();
            set_flash_message(">> ЗАПУЩЕНА СИМУЛЯЦИЯ АТАКИ НА ЛОВУШКУ...");
        }
        UiAction::SetMode(m) => {
            ctx.update_config(|c| c.response_mode = m);
        }
        UiAction::ElevateAdmin => {
            ctx.relaunch_as_admin();
        }
        UiAction::AddCustomProtectedApp => {
            run_add_custom_protected_app_wizard(hwnd, ctx);
        }
        UiAction::RescanInstalledApps => {
            let mut found_new = 0;
            ctx.update_config(|c| {
                found_new = c.scan_and_sync_installed_apps();
            });
            if found_new > 0 {
                set_flash_message(&format!(">> НАЙДЕНО И ДОБАВЛЕНО ОБЪЕКТОВ: {found_new}"));
            } else {
                set_flash_message(">> СКАНИРОВАНИЕ ЗАВЕРШЕНО: ВСЕ ПРОГРАММЫ УЖЕ В СПИСКЕ.");
            }
        }
        UiAction::ToggleProtectedApp(idx) => {
            ctx.update_config(|c| {
                if let Some(rule) = c.protected_apps.get_mut(idx) {
                    rule.enabled = !rule.enabled;
                }
            });
        }
        UiAction::AddExtraExeToProtectedApp(idx) => {
            if let Some(picked_exe) = prompt_open_exe_dialog(
                hwnd,
                "Выберите дополнительный .exe для доступа к этой папке",
            ) {
                let low = picked_exe.to_lowercase();
                ctx.update_config(|c| {
                    if let Some(rule) = c.protected_apps.get_mut(idx) {
                        if !rule.allowed_executables.contains(&low) {
                            rule.allowed_executables.push(low);
                        }
                    }
                });
                set_flash_message(">> РАЗРЕШЁННЫЙ .EXE УСПЕШНО ДОБАВЛЕН!");
            }
        }
        UiAction::RemoveProtectedApp(idx) => {
            ctx.update_config(|c| {
                if idx < c.protected_apps.len() {
                    c.protected_apps.remove(idx);
                }
            });
        }
        UiAction::ToggleAntiClipper => {
            ctx.update_config(|c| c.anti_clipper_enabled = !c.anti_clipper_enabled);
        }
        UiAction::ProbeClipperBait => {
            ctx.clipper.start_canary_bait_probe(Arc::clone(ctx));
        }
        UiAction::SimulateClipperAttack => {
            ctx.update_config(|c| {
                c.protection_enabled = true;
                c.anti_clipper_enabled = true;
            });
            ctx.clipper.trigger_simulated_clipper_attack(ctx);
        }
        UiAction::ToggleDecoyWallets => {
            ctx.update_config(|c| c.decoy_wallets = !c.decoy_wallets);
        }
        UiAction::ToggleDecoyCredentials => {
            ctx.update_config(|c| c.decoy_credentials = !c.decoy_credentials);
        }
        UiAction::ToggleDecoyTelegram => {
            ctx.update_config(|c| c.decoy_telegram = !c.decoy_telegram);
        }
        UiAction::ToggleDocumentsBaits => {
            ctx.update_config(|c| c.deploy_documents_baits = !c.deploy_documents_baits);
        }
        UiAction::OpenDecoysFolder => {
            if let Ok(t) = ctx.targets.read() {
                open_folder_in_explorer(&t.canary_root);
            }
        }
        UiAction::SelectIncident(id) => {
            ctx.selected_incident_id.store(id, Ordering::Relaxed);
        }
        UiAction::ClearIncidents => {
            let inc_path = ctx
                .config
                .read()
                .map(|c| c.resolved_incidents_file(&ctx.base_dir))
                .unwrap_or_else(|_| ctx.base_dir.join("incidents.toml"));
            if let Ok(mut store) = ctx.incidents.lock() {
                store.clear(&inc_path);
            }
            ctx.selected_incident_id.store(0, Ordering::Relaxed);
            crate::tray::refresh_tray_tooltip(ctx);
        }
        UiAction::DeleteSingleIncident(id) => {
            let inc_path = ctx
                .config
                .read()
                .map(|c| c.resolved_incidents_file(&ctx.base_dir))
                .unwrap_or_else(|_| ctx.base_dir.join("incidents.toml"));
            if let Ok(mut store) = ctx.incidents.lock() {
                store.remove_by_id(id, &inc_path);
            }
            crate::tray::refresh_tray_tooltip(ctx);
        }
        UiAction::RevealIncidentFile(path) => {
            reveal_in_explorer(&path);
        }
        UiAction::KillIncidentPid(rec_id) => {
            let res = control_incident_process(ctx, rec_id, ProcessAction::Terminate);
            let inc_path = ctx
                .config
                .read()
                .map(|c| c.resolved_incidents_file(&ctx.base_dir))
                .unwrap_or_else(|_| ctx.base_dir.join("incidents.toml"));
            if let Ok(mut store) = ctx.incidents.lock() {
                if let Some(r) = store.records.iter_mut().find(|r| r.id == rec_id) {
                    r.status = match res {
                        Ok(()) => IncidentStatus::Terminated,
                        Err(e) => IncidentStatus::ActionFailed(e),
                    };
                }
                store.save(&inc_path);
            }
        }
        UiAction::WhitelistIncidentApp {
            rec_id,
            exe_path,
            relaunch,
        } => {
            let _ = control_incident_process(ctx, rec_id, ProcessAction::Resume);
            if !exe_path.starts_with('<') {
                ctx.update_config(|c| {
                    let exists = c
                        .user_exclusions
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(&exe_path));
                    if !exists {
                        c.user_exclusions.push(exe_path.clone());
                    }
                });
            }
            let inc_path = ctx
                .config
                .read()
                .map(|c| c.resolved_incidents_file(&ctx.base_dir))
                .unwrap_or_else(|_| ctx.base_dir.join("incidents.toml"));
            if let Ok(mut store) = ctx.incidents.lock() {
                if let Some(r) = store.records.iter_mut().find(|r| r.id == rec_id) {
                    r.status = IncidentStatus::UnfrozenTrusted;
                }
                store.save(&inc_path);
            }

            if relaunch && Path::new(&exe_path).exists() {
                unsafe {
                    let op = wide_null("open");
                    let target = wide_null(&exe_path);
                    let dir_opt = Path::new(&exe_path)
                        .parent()
                        .map(|p| wide_null(&p.to_string_lossy()));
                    let dir_ptr = dir_opt
                        .as_ref()
                        .map(|v| v.as_ptr())
                        .unwrap_or(std::ptr::null());
                    ShellExecuteW(
                        hwnd,
                        op.as_ptr(),
                        target.as_ptr(),
                        std::ptr::null(),
                        dir_ptr,
                        SW_SHOWNORMAL,
                    );
                }
                ctx.notify(
                    "FALCON GUARD // ДОВЕРЕННАЯ ПРОГРАММА",
                    &format!("Добавлена в Белый список и запущена:\n{exe_path}"),
                    false,
                );
            } else {
                ctx.notify(
                    "FALCON GUARD // БЕЛЫЙ СПИСОК",
                    &format!("Программа добавлена в исключения:\n{exe_path}"),
                    false,
                );
            }
        }
        UiAction::AddWhitelistExe => {
            if let Some(picked_exe) =
                prompt_open_exe_dialog(hwnd, "Выберите доверенную программу (.exe)")
            {
                ctx.update_config(|c| {
                    let exists = c
                        .user_exclusions
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(&picked_exe));
                    if !exists {
                        c.user_exclusions.push(picked_exe);
                    }
                });
            }
        }
        UiAction::RemoveWhitelistIndex(idx) => {
            ctx.update_config(|c| {
                if idx < c.user_exclusions.len() {
                    c.user_exclusions.remove(idx);
                }
            });
        }
        UiAction::ToggleAutostart => {
            let next = !is_autostart_enabled();
            let mode = ctx
                .config
                .read()
                .map(|c| c.response_mode)
                .unwrap_or(ResponseMode::Terminate);
            let _ = set_autostart(next, mode);
        }
        UiAction::ToggleNotifications => {
            ctx.update_config(|c| c.enable_notifications = !c.enable_notifications);
        }
        UiAction::ToggleMinimizeToTray => {
            ctx.update_config(|c| c.minimize_to_tray = !c.minimize_to_tray);
        }
        UiAction::ToggleKernelAuditSetting => {
            ctx.update_config(|c| {
                c.use_kernel_audit_when_elevated = !c.use_kernel_audit_when_elevated
            });
        }
        UiAction::ToggleFreezeInProtectedApps => {
            ctx.update_config(|c| c.freeze_in_protected_apps = !c.freeze_in_protected_apps);
        }
        UiAction::CreateDesktopShortcut => match create_desktop_shortcut(&ctx.base_dir) {
            Ok(lnk_path) => {
                set_flash_message(&format!(">> ЯРЛЫК СОЗДАН: {}", lnk_path.display()));
                ctx.notify(
                    "FALCON GUARD // ЯРЛЫК",
                    "Ярлык FalconGuard добавлен на Рабочий стол!",
                    false,
                );
            }
            Err(e) => {
                set_flash_message(&format!(">> ОШИБКА ЯРЛЫКА: {e}"));
            }
        },
    }
}

/// Acts on the process of a journal record, unless its PID now belongs to another process.
fn control_incident_process(
    ctx: &Arc<AppContext>,
    rec_id: u64,
    action: ProcessAction,
) -> Result<(), String> {
    let (pid, started) = ctx
        .incidents
        .lock()
        .ok()
        .and_then(|store| {
            let rec = store.records.iter().find(|r| r.id == rec_id)?;
            Some((rec.pid, rec.process_started))
        })
        .ok_or_else(|| "Запись не найдена".to_string())?;
    control_process(pid, started, action)
}

fn run_add_custom_protected_app_wizard(owner: HWND, ctx: &Arc<AppContext>) {
    let Some(exe_str) = prompt_open_exe_dialog(
        owner,
        "Шаг 1 из 2: Выберите программу (.exe), которую хотите защитить (например, второй Telegram.exe)",
    ) else {
        return;
    };

    let exe_path = PathBuf::from(&exe_str);
    let app_stem = exe_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "CustomApp".to_string());

    let mut auto_folder: Option<PathBuf> = None;
    if let Some(parent) = exe_path.parent() {
        for sub in ["tdata", "wallets", "config", "User Data"] {
            let candidate = parent.join(sub);
            if candidate.is_dir() {
                auto_folder = Some(candidate);
                break;
            }
        }
    }

    let chosen_dir = if let Some(suggested_dir) = auto_folder {
        let question = format!(
            "Рядом с «{app_stem}» найдена папка сессии:\n{}\n\nВзять её под охрану автоматически?\n\n• «Да» — защитить сразу\n• «Нет» — выбрать другую папку вручную",
            suggested_dir.display()
        );
        let ans = unsafe {
            let q_wide = wide_null(&question);
            let t_wide = wide_null("FALCON GUARD // Автопоиск папки сессии");
            MessageBoxW(
                owner,
                q_wide.as_ptr(),
                t_wide.as_ptr(),
                MB_YESNOCANCEL | MB_ICONQUESTION,
            )
        };
        if ans == IDYES {
            Some(suggested_dir)
        } else if ans == IDNO {
            let prompt = format!(
                "Шаг 2 из 2: Выберите папку сессии/данных, доступную ТОЛЬКО для {app_stem}.exe"
            );
            prompt_browse_folder_dialog(owner, &prompt)
        } else {
            None
        }
    } else {
        let prompt = format!(
            "Шаг 2 из 2: Выберите папку сессии/данных, доступную ТОЛЬКО для {app_stem}.exe"
        );
        prompt_browse_folder_dialog(owner, &prompt)
    };

    let Some(protected_dir) = chosen_dir else {
        return;
    };

    let parent_hint = exe_path
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let display_name = format!("{app_stem} ({parent_hint})");

    ctx.update_config(|c| {
        c.add_custom_protected_app(display_name.clone(), protected_dir.clone(), exe_path);
    });

    if let Some(st_lock) = GUI_STATE.get() {
        if let Ok(mut st) = st_lock.lock() {
            st.scroll_apps = 0;
            st.status_flash = Some(format!(
                ">> ПОД ОХРАНОЙ: {display_name} -> {}",
                protected_dir.display()
            ));
        }
    }
}

fn prompt_open_exe_dialog(owner: HWND, title_text: &str) -> Option<String> {
    unsafe {
        let filter: Vec<u16> = "Программы (*.exe)\0*.exe\0Все файлы (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let title = wide_null(title_text);
        let mut file_buf = vec![0u16; 1024];

        let mut ofn: OPENFILENAMEW = zeroed();
        ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = owner;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = file_buf.as_mut_ptr();
        ofn.nMaxFile = file_buf.len() as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

        if GetOpenFileNameW(&mut ofn) != 0 {
            let end = file_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(file_buf.len());
            if end > 0 {
                return Some(String::from_utf16_lossy(&file_buf[..end]));
            }
        }
        None
    }
}

fn prompt_browse_folder_dialog(owner: HWND, title_text: &str) -> Option<PathBuf> {
    unsafe {
        let title = wide_null(title_text);
        let mut display_buf = [0u16; MAX_PATH as usize];

        let mut bi: BROWSEINFOW = zeroed();
        bi.hwndOwner = owner;
        bi.pszDisplayName = display_buf.as_mut_ptr();
        bi.lpszTitle = title.as_ptr();
        bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;

        let pidl = SHBrowseForFolderW(&bi);
        if pidl.is_null() {
            return None;
        }

        let mut path_buf = [0u16; 1024];
        let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr());
        CoTaskMemFree(pidl as *const _);

        if ok != 0 {
            let end = path_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(path_buf.len());
            if end > 0 {
                return Some(PathBuf::from(String::from_utf16_lossy(&path_buf[..end])));
            }
        }
        None
    }
}

fn set_flash_message(msg: &str) {
    if let Some(st_lock) = GUI_STATE.get() {
        if let Ok(mut st) = st_lock.lock() {
            st.status_flash = Some(msg.to_string());
        }
    }
}

fn create_desktop_shortcut(base_dir: &Path) -> Result<PathBuf, String> {
    use std::os::windows::process::CommandExt;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let clean_exe = exe.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    let user_profile = std::env::var("USERPROFILE").map_err(|e| e.to_string())?;
    let desktop = PathBuf::from(user_profile).join("Desktop");
    let _ = std::fs::remove_file(desktop.join("CanaryGuard.lnk"));
    let lnk_path = desktop.join("FalconGuard.lnk");

    let esc_lnk = lnk_path.to_string_lossy().replace('\'', "''");
    let esc_exe = clean_exe.replace('\'', "''");
    let esc_dir = base_dir.to_string_lossy().replace('\'', "''");

    let ps = format!(
        "$ws = New-Object -ComObject WScript.Shell; \
         $s = $ws.CreateShortcut('{esc_lnk}'); \
         $s.TargetPath = '{esc_exe}'; \
         $s.WorkingDirectory = '{esc_dir}'; \
         $s.IconLocation = '{esc_exe},0'; \
         $s.Description = 'FalconGuard — Neo-Pixel Anti-Stealer Shield'; \
         $s.Save()"
    );

    let out = Command::new("powershell.exe")
        .creation_flags(0x0800_0000)
        .args(["-WindowStyle", "Hidden", "-NoProfile", "-Command", &ps])
        .output()
        .map_err(|e| e.to_string())?;

    if out.status.success() {
        Ok(lnk_path)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

// ============================================================================
// NEO-PIXEL 8-BIT TACTICAL HUD RENDERER
// ============================================================================

fn render_full_ui(hwnd: HWND, canvas: &mut OffscreenCanvas, fonts: &FontBank, scale: f32) {
    let Some(ctx) = GUI_CTX.get() else {
        return;
    };
    let Some(st_lock) = GUI_STATE.get() else {
        return;
    };
    let (active_tab, mx, my, scroll_apps, scroll_inc, scroll_wl, flash_msg, ram_mb) = {
        let mut st = st_lock.lock().unwrap();
        st.hit_regions.clear();
        st.incident_rows.clear();
        (
            st.active_tab,
            st.mouse_x,
            st.mouse_y,
            st.scroll_apps,
            st.scroll_incidents,
            st.scroll_whitelist,
            st.status_flash.clone(),
            st.ram_mb,
        )
    };

    let s = |v: i32| -> i32 { (v as f32 * scale).round() as i32 };
    let px = (2.0 * scale).round().max(2.0) as i32;
    let mut hits: Vec<HitRegion> = Vec::with_capacity(64);
    let mut inc_rows: Vec<IncidentRowHit> = Vec::new();

    // 1. CRT / OLED Scanline & Dot-Matrix Tactical Background
    canvas.clear_neo_pixel_bg(BG_BASE, BG_SCANLINE, BG_GRID_DOT, s(24));

    // Outer 2px crisp pixel window frame (when not maximized)
    let is_max = unsafe { IsZoomed(hwnd) != 0 };

    // 2. Custom Frameless Top 8-Bit Titlebar HUD (`40px` tall)
    let top_h = s(40);
    canvas.fill_rect(RectI::new(0, 0, canvas.width, top_h), BG_HUD_TOP);
    canvas.fill_rect(RectI::new(0, top_h - px, canvas.width, px), BORDER_PIXEL);
    // Neon green corner dash at top-left
    canvas.fill_rect(RectI::new(0, top_h - px, s(256), px), NEON_GREEN);

    canvas.blit_brand_logo(s(12), s(8), s(24));
    canvas.draw_text(
        "FALCON // GUARD",
        RectI::new(s(44), 0, s(200), top_h),
        fonts.h3,
        NEON_GREEN,
        TextAlign::Left,
        false,
    );

    let (shield_on, clipper_on) = ctx
        .config
        .read()
        .map(|c| (c.protection_enabled, c.anti_clipper_enabled))
        .unwrap_or((true, true));
    let telemetry = format!(
        "[ CORE: {} ]  [ CLIPPER: {} ]  [ RAM: {:.1} MB ]  [ {} ]",
        if shield_on { "ONLINE" } else { "PAUSED" },
        if shield_on && clipper_on { "GUARD" } else { "OFF" },
        ram_mb.max(1.0),
        if ctx.is_elevated {
            "KERNEL-4663"
        } else {
            "RM-WATCH"
        }
    );
    canvas.draw_text(
        &telemetry,
        RectI::new(s(264), 0, canvas.width - s(420), top_h),
        fonts.small_bold,
        TEXT_DIM,
        TextAlign::Left,
        false,
    );

    // Custom 8-Bit Window Buttons: `[ _ ]` `[ □ ]` `[ X ]`
    let btn_w = s(44);
    let btn_h = top_h - px * 2;
    let bx_close = canvas.width - btn_w - s(4);
    let bx_max = bx_close - btn_w - s(2);
    let bx_min = bx_max - btn_w - s(2);

    for (bx, sym, is_close, act) in [
        (bx_min, "_", false, UiAction::WinMinimize),
        (
            bx_max,
            if is_max { "❐" } else { "□" },
            false,
            UiAction::WinMaximizeRestore,
        ),
        (bx_close, "X", true, UiAction::WinClose),
    ] {
        let br = RectI::new(bx, px, btn_w, btn_h);
        let hov = br.contains(mx, my);
        if hov {
            canvas.fill_rect(br, if is_close { NEON_RED } else { BG_PANEL_HOVER });
        }
        canvas.draw_text(
            sym,
            br,
            fonts.body_bold,
            if hov && is_close {
                0xFFFFFF
            } else if hov {
                NEON_GREEN
            } else {
                TEXT_MID
            },
            TextAlign::Center,
            false,
        );
        hits.push(HitRegion {
            rect: br,
            action: act,
        });
    }

    // 3. Left Arcade Tactical Sidebar
    let sidebar_w = s(256);
    let body_y = top_h;
    let body_h = canvas.height - top_h;
    canvas.fill_rect(RectI::new(0, body_y, sidebar_w, body_h), BG_SIDEBAR);
    canvas.fill_rect(
        RectI::new(sidebar_w - px, body_y, px, body_h),
        BORDER_PIXEL,
    );

    // Sidebar Hero Crest Block
    let crest_box = RectI::new(s(14), body_y + s(14), sidebar_w - s(28), s(68));
    canvas.draw_pixel_panel(
        crest_box,
        px,
        2,
        BG_PANEL_ALT,
        BORDER_PIXEL,
        Some(NEON_GREEN),
    );
    canvas.blit_brand_logo(crest_box.x + s(12), crest_box.y + s(10), s(48));
    canvas.draw_text(
        "FALCON GUARD",
        RectI::new(crest_box.x + s(70), crest_box.y + s(12), crest_box.w - s(78), s(22)),
        fonts.h3,
        TEXT_BRIGHT,
        TextAlign::Left,
        false,
    );
    canvas.draw_text(
        "8-BIT TACTICAL v2.0",
        RectI::new(crest_box.x + s(70), crest_box.y + s(35), crest_box.w - s(78), s(18)),
        fonts.small_bold,
        NEON_GREEN,
        TextAlign::Left,
        false,
    );

    let inc_count = ctx.incidents.lock().map(|g| g.records.len()).unwrap_or(0);
    let active_apps_cnt = ctx
        .config
        .read()
        .map(|c| c.active_protected_apps_count())
        .unwrap_or(0);

    let nav_items: [(TabId, &str, &[u8; 8], Option<usize>, bool); 6] = [
        (TabId::Dashboard, "ОБЗОР СИСТЕМЫ", &ICON_SHIELD, None, false),
        (
            TabId::ProtectedApps,
            "ЗАЩИТА ПРОГРАММ",
            &ICON_APPS,
            if active_apps_cnt > 0 {
                Some(active_apps_cnt)
            } else {
                None
            },
            true,
        ),
        (TabId::Traps, "ЛОВУШКИ И БУФЕР", &ICON_TRAP, None, false),
        (
            TabId::Incidents,
            "ЖУРНАЛ УГРОЗ",
            &ICON_SKULL,
            if inc_count > 0 { Some(inc_count) } else { None },
            false,
        ),
        (TabId::Whitelist, "БЕЛЫЙ СПИСОК", &ICON_STAR, None, false),
        (TabId::Settings, "НАСТРОЙКИ", &ICON_GEAR, None, false),
    ];

    let mut nav_y = body_y + s(98);
    let icon_scale = (2.0 * scale).round().max(2.0) as i32;
    for (tab, label, sprite, badge_opt, green_badge) in nav_items {
        let item_r = RectI::new(s(14), nav_y, sidebar_w - s(28), s(42));
        let is_active = active_tab == tab;
        let is_hover = item_r.contains(mx, my);

        if is_active {
            canvas.draw_pixel_panel(
                item_r,
                px,
                2,
                NEON_GREEN_DARK,
                NEON_GREEN,
                None,
            );
        } else if is_hover {
            canvas.draw_pixel_panel(item_r, px, 2, BG_PANEL_HOVER, BORDER_PIXEL, None);
        }

        let icon_col = if is_active {
            NEON_GREEN
        } else if is_hover {
            TEXT_BRIGHT
        } else {
            TEXT_DIM
        };
        canvas.draw_pixel_icon_8(
            item_r.x + s(14),
            item_r.y + (item_r.h - 8 * icon_scale) / 2,
            icon_scale,
            sprite,
            icon_col,
        );

        canvas.draw_text(
            label,
            RectI::new(item_r.x + s(38), item_r.y, item_r.w - s(76), item_r.h),
            if is_active { fonts.body_bold } else { fonts.body },
            if is_active {
                NEON_GREEN
            } else if is_hover {
                TEXT_BRIGHT
            } else {
                TEXT_MID
            },
            TextAlign::Left,
            false,
        );

        if let Some(cnt) = badge_opt {
            let badge_r = RectI::new(
                item_r.x + item_r.w - s(38),
                item_r.y + s(10),
                s(28),
                s(22),
            );
            let (bg, fg) = if green_badge {
                (0x0A3B22, NEON_GREEN)
            } else {
                (NEON_RED, 0xFFFFFF)
            };
            canvas.fill_rect(badge_r, bg);
            canvas.draw_text(
                &cnt.min(99).to_string(),
                badge_r,
                fonts.small_bold,
                fg,
                TextAlign::Center,
                false,
            );
        }

        hits.push(HitRegion {
            rect: item_r,
            action: UiAction::SwitchTab(tab),
        });
        nav_y += s(48);
    }

    // Bottom Privilege Module in Sidebar
    let elev_card = RectI::new(
        s(14),
        canvas.height - s(106),
        sidebar_w - s(28),
        s(90),
    );
    canvas.draw_pixel_panel(elev_card, px, 2, BG_PANEL_ALT, BORDER_PIXEL, None);
    if ctx.is_elevated {
        canvas.draw_text(
            "[ ROOT: ADMIN ACTIVE ]",
            RectI::new(elev_card.x + s(12), elev_card.y + s(10), elev_card.w - s(24), s(20)),
            fonts.small_bold,
            NEON_GREEN,
            TextAlign::Left,
            false,
        );
        canvas.draw_text(
            "Ядерный аудит wevtapi.dll (Event 4663) без скачков ОЗУ",
            RectI::new(elev_card.x + s(12), elev_card.y + s(32), elev_card.w - s(24), s(46)),
            fonts.small,
            TEXT_MID,
            TextAlign::Left,
            true,
        );
    } else {
        canvas.draw_text(
            "[ USER MODE ]",
            RectI::new(elev_card.x + s(12), elev_card.y + s(8), elev_card.w - s(24), s(18)),
            fonts.small_bold,
            NEON_AMBER,
            TextAlign::Left,
            false,
        );
        canvas.draw_text(
            "Детектор: Restart Manager",
            RectI::new(elev_card.x + s(12), elev_card.y + s(26), elev_card.w - s(24), s(18)),
            fonts.small,
            TEXT_DIM,
            TextAlign::Left,
            false,
        );
        let uac_btn = RectI::new(
            elev_card.x + s(10),
            elev_card.y + s(50),
            elev_card.w - s(20),
            s(30),
        );
        draw_8bit_button(
            canvas,
            fonts,
            px,
            uac_btn,
            "[ УСИЛИТЬ: UAC ]",
            BG_PANEL,
            NEON_AMBER,
            NEON_AMBER,
            uac_btn.contains(mx, my),
        );
        hits.push(HitRegion {
            rect: uac_btn,
            action: UiAction::ElevateAdmin,
        });
    }

    // 4. Main Content Viewport
    let content_x = sidebar_w + s(26);
    let content_w = (canvas.width - content_x - s(26)).max(s(400));
    let content_top = top_h + s(18);

    match active_tab {
        TabId::Dashboard => render_tab_dashboard(
            canvas,
            fonts,
            scale,
            px,
            ctx,
            content_x,
            content_top,
            content_w,
            mx,
            my,
            &mut hits,
        ),
        TabId::ProtectedApps => render_tab_protected_apps(
            canvas,
            fonts,
            scale,
            px,
            ctx,
            content_x,
            content_top,
            content_w,
            mx,
            my,
            scroll_apps,
            flash_msg.as_deref(),
            &mut hits,
        ),
        TabId::Traps => render_tab_traps(
            canvas,
            fonts,
            scale,
            px,
            ctx,
            content_x,
            content_top,
            content_w,
            mx,
            my,
            &mut hits,
        ),
        TabId::Incidents => render_tab_incidents(
            canvas,
            fonts,
            scale,
            px,
            ctx,
            content_x,
            content_top,
            content_w,
            mx,
            my,
            scroll_inc,
            &mut hits,
            &mut inc_rows,
        ),
        TabId::Whitelist => render_tab_whitelist(
            canvas,
            fonts,
            scale,
            px,
            ctx,
            content_x,
            content_top,
            content_w,
            mx,
            my,
            scroll_wl,
            &mut hits,
        ),
        TabId::Settings => render_tab_settings(
            canvas,
            fonts,
            scale,
            px,
            ctx,
            content_x,
            content_top,
            content_w,
            mx,
            my,
            flash_msg.as_deref(),
            &mut hits,
        ),
    }

    if !is_max {
        // Subtle crisp outer 1px border around frameless window
        let w = canvas.width;
        let h = canvas.height;
        canvas.fill_rect(RectI::new(0, 0, w, 1), BORDER_PIXEL);
        canvas.fill_rect(RectI::new(0, h - 1, w, 1), BORDER_PIXEL);
        canvas.fill_rect(RectI::new(0, 0, 1, h), BORDER_PIXEL);
        canvas.fill_rect(RectI::new(w - 1, 0, 1, h), BORDER_PIXEL);
    }

    if let Ok(mut st) = st_lock.lock() {
        st.hit_regions = hits;
        st.incident_rows = inc_rows;
    }
}

#[allow(clippy::too_many_arguments)]
fn render_tab_dashboard(
    canvas: &mut OffscreenCanvas,
    fonts: &FontBank,
    scale: f32,
    px: i32,
    ctx: &Arc<AppContext>,
    cx: i32,
    cy_top: i32,
    cw: i32,
    mx: i32,
    my: i32,
    hits: &mut Vec<HitRegion>,
) {
    let s = |v: i32| -> i32 { (v as f32 * scale).round() as i32 };
    let cfg = ctx.config.read().unwrap().clone();
    let (decoy_count, protected_count) = {
        let t = ctx.targets.read().unwrap();
        (t.canary_files.len(), t.protected_groups.len())
    };
    let inc_count = ctx.incidents.lock().map(|g| g.records.len()).unwrap_or(0);

    canvas.draw_text(
        "// КОМАНДНЫЙ ЦЕНТР FALCON GUARD",
        RectI::new(cx, cy_top, cw, s(28)),
        fonts.h1,
        TEXT_BRIGHT,
        TextAlign::Left,
        false,
    );
    canvas.draw_text(
        "Защита сессий Telegram, Discord, Steam, кошельков и приманки против стиллеров",
        RectI::new(cx, cy_top + s(30), cw, s(18)),
        fonts.small,
        TEXT_MID,
        TextAlign::Left,
        false,
    );

    // Hero Arcade Status Panel
    let hero_r = RectI::new(cx, cy_top + s(60), cw, s(122));
    let (accent, status_tag, status_desc) = if cfg.protection_enabled {
        (
            NEON_GREEN,
            "[ СТАТУС: ЩИТ АКТИВЕН ]",
            "Все файлы-приманки и защищённые программы находятся под охраной. Кэш-папки игнорируются (защита от ложных срабатываний активна).",
        )
    } else {
        (
            NEON_AMBER,
            "[ СТАТУС: НА ПАУЗЕ ]",
            "Охрана временно приостановлена. Нажмите [ ВКЛЮЧИТЬ ] для запуска перехватчика.",
        )
    };

    canvas.draw_pixel_panel(hero_r, px, 3, BG_PANEL, BORDER_PIXEL, Some(accent));
    canvas.blit_brand_logo(hero_r.x + s(20), hero_r.y + s(25), s(72));

    canvas.draw_text(
        status_tag,
        RectI::new(hero_r.x + s(110), hero_r.y + s(18), hero_r.w - s(330), s(24)),
        fonts.h2,
        accent,
        TextAlign::Left,
        false,
    );
    canvas.draw_text(
        status_desc,
        RectI::new(hero_r.x + s(110), hero_r.y + s(48), hero_r.w - s(330), s(54)),
        fonts.body,
        TEXT_MID,
        TextAlign::Left,
        true,
    );

    let toggle_btn = RectI::new(hero_r.x + hero_r.w - s(204), hero_r.y + s(18), s(186), s(38));
    if cfg.protection_enabled {
        draw_8bit_button(
            canvas,
            fonts,
            px,
            toggle_btn,
            "[ ПАУЗА ]",
            BG_PANEL_ALT,
            BORDER_PIXEL,
            TEXT_BRIGHT,
            toggle_btn.contains(mx, my),
        );
    } else {
        draw_8bit_button(
            canvas,
            fonts,
            px,
            toggle_btn,
            "[ ВКЛЮЧИТЬ ЩИТ ]",
            NEON_GREEN,
            NEON_GREEN,
            0x04120A,
            toggle_btn.contains(mx, my),
        );
    }
    hits.push(HitRegion {
        rect: toggle_btn,
        action: UiAction::ToggleProtection,
    });

    let sim_btn = RectI::new(hero_r.x + hero_r.w - s(204), hero_r.y + s(66), s(186), s(38));
    draw_8bit_button(
        canvas,
        fonts,
        px,
        sim_btn,
        "[ ТЕСТ АТАКИ ]",
        NEON_GREEN_DARK,
        NEON_GREEN,
        NEON_GREEN,
        sim_btn.contains(mx, my),
    );
    hits.push(HitRegion {
        rect: sim_btn,
        action: UiAction::SimulateAttack,
    });

    // 4 Pixel Telemetry Boxes
    let gap = s(14);
    let card_w = (cw - gap * 3) / 4;
    let stat_y = cy_top + s(198);
    let stat_h = s(92);

    let up_secs = ctx.start_instant.elapsed().as_secs();
    let uptime_str = format!(
        "{:02}:{:02}:{:02}",
        up_secs / 3600,
        (up_secs % 3600) / 60,
        up_secs % 60
    );

    let stats = [
        (
            "ЛОВУШКИ",
            format!("{decoy_count} ФАЙЛОВ"),
            NEON_GREEN,
            Some(UiAction::SwitchTab(TabId::Traps)),
        ),
        (
            "ПРОГРАММЫ",
            format!("{protected_count} ПОД ОХРАНОЙ"),
            NEON_CYAN,
            Some(UiAction::SwitchTab(TabId::ProtectedApps)),
        ),
        (
            "ОТРАЖЕНО УГРОЗ",
            inc_count.to_string(),
            if inc_count > 0 { NEON_RED } else { TEXT_BRIGHT },
            Some(UiAction::SwitchTab(TabId::Incidents)),
        ),
        ("АПТАЙМ", uptime_str, TEXT_BRIGHT, None),
    ];

    for (idx, (label, val, color, act_opt)) in stats.into_iter().enumerate() {
        let rx = cx + (idx as i32) * (card_w + gap);
        let cr = RectI::new(rx, stat_y, card_w, stat_h);
        let hov = act_opt.is_some() && cr.contains(mx, my);
        canvas.draw_pixel_panel(
            cr,
            px,
            2,
            if hov { BG_PANEL_HOVER } else { BG_PANEL },
            if hov { color } else { BORDER_PIXEL },
            if hov { Some(color) } else { None },
        );
        canvas.draw_text(
            label,
            RectI::new(cr.x + s(14), cr.y + s(12), cr.w - s(24), s(16)),
            fonts.small_bold,
            TEXT_DIM,
            TextAlign::Left,
            false,
        );
        canvas.draw_text(
            &val,
            RectI::new(cr.x + s(14), cr.y + s(38), cr.w - s(24), s(36)),
            if idx == 1 { fonts.h2 } else { fonts.stat_num },
            color,
            TextAlign::Left,
            false,
        );
        if let Some(act) = act_opt {
            hits.push(HitRegion {
                rect: cr,
                action: act,
            });
        }
    }

    canvas.draw_text(
        "// ПРОТОКОЛ НЕЙТРАЛИЗАЦИИ НАРУШИТЕЛЕЙ",
        RectI::new(cx, cy_top + s(308), cw, s(22)),
        fonts.h3,
        TEXT_BRIGHT,
        TextAlign::Left,
        false,
    );

    let modes = [
        (
            ResponseMode::Terminate,
            "[X] TERMINATE — МГНОВЕННОЕ УНИЧТОЖЕНИЕ",
            if cfg.freeze_in_protected_apps {
                "Вырубает процесс, тронувший приманку. В папках программ — заморозка (меняется в Настройках)."
            } else {
                "Принудительно вырубает чужой процесс при попытке прочитать секретный файл сессии или приманку."
            },
        ),
        (
            ResponseMode::Suspend,
            "[#] SUSPEND — КАРАНТИН И ЗАМОРОЗКА",
            "Замораживает все потоки процесса (NtSuspendProcess). Позволяет разморозить программу в Журнале угроз.",
        ),
        (
            ResponseMode::Alert,
            "[!] ALERT — ТОЛЬКО СИГНАЛ ТРЕВОГИ",
            "Не останавливает процессы — показывает уведомление Windows 11 и сохраняет событие в Журнал угроз.",
        ),
    ];

    let mut my_cursor = cy_top + s(338);
    for (m, title, desc) in modes {
        let mr = RectI::new(cx, my_cursor, cw, s(66));
        let selected = cfg.response_mode == m;
        let hov = mr.contains(mx, my);
        canvas.draw_pixel_panel(
            mr,
            px,
            2,
            if selected {
                NEON_GREEN_DARK
            } else if hov {
                BG_PANEL_HOVER
            } else {
                BG_PANEL
            },
            if selected { NEON_GREEN } else { BORDER_PIXEL },
            if selected { Some(NEON_GREEN) } else { None },
        );

        // 8-Bit Square Pixel Selector Box
        let box_r = RectI::new(mr.x + s(18), mr.y + s(23), s(20), s(20));
        canvas.draw_pixel_panel(
            box_r,
            px,
            0,
            BG_BASE,
            if selected { NEON_GREEN } else { TEXT_DIM },
            None,
        );
        if selected {
            canvas.fill_rect(
                RectI::new(box_r.x + px * 2, box_r.y + px * 2, box_r.w - px * 4, box_r.h - px * 4),
                NEON_GREEN,
            );
        }

        canvas.draw_text(
            title,
            RectI::new(mr.x + s(52), mr.y + s(11), mr.w - s(68), s(20)),
            fonts.body_bold,
            if selected { NEON_GREEN } else { TEXT_BRIGHT },
            TextAlign::Left,
            false,
        );
        canvas.draw_text(
            desc,
            RectI::new(mr.x + s(52), mr.y + s(34), mr.w - s(68), s(22)),
            fonts.small,
            TEXT_MID,
            TextAlign::Left,
            false,
        );

        hits.push(HitRegion {
            rect: mr,
            action: UiAction::SetMode(m),
        });
        my_cursor += s(74);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_tab_protected_apps(
    canvas: &mut OffscreenCanvas,
    fonts: &FontBank,
    scale: f32,
    px: i32,
    ctx: &Arc<AppContext>,
    cx: i32,
    cy_top: i32,
    cw: i32,
    mx: i32,
    my: i32,
    scroll: i32,
    flash_msg: Option<&str>,
    hits: &mut Vec<HitRegion>,
) {
    let s = |v: i32| -> i32 { (v as f32 * scale).round() as i32 };
    let cfg = ctx.config.read().unwrap().clone();

    canvas.draw_text(
        "// ЗАЩИТА ПРОГРАММ И СЕССИЙ",
        RectI::new(cx, cy_top, cw - s(400), s(28)),
        fonts.h1,
        TEXT_BRIGHT,
        TextAlign::Left,
        false,
    );
    canvas.draw_text(
        "Охрана секретных файлов (кэш и проверка папок файловыми менеджерами не вызывают ложных тревог)",
        RectI::new(cx, cy_top + s(30), cw - s(400), s(18)),
        fonts.small,
        TEXT_MID,
        TextAlign::Left,
        false,
    );

    let add_btn = RectI::new(cx + cw - s(390), cy_top + s(4), s(256), s(38));
    draw_8bit_button(
        canvas,
        fonts,
        px,
        add_btn,
        "[ + ДОБАВИТЬ ПРОГРАММУ ]",
        NEON_GREEN,
        NEON_GREEN,
        0x04120A,
        add_btn.contains(mx, my),
    );
    hits.push(HitRegion {
        rect: add_btn,
        action: UiAction::AddCustomProtectedApp,
    });

    let scan_btn = RectI::new(cx + cw - s(124), cy_top + s(4), s(124), s(38));
    draw_8bit_button(
        canvas,
        fonts,
        px,
        scan_btn,
        "[ АВТОПОИСК ]",
        BG_PANEL,
        BORDER_PIXEL,
        TEXT_BRIGHT,
        scan_btn.contains(mx, my),
    );
    hits.push(HitRegion {
        rect: scan_btn,
        action: UiAction::RescanInstalledApps,
    });

    let list_top = cy_top + s(64);
    let footer_h = s(48);
    let avail_h = (canvas.height - list_top - footer_h - s(10)).max(s(220));
    let card_h = s(84);
    let card_step = s(92);
    let max_vis = ((avail_h + s(8)) / card_step).max(1) as usize;

    let total = cfg.protected_apps.len();
    let start_idx = (scroll as usize).min(total.saturating_sub(1));

    for (vi, (real_idx, rule)) in cfg
        .protected_apps
        .iter()
        .enumerate()
        .skip(start_idx)
        .take(max_vis)
        .enumerate()
    {
        let cy = list_top + (vi as i32) * card_step;
        let card = RectI::new(cx, cy, cw, card_h);
        let dir_exists = rule.directory.exists();
        let active = rule.enabled && dir_exists;

        canvas.draw_pixel_panel(
            card,
            px,
            2,
            BG_PANEL,
            if active { NEON_GREEN } else { BORDER_PIXEL },
            if active { Some(NEON_GREEN) } else { None },
        );

        let cat_r = RectI::new(card.x + s(14), card.y + s(11), s(132), s(20));
        canvas.fill_rect(
            cat_r,
            if rule.is_custom {
                0x0C2636
            } else {
                NEON_GREEN_DARK
            },
        );
        canvas.draw_text(
            &rule.category.to_uppercase(),
            cat_r,
            fonts.small_bold,
            if rule.is_custom { NEON_CYAN } else { NEON_GREEN },
            TextAlign::Center,
            false,
        );

        canvas.draw_text(
            &rule.name,
            RectI::new(card.x + s(156), card.y + s(9), card.w - s(350), s(24)),
            fonts.body_bold,
            TEXT_BRIGHT,
            TextAlign::Left,
            false,
        );
        canvas.draw_text(
            &format!("ПАПКА: {}", rule.directory.display()),
            RectI::new(card.x + s(14), card.y + s(37), card.w - s(220), s(18)),
            fonts.small,
            TEXT_MID,
            TextAlign::Left,
            false,
        );

        let primary_exe = rule
            .allowed_executables
            .first()
            .cloned()
            .unwrap_or_else(|| "—".to_string());
        let extra_cnt = rule.allowed_executables.len().saturating_sub(1);
        let exe_line = if extra_cnt > 0 {
            format!("ДОСТУП: {primary_exe} (+{extra_cnt})")
        } else {
            format!("ДОСТУП: {primary_exe}")
        };
        canvas.draw_text(
            &exe_line,
            RectI::new(card.x + s(14), card.y + s(57), card.w - s(220), s(18)),
            fonts.small,
            TEXT_DIM,
            TextAlign::Left,
            false,
        );

        let add_exe_r = RectI::new(card.x + card.w - s(196), card.y + s(26), s(62), s(30));
        draw_8bit_button(
            canvas,
            fonts,
            px,
            add_exe_r,
            "+.EXE",
            BG_PANEL_ALT,
            BORDER_PIXEL,
            TEXT_MID,
            add_exe_r.contains(mx, my),
        );
        hits.push(HitRegion {
            rect: add_exe_r,
            action: UiAction::AddExtraExeToProtectedApp(real_idx),
        });

        let del_r = RectI::new(card.x + card.w - s(126), card.y + s(26), s(44), s(30));
        draw_8bit_button(
            canvas,
            fonts,
            px,
            del_r,
            "X",
            BG_PANEL_ALT,
            BORDER_PIXEL,
            NEON_RED,
            del_r.contains(mx, my),
        );
        hits.push(HitRegion {
            rect: del_r,
            action: UiAction::RemoveProtectedApp(real_idx),
        });

        let sw_r = RectI::new(card.x + card.w - s(70), card.y + s(28), s(54), s(26));
        canvas.draw_8bit_switch(sw_r, px, active, sw_r.contains(mx, my));
        hits.push(HitRegion {
            rect: sw_r,
            action: UiAction::ToggleProtectedApp(real_idx),
        });
    }

    let foot_y = canvas.height - footer_h;
    if let Some(msg) = flash_msg {
        canvas.draw_text(
            msg,
            RectI::new(cx, foot_y, cw, s(24)),
            fonts.body_bold,
            NEON_GREEN,
            TextAlign::Left,
            false,
        );
    } else {
        canvas.draw_text(
            &format!(
                ">> ОБЪЕКТОВ В СПИСКЕ: {total} (КОЛЁСИКО МЫШИ ДЛЯ ПРОКРУТКИ) • ПОДДЕРЖКА МУЛЬТИ-TELEGRAM, DISCORD, STEAM, КОШЕЛЬКОВ",
            ),
            RectI::new(cx, foot_y, cw, s(24)),
            fonts.small,
            TEXT_DIM,
            TextAlign::Left,
            false,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn render_tab_traps(
    canvas: &mut OffscreenCanvas,
    fonts: &FontBank,
    scale: f32,
    px: i32,
    ctx: &Arc<AppContext>,
    cx: i32,
    cy_top: i32,
    cw: i32,
    mx: i32,
    my: i32,
    hits: &mut Vec<HitRegion>,
) {
    let s = |v: i32| -> i32 { (v as f32 * scale).round() as i32 };
    let cfg = ctx.config.read().unwrap().clone();
    let clipper_note = ctx.clipper.status_note();
    let probing = ctx.clipper.is_probe_running();

    canvas.draw_text(
        "// ANTI-CLIPPER И ФАЙЛЫ-ЛОВУШКИ",
        RectI::new(cx, cy_top, cw, s(28)),
        fonts.h1,
        TEXT_BRIGHT,
        TextAlign::Left,
        false,
    );
    canvas.draw_text(
        "Защита буфера обмена от подмены криптокошельков + приманки против инфостиллеров",
        RectI::new(cx, cy_top + s(30), cw, s(18)),
        fonts.small,
        TEXT_MID,
        TextAlign::Left,
        false,
    );

    // Featured Anti-Clipper Shield Panel
    let clip_card = RectI::new(cx, cy_top + s(58), cw, s(86));
    let clip_hov = clip_card.contains(mx, my);
    canvas.draw_pixel_panel(
        clip_card,
        px,
        2,
        if clip_hov { BG_PANEL_HOVER } else { BG_PANEL },
        if cfg.anti_clipper_enabled {
            NEON_CYAN
        } else {
            BORDER_PIXEL
        },
        if cfg.anti_clipper_enabled {
            Some(NEON_CYAN)
        } else {
            None
        },
    );
    canvas.draw_text(
        "[ ANTI-CLIPPER ] ЗАЩИТА БУФЕРА ОБМЕНА (USDT / BTC / ETH / TON / SOL / SEED)",
        RectI::new(
            clip_card.x + s(18),
            clip_card.y + s(10),
            clip_card.w - s(104),
            s(20),
        ),
        fonts.body_bold,
        if cfg.anti_clipper_enabled {
            NEON_CYAN
        } else {
            TEXT_BRIGHT
        },
        TextAlign::Left,
        false,
    );
    canvas.draw_text(
        "Блокирует подмену адреса кошелька фоновым вирусом, возвращает ваш адрес и вырубает клиппер.",
        RectI::new(
            clip_card.x + s(18),
            clip_card.y + s(33),
            clip_card.w - s(104),
            s(18),
        ),
        fonts.small,
        TEXT_MID,
        TextAlign::Left,
        false,
    );
    canvas.draw_text(
        &format!(">> БУФЕР: {clipper_note}"),
        RectI::new(
            clip_card.x + s(18),
            clip_card.y + s(56),
            clip_card.w - s(104),
            s(18),
        ),
        fonts.small_bold,
        NEON_GREEN,
        TextAlign::Left,
        false,
    );
    let clip_sw = RectI::new(
        clip_card.x + clip_card.w - s(72),
        clip_card.y + s(30),
        s(54),
        s(26),
    );
    canvas.draw_8bit_switch(clip_sw, px, cfg.anti_clipper_enabled, clip_hov);
    hits.push(HitRegion {
        rect: clip_card,
        action: UiAction::ToggleAntiClipper,
    });

    let items = [
        (
            "ПРИМАНКИ КРИПТОКОШЕЛЬКОВ (EXODUS / METAMASK / SEED)",
            "Создаёт фейковые файлы ключей и seed-фраз. Мгновенно ловит стиллеры при попытке чтения.",
            cfg.decoy_wallets,
            UiAction::ToggleDecoyWallets,
        ),
        (
            "ПРИМАНКИ ПАРОЛЕЙ, ТОКЕНОВ И API-КЛЮЧЕЙ (.CSV / .ENV)",
            "Размещает таблицы фейковых логинов, сессионных токенов и секретных ключей.",
            cfg.decoy_credentials,
            UiAction::ToggleDecoyCredentials,
        ),
        (
            "ФЕЙКОВЫЙ ПРОФИЛЬ TELEGRAM (TDATA HONEYFILES)",
            "Имитирует файлы авторизации key_datas для перехвата грабберов сессий Telegram.",
            cfg.decoy_telegram,
            UiAction::ToggleDecoyTelegram,
        ),
        (
            "ДОПОЛНИТЕЛЬНЫЕ ЛОВУШКИ В ПАПКЕ «ДОКУМЕНТЫ»",
            "Размещает папку-приманку Wallet_Backups_Vault в Documents (авто-удаляется при выключении).",
            cfg.deploy_documents_baits,
            UiAction::ToggleDocumentsBaits,
        ),
    ];

    let mut y = cy_top + s(154);
    for (title, subtitle, checked, act) in items {
        let card = RectI::new(cx, y, cw, s(68));
        let hov = card.contains(mx, my);
        canvas.draw_pixel_panel(
            card,
            px,
            2,
            if hov { BG_PANEL_HOVER } else { BG_PANEL },
            if checked { NEON_GREEN } else { BORDER_PIXEL },
            if checked { Some(NEON_GREEN) } else { None },
        );

        canvas.draw_text(
            title,
            RectI::new(card.x + s(18), card.y + s(11), card.w - s(104), s(20)),
            fonts.body_bold,
            TEXT_BRIGHT,
            TextAlign::Left,
            false,
        );
        canvas.draw_text(
            subtitle,
            RectI::new(card.x + s(18), card.y + s(35), card.w - s(104), s(20)),
            fonts.small,
            TEXT_MID,
            TextAlign::Left,
            false,
        );

        let sw_r = RectI::new(card.x + card.w - s(72), card.y + s(21), s(54), s(26));
        canvas.draw_8bit_switch(sw_r, px, checked, hov);

        hits.push(HitRegion {
            rect: card,
            action: act,
        });
        y += s(76);
    }

    let btn_y = y + s(6);
    let probe_btn = RectI::new(cx, btn_y, s(256), s(40));
    draw_8bit_button(
        canvas,
        fonts,
        px,
        probe_btn,
        if probing {
            "[ ПРОВЕРКА БУФЕРА... ]"
        } else {
            "[ ПРОВЕРИТЬ НА КЛИППЕР ]"
        },
        0x0B2534,
        NEON_CYAN,
        NEON_CYAN,
        probe_btn.contains(mx, my),
    );
    hits.push(HitRegion {
        rect: probe_btn,
        action: UiAction::ProbeClipperBait,
    });

    let clip_demo_btn = RectI::new(cx + s(268), btn_y, s(208), s(40));
    draw_8bit_button(
        canvas,
        fonts,
        px,
        clip_demo_btn,
        "[ ДЕМО КЛИППЕРА ]",
        NEON_GREEN_DARK,
        NEON_GREEN,
        NEON_GREEN,
        clip_demo_btn.contains(mx, my),
    );
    hits.push(HitRegion {
        rect: clip_demo_btn,
        action: UiAction::SimulateClipperAttack,
    });

    let open_btn = RectI::new(cx + s(488), btn_y, s(208), s(40));
    draw_8bit_button(
        canvas,
        fonts,
        px,
        open_btn,
        "[ ПАПКА ПРИМАНОК ]",
        BG_PANEL,
        BORDER_PIXEL,
        TEXT_BRIGHT,
        open_btn.contains(mx, my),
    );
    hits.push(HitRegion {
        rect: open_btn,
        action: UiAction::OpenDecoysFolder,
    });
}

#[allow(clippy::too_many_arguments)]
fn render_tab_incidents(
    canvas: &mut OffscreenCanvas,
    fonts: &FontBank,
    scale: f32,
    px: i32,
    ctx: &Arc<AppContext>,
    cx: i32,
    cy_top: i32,
    cw: i32,
    mx: i32,
    my: i32,
    scroll: i32,
    hits: &mut Vec<HitRegion>,
    inc_rows: &mut Vec<IncidentRowHit>,
) {
    let s = |v: i32| -> i32 { (v as f32 * scale).round() as i32 };
    let records = ctx
        .incidents
        .lock()
        .map(|g| g.records.clone())
        .unwrap_or_default();
    let selected_id = ctx.selected_incident_id.load(Ordering::Relaxed);

    canvas.draw_text(
        "// ЖУРНАЛ УГРОЗ И КАРАНТИН",
        RectI::new(cx, cy_top, cw - s(320), s(28)),
        fonts.h1,
        TEXT_BRIGHT,
        TextAlign::Left,
        false,
    );
    canvas.draw_text(
        "ПРАВЫЙ КЛИК МЫШИ по любой строке -> мгновенно добавить свою программу в Белый список или запустить заново!",
        RectI::new(cx, cy_top + s(30), cw - s(320), s(18)),
        fonts.small_bold,
        NEON_CYAN,
        TextAlign::Left,
        false,
    );

    let sim_btn = RectI::new(cx + cw - s(304), cy_top + s(4), s(170), s(36));
    draw_8bit_button(
        canvas,
        fonts,
        px,
        sim_btn,
        "[ ТЕСТ АТАКИ ]",
        NEON_GREEN_DARK,
        NEON_GREEN,
        NEON_GREEN,
        sim_btn.contains(mx, my),
    );
    hits.push(HitRegion {
        rect: sim_btn,
        action: UiAction::SimulateAttack,
    });

    let clr_btn = RectI::new(cx + cw - s(124), cy_top + s(4), s(124), s(36));
    draw_8bit_button(
        canvas,
        fonts,
        px,
        clr_btn,
        "[ ОЧИСТИТЬ ]",
        BG_PANEL,
        BORDER_PIXEL,
        TEXT_MID,
        clr_btn.contains(mx, my),
    );
    hits.push(HitRegion {
        rect: clr_btn,
        action: UiAction::ClearIncidents,
    });

    let inspector_h = s(144);
    let table_y = cy_top + s(60);
    let table_h = (canvas.height - table_y - inspector_h - s(24)).max(s(170));
    let table_r = RectI::new(cx, table_y, cw, table_h);
    canvas.draw_pixel_panel(table_r, px, 2, BG_PANEL, BORDER_PIXEL, None);

    let hdr_h = s(34);
    canvas.fill_rect(
        RectI::new(table_r.x + px, table_r.y + px, table_r.w - px * 2, hdr_h),
        BG_PANEL_ALT,
    );

    let c_time = s(152);
    let c_proc = s(168);
    let c_pid = s(70);
    let c_cat = s(185);
    let c_stat = (table_r.w - c_time - c_proc - c_pid - c_cat - s(24)).max(s(100));

    let x_time = table_r.x + s(14);
    let x_proc = x_time + c_time;
    let x_pid = x_proc + c_proc;
    let x_cat = x_pid + c_pid;
    let x_stat = x_cat + c_cat;

    for (hx, hw, htxt) in [
        (x_time, c_time, "ВРЕМЯ"),
        (x_proc, c_proc, "ПРОЦЕСС"),
        (x_pid, c_pid, "PID"),
        (x_cat, c_cat, "ЦЕЛЬ / ЗАЩИТА"),
        (x_stat, c_stat, "СТАТУС"),
    ] {
        canvas.draw_text(
            htxt,
            RectI::new(hx, table_r.y, hw, hdr_h),
            fonts.small_bold,
            TEXT_DIM,
            TextAlign::Left,
            false,
        );
    }

    if records.is_empty() {
        canvas.draw_text(
            "[ ЖУРНАЛ ЧИСТ — НАЖМИТЕ «ТЕСТ АТАКИ» ДЛЯ ПРОВЕРКИ ПЕРЕХВАТЧИКА ]",
            RectI::new(
                table_r.x + s(20),
                table_r.y + hdr_h,
                table_r.w - s(40),
                table_r.h - hdr_h,
            ),
            fonts.body,
            TEXT_DIM,
            TextAlign::Center,
            false,
        );
    } else {
        let row_h = s(38);
        let max_rows = ((table_r.h - hdr_h - s(8)) / row_h).max(1) as usize;
        let start_idx = (scroll as usize).min(records.len().saturating_sub(1));

        for (vis_i, rec) in records.iter().skip(start_idx).take(max_rows).enumerate() {
            let ry = table_r.y + hdr_h + s(4) + (vis_i as i32) * row_h;
            let row_r = RectI::new(table_r.x + s(6), ry, table_r.w - s(12), row_h - s(2));
            let is_sel = rec.id == selected_id || (selected_id == 0 && vis_i == 0);
            let is_hov = row_r.contains(mx, my);

            if is_sel {
                canvas.draw_pixel_panel(row_r, px, 1, NEON_GREEN_DARK, NEON_GREEN, None);
            } else if is_hov {
                canvas.fill_rect(row_r, BG_PANEL_HOVER);
            }

            canvas.draw_text(
                &rec.timestamp,
                RectI::new(x_time, ry, c_time - s(8), row_h),
                fonts.small,
                TEXT_MID,
                TextAlign::Left,
                false,
            );
            canvas.draw_text(
                &rec.process_name,
                RectI::new(x_proc, ry, c_proc - s(8), row_h),
                fonts.body_bold,
                TEXT_BRIGHT,
                TextAlign::Left,
                false,
            );
            canvas.draw_text(
                &rec.pid.to_string(),
                RectI::new(x_pid, ry, c_pid - s(8), row_h),
                fonts.small,
                TEXT_MID,
                TextAlign::Left,
                false,
            );
            canvas.draw_text(
                &rec.category,
                RectI::new(x_cat, ry, c_cat - s(8), row_h),
                fonts.small,
                TEXT_BRIGHT,
                TextAlign::Left,
                false,
            );

            let status_color = match rec.status {
                IncidentStatus::Terminated => NEON_GREEN,
                IncidentStatus::Suspended => NEON_AMBER,
                IncidentStatus::AlertOnly => TEXT_MID,
                IncidentStatus::UnfrozenTrusted => NEON_CYAN,
                IncidentStatus::ActionFailed(_) => NEON_RED,
            };
            canvas.draw_text(
                &rec.status.label_ru(),
                RectI::new(x_stat, ry, c_stat, row_h),
                fonts.small_bold,
                status_color,
                TextAlign::Left,
                false,
            );

            hits.push(HitRegion {
                rect: row_r,
                action: UiAction::SelectIncident(rec.id),
            });
            inc_rows.push(IncidentRowHit {
                rect: row_r,
                record: rec.clone(),
            });
        }
    }

    // Bottom Inspector Panel (with direct 1-click Whitelist & Relaunch buttons on EVERY incident!)
    let insp_r = RectI::new(cx, table_y + table_h + s(10), cw, inspector_h);
    canvas.draw_pixel_panel(insp_r, px, 2, BG_PANEL_ALT, BORDER_PIXEL, Some(NEON_CYAN));

    let active_rec = records
        .iter()
        .find(|r| r.id == selected_id)
        .or_else(|| records.first());

    if let Some(rec) = active_rec {
        canvas.draw_text(
            &format!(
                ">> ИНЦИДЕНТ #{} // {} [ДЕТЕКТОР: {}]",
                rec.id, rec.category, rec.detector
            ),
            RectI::new(insp_r.x + s(16), insp_r.y + s(10), insp_r.w - s(32), s(20)),
            fonts.body_bold,
            NEON_CYAN,
            TextAlign::Left,
            false,
        );
        canvas.draw_text(
            &format!("ФАЙЛ ПРОЦЕССА : {}", rec.process_path),
            RectI::new(insp_r.x + s(16), insp_r.y + s(34), insp_r.w - s(32), s(18)),
            fonts.small,
            TEXT_BRIGHT,
            TextAlign::Left,
            false,
        );
        canvas.draw_text(
            &format!("ОБЪЕКТ АТАКИ  : {}", rec.target_path),
            RectI::new(insp_r.x + s(16), insp_r.y + s(54), insp_r.w - s(32), s(18)),
            fonts.small,
            TEXT_MID,
            TextAlign::Left,
            false,
        );

        let btn_y = insp_r.y + s(88);
        let mut bx = insp_r.x + s(16);

        // 1. Direct "+ В БЕЛЫЙ СПИСОК" button (always visible!)
        let b_wl = RectI::new(bx, btn_y, s(182), s(38));
        draw_8bit_button(
            canvas,
            fonts,
            px,
            b_wl,
            "[ + В БЕЛЫЙ СПИСОК ]",
            NEON_GREEN_DARK,
            NEON_GREEN,
            NEON_GREEN,
            b_wl.contains(mx, my),
        );
        hits.push(HitRegion {
            rect: b_wl,
            action: UiAction::WhitelistIncidentApp {
                rec_id: rec.id,
                exe_path: rec.process_path.clone(),
                relaunch: false,
            },
        });
        bx += s(192);

        // 2. Direct "В БЕЛЫЙ СПИСОК + ЗАПУСТИТЬ" button (restores killed user apps like rustyfiles in 1 click!)
        let b_run = RectI::new(bx, btn_y, s(238), s(38));
        draw_8bit_button(
            canvas,
            fonts,
            px,
            b_run,
            "[ ДОВЕРЯТЬ + ЗАПУСТИТЬ ]",
            0x0B2534,
            NEON_CYAN,
            NEON_CYAN,
            b_run.contains(mx, my),
        );
        hits.push(HitRegion {
            rect: b_run,
            action: UiAction::WhitelistIncidentApp {
                rec_id: rec.id,
                exe_path: rec.process_path.clone(),
                relaunch: true,
            },
        });
        bx += s(248);

        // 3. Reveal in Explorer
        let b_exp = RectI::new(bx, btn_y, s(154), s(38));
        draw_8bit_button(
            canvas,
            fonts,
            px,
            b_exp,
            "[ ПРОВОДНИК ]",
            BG_PANEL,
            BORDER_PIXEL,
            TEXT_BRIGHT,
            b_exp.contains(mx, my),
        );
        hits.push(HitRegion {
            rect: b_exp,
            action: UiAction::RevealIncidentFile(rec.process_path.clone()),
        });
        bx += s(164);

        // 4. Kill if currently Suspended or Alerted
        if rec.status == IncidentStatus::Suspended || rec.status == IncidentStatus::AlertOnly {
            let b_kill = RectI::new(bx, btn_y, s(134), s(38));
            draw_8bit_button(
                canvas,
                fonts,
                px,
                b_kill,
                "[ ДОБИТЬ ]",
                0x3B0A18,
                NEON_RED,
                NEON_RED,
                b_kill.contains(mx, my),
            );
            hits.push(HitRegion {
                rect: b_kill,
                action: UiAction::KillIncidentPid(rec.id),
            });
        }
    } else {
        canvas.draw_text(
            "Выберите строку в таблице (или нажмите по ней ПРАВОЙ кнопкой мыши) для управления.",
            insp_r,
            fonts.small,
            TEXT_DIM,
            TextAlign::Center,
            false,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn render_tab_whitelist(
    canvas: &mut OffscreenCanvas,
    fonts: &FontBank,
    scale: f32,
    px: i32,
    ctx: &Arc<AppContext>,
    cx: i32,
    cy_top: i32,
    cw: i32,
    mx: i32,
    my: i32,
    scroll: i32,
    hits: &mut Vec<HitRegion>,
) {
    let s = |v: i32| -> i32 { (v as f32 * scale).round() as i32 };
    let cfg = ctx.config.read().unwrap().clone();

    canvas.draw_text(
        "// БЕЛЫЙ СПИСОК ИСКЛЮЧЕНИЙ",
        RectI::new(cx, cy_top, cw - s(250), s(28)),
        fonts.h1,
        TEXT_BRIGHT,
        TextAlign::Left,
        false,
    );
    canvas.draw_text(
        "Доверенные файловые менеджеры (включая RustyFiles) и программы, добавленные вами",
        RectI::new(cx, cy_top + s(30), cw - s(250), s(18)),
        fonts.small,
        TEXT_MID,
        TextAlign::Left,
        false,
    );

    let add_btn = RectI::new(cx + cw - s(236), cy_top + s(4), s(236), s(38));
    draw_8bit_button(
        canvas,
        fonts,
        px,
        add_btn,
        "[ + ДОБАВИТЬ .EXE ]",
        NEON_GREEN,
        NEON_GREEN,
        0x04120A,
        add_btn.contains(mx, my),
    );
    hits.push(HitRegion {
        rect: add_btn,
        action: UiAction::AddWhitelistExe,
    });

    let list_y = cy_top + s(64);
    let list_h = (canvas.height - list_y - s(112)).max(s(180));
    let list_r = RectI::new(cx, list_y, cw, list_h);
    canvas.draw_pixel_panel(list_r, px, 2, BG_PANEL, BORDER_PIXEL, None);

    if cfg.user_exclusions.is_empty() {
        canvas.draw_text(
            "Список пуст. Нажмите [ + ДОБАВИТЬ .EXE ] или кликните правой кнопкой по процессу в Журнале угроз.",
            RectI::new(list_r.x + s(24), list_r.y + s(60), list_r.w - s(48), s(60)),
            fonts.body,
            TEXT_DIM,
            TextAlign::Center,
            true,
        );
    } else {
        let row_h = s(46);
        let max_rows = ((list_r.h - s(16)) / row_h).max(1) as usize;
        let start = (scroll as usize).min(cfg.user_exclusions.len().saturating_sub(1));

        for (vi, (real_idx, path_str)) in cfg
            .user_exclusions
            .iter()
            .enumerate()
            .skip(start)
            .take(max_rows)
            .enumerate()
        {
            let ry = list_r.y + s(8) + (vi as i32) * row_h;
            let rr = RectI::new(list_r.x + s(10), ry, list_r.w - s(20), row_h - s(4));
            canvas.draw_pixel_panel(rr, px, 1, BG_PANEL_ALT, BORDER_PIXEL, None);

            canvas.draw_text(
                path_str,
                RectI::new(rr.x + s(14), rr.y, rr.w - s(130), rr.h),
                fonts.body,
                NEON_GREEN,
                TextAlign::Left,
                false,
            );

            let del_btn = RectI::new(rr.x + rr.w - s(108), rr.y + s(6), s(96), rr.h - s(12));
            draw_8bit_button(
                canvas,
                fonts,
                px,
                del_btn,
                "[ УДАЛИТЬ ]",
                BG_PANEL,
                NEON_RED,
                NEON_RED,
                del_btn.contains(mx, my),
            );
            hits.push(HitRegion {
                rect: del_btn,
                action: UiAction::RemoveWhitelistIndex(real_idx),
            });
        }
    }

    let sys_card = RectI::new(cx, canvas.height - s(96), cw, s(80));
    canvas.draw_pixel_panel(sys_card, px, 2, BG_PANEL_ALT, BORDER_PIXEL, None);
    canvas.draw_text(
        ">> УМНАЯ ФИЛЬТРАЦИЯ ЛОЖНЫХ СРАБАТЫВАНИЙ АКТИВНА",
        RectI::new(sys_card.x + s(16), sys_card.y + s(12), sys_card.w - s(32), s(18)),
        fonts.body_bold,
        NEON_GREEN,
        TextAlign::Left,
        false,
    );
    canvas.draw_text(
        "Обычный просмотр папок, расчёт размера директорий и кэш-файлы игнорируются автоматически. Блокируется только прямое чтение секретных ключей!",
        RectI::new(sys_card.x + s(16), sys_card.y + s(34), sys_card.w - s(32), s(36)),
        fonts.small,
        TEXT_MID,
        TextAlign::Left,
        true,
    );
}

#[allow(clippy::too_many_arguments)]
fn render_tab_settings(
    canvas: &mut OffscreenCanvas,
    fonts: &FontBank,
    scale: f32,
    px: i32,
    ctx: &Arc<AppContext>,
    cx: i32,
    cy_top: i32,
    cw: i32,
    mx: i32,
    my: i32,
    flash_msg: Option<&str>,
    hits: &mut Vec<HitRegion>,
) {
    let s = |v: i32| -> i32 { (v as f32 * scale).round() as i32 };
    let cfg = ctx.config.read().unwrap().clone();
    let autostart = is_autostart_enabled();

    canvas.draw_text(
        "// НАСТРОЙКИ СИСТЕМЫ",
        RectI::new(cx, cy_top, cw, s(28)),
        fonts.h1,
        TEXT_BRIGHT,
        TextAlign::Left,
        false,
    );
    canvas.draw_text(
        "Автозапуск, оптимизация ОЗУ при сворачивании в трей и интеграция с ядром Windows 11",
        RectI::new(cx, cy_top + s(30), cw, s(18)),
        fonts.small,
        TEXT_MID,
        TextAlign::Left,
        false,
    );

    let settings = [
        (
            "АВТОЗАПУСК FALCON GUARD ВМЕСТЕ С WINDOWS",
            "Тихий фоновый старт в системный трей (~3 МБ ОЗУ) сразу после входа в систему.",
            autostart,
            UiAction::ToggleAutostart,
        ),
        (
            "ВСПЛЫВАЮЩИЕ УВЕДОМЛЕНИЯ WINDOWS 11",
            "Показывать системный баннер тревоги с именем процесса и PID при перехвате атаки.",
            cfg.enable_notifications,
            UiAction::ToggleNotifications,
        ),
        (
            "СКРЫВАТЬ В ТРЕЙ И ОЧИЩАТЬ ОЗУ ПРИ ЗАКРЫТИИ ОКНА [X]",
            "При закрытии окна освобождает графический буфер и оставляет в памяти только лёгкий сторож.",
            cfg.minimize_to_tray,
            UiAction::ToggleMinimizeToTray,
        ),
        (
            "ЯДЕРНЫЙ ПЕРЕХВАТ NTFS (WEVTAPI.DLL EVENT 4663)",
            "Прямое чтение событий ядра без запуска дочерних утилит и без скачков оперативной памяти.",
            cfg.use_kernel_audit_when_elevated,
            UiAction::ToggleKernelAuditSetting,
        ),
        (
            "ЗАМОРОЗКА ВМЕСТО УНИЧТОЖЕНИЯ ДЛЯ ПАПОК ПРОГРАММ",
            "В режиме TERMINATE: ловушки уничтожают процесс, а папки программ лишь замораживают (можно вернуть в Журнале).",
            cfg.freeze_in_protected_apps,
            UiAction::ToggleFreezeInProtectedApps,
        ),
    ];

    let mut y = cy_top + s(66);
    for (title, desc, checked, act) in settings {
        let card = RectI::new(cx, y, cw, s(76));
        let hov = card.contains(mx, my);
        canvas.draw_pixel_panel(
            card,
            px,
            2,
            if hov { BG_PANEL_HOVER } else { BG_PANEL },
            BORDER_PIXEL,
            None,
        );

        canvas.draw_text(
            title,
            RectI::new(card.x + s(18), card.y + s(14), card.w - s(104), s(20)),
            fonts.body_bold,
            TEXT_BRIGHT,
            TextAlign::Left,
            false,
        );
        canvas.draw_text(
            desc,
            RectI::new(card.x + s(18), card.y + s(40), card.w - s(104), s(20)),
            fonts.small,
            TEXT_MID,
            TextAlign::Left,
            false,
        );

        let sw_r = RectI::new(card.x + card.w - s(72), card.y + s(25), s(54), s(26));
        canvas.draw_8bit_switch(sw_r, px, checked, hov);

        hits.push(HitRegion {
            rect: card,
            action: act,
        });
        y += s(80);
    }

    let lnk_btn = RectI::new(cx, y + s(8), s(316), s(40));
    draw_8bit_button(
        canvas,
        fonts,
        px,
        lnk_btn,
        "[ ЯРЛЫК НА РАБОЧИЙ СТОЛ ]",
        BG_PANEL,
        NEON_GREEN,
        NEON_GREEN,
        lnk_btn.contains(mx, my),
    );
    hits.push(HitRegion {
        rect: lnk_btn,
        action: UiAction::CreateDesktopShortcut,
    });

    if !ctx.is_elevated {
        let adm_btn = RectI::new(cx + s(330), y + s(8), s(324), s(40));
        draw_8bit_button(
            canvas,
            fonts,
            px,
            adm_btn,
            "[ ЗАПУСТИТЬ ОТ АДМИНА (UAC) ]",
            NEON_GREEN,
            NEON_GREEN,
            0x04120A,
            adm_btn.contains(mx, my),
        );
        hits.push(HitRegion {
            rect: adm_btn,
            action: UiAction::ElevateAdmin,
        });
    }

    if let Some(msg) = flash_msg {
        canvas.draw_text(
            msg,
            RectI::new(cx, y + s(58), cw, s(24)),
            fonts.body_bold,
            NEON_GREEN,
            TextAlign::Left,
            false,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_8bit_button(
    canvas: &mut OffscreenCanvas,
    fonts: &FontBank,
    px: i32,
    r: RectI,
    label: &str,
    bg_rgb: u32,
    border_rgb: u32,
    text_rgb: u32,
    hovered: bool,
) {
    let fill = if hovered {
        brighten_rgb(bg_rgb, 24)
    } else {
        bg_rgb
    };
    canvas.draw_pixel_panel(
        r,
        px,
        1,
        fill,
        border_rgb,
        if hovered { Some(0xFFFFFF) } else { None },
    );
    canvas.draw_text(
        label,
        r,
        fonts.body_bold,
        text_rgb,
        TextAlign::Center,
        false,
    );
}

fn brighten_rgb(rgb: u32, delta: u32) -> u32 {
    let r = (((rgb >> 16) & 0xFF) + delta).min(255);
    let g = (((rgb >> 8) & 0xFF) + delta).min(255);
    let b = ((rgb & 0xFF) + delta).min(255);
    (r << 16) | (g << 8) | b
}
