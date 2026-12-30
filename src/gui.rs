use crate::lang::Lang;
use crate::autostart::{is_admin_autostart_enabled, is_autostart_enabled, set_autostart};
use crate::decoys::Answer;
use crate::canvas::{trim_process_working_set, Pose, RectI, RendererCache};
use crate::config::ResponseMode;
use crate::incidents::{IncidentRecord, IncidentStatus};
use crate::lang::t;
use crate::report::{Kind, Report};
use crate::responder::{control_process, ProcessAction};
use crate::state::{
    load_brand_icon, open_folder_in_explorer, reveal_in_explorer, wide_null, wide_text, AppContext,
};
use crate::tray::remove_system_tray;
use anyhow::{bail, Result};
use std::hash::{Hash, Hasher};
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{FALSE, HWND, LPARAM, LRESULT, MAX_PATH, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{DwmGetCompositionTimingInfo, DWM_TIMING_INFO};
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::Win32::System::Threading::{
    CreateWaitableTimerExW, SetWaitableTimer, WaitForSingleObject,
    CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, ClientToScreen, CreateSolidBrush, EndPaint, GetMonitorInfoW, InvalidateRect, MonitorFromWindow,
    UpdateWindow, MONITORINFO, PAINTSTRUCT,
};
use windows_sys::Win32::UI::Controls::WM_MOUSELEAVE;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    ReleaseCapture, SetCapture, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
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
    DispatchMessageW, GetClientRect, GetCursorPos, GetMessageW, GetSystemMetrics,
    GetForegroundWindow, IsIconic, IsWindowVisible, SystemParametersInfoW, SPI_GETCLIENTAREAANIMATION, IsZoomed, KillTimer, LoadCursorW, MessageBoxW, PostQuitMessage,
    RegisterClassW, SendMessageW, SetCursor, SetForegroundWindow, SetTimer, SetWindowPos,
    ShowWindow, TrackPopupMenu, TranslateMessage, CW_USEDEFAULT, ICON_BIG, ICON_SMALL, IDC_ARROW,
    IDC_HAND, IDNO, IDYES, MB_ICONINFORMATION, MB_ICONQUESTION, MB_YESNOCANCEL, MF_GRAYED, MF_SEPARATOR, MF_STRING,
    MINMAXINFO, MSG, SM_CXSCREEN, SM_CYSCREEN, SW_HIDE, SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE,
    SW_SHOWNORMAL, TPM_LEFTALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, TPM_TOPALIGN, WM_CLOSE,
    WM_DESTROY, WM_DPICHANGED, WM_ERASEBKGND, WM_CAPTURECHANGED, WM_GETMINMAXINFO, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE,
    WM_MOUSEWHEEL, WM_NCACTIVATE, WM_NCCALCSIZE, WM_NCHITTEST, WM_NCPAINT, WM_PAINT, WM_RBUTTONUP,
    WM_SETCURSOR, WM_SETICON, WM_SIZE, WM_TIMER, WM_USER, WNDCLASSW, WS_OVERLAPPEDWINDOW,
};

mod render;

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

/// Pages of the window. The tab "Защита" holds Apps and Traps, "Настройки" the last three.
#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    /// Shown once, after the installation.
    Welcome,
    Overview,
    Apps,
    Traps,
    Journal,
    General,
    Trusted,
    Checks,
}

#[derive(Clone, PartialEq, Eq)]
enum UiAction {
    // Custom Frameless Window Controls
    WinMinimize,
    WinMaximizeRestore,
    WinClose,

    SwitchView(View),
    ToggleProtection,
    SetLanguage(Lang),
    ToggleAutoUpdate,
    UpdateNow,
    ShowTerms,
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
    ToggleProgramDecoys,
    OpenDecoysFolder,
    ClaimDecoy(PathBuf),
    RestoreDecoy(PathBuf),

    // Incidents & Right-Click Whitelisting
    SelectIncident(u64),
    OpenIncident(u64),
    ClearIncidents,
    RevealIncidentFile(String),
    KillIncidentPid(u64),
    WhitelistIncidentApp {
        rec_id: u64,
        exe_path: String,
        relaunch: bool,
    },
    DeleteSingleIncident(u64),
    ReportIncident(u64),
    AdviseOnIncident(u64),

    // Whitelist
    AddWhitelistExe,
    RemoveWhitelistIndex(usize),

    // Settings
    ToggleAutostart,
    ToggleAdminAutostart,
    ToggleNotifications,
    ToggleMinimizeToTray,
    ToggleTrayIcon,
    ToggleInstantFreeze,
    ToggleKernelAuditSetting,
    ToggleFreezeInProtectedApps,
    CreateDesktopShortcut,
    FinishWelcome,
    Uninstall,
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
    view: View,
    mouse_x: i32,
    mouse_y: i32,
    hovered_hit_idx: Option<usize>,
    /// Scroll position of the current page in pixels, and its limit from the last drawing.
    scroll: i32,
    max_scroll: i32,
    hit_regions: Vec<HitRegion>,
    incident_rows: Vec<IncidentRowHit>,
    flash: Option<(String, Instant)>,
    /// What the last drawing showed, to repaint only when something changed.
    shown: u64,
    motion: Motion,
}

/// Short movements: pages, buttons and switches change over softly, and now and then a wave goes
/// out from the emblem while the protection is on. Nothing is drawn or timed between them.
#[derive(Default)]
struct Motion {
    /// A page was opened and comes in from this side: 1 is the right, -1 the left.
    opened: Option<f32>,
    /// Switches as last drawn.
    switches: Vec<SwitchShot>,
    /// The part of the page that scrolls, how high all of its content is, and its movement.
    area: RectI,
    content_h: i32,
    glide: Option<Glide>,
    /// The mouse is at the scroll bar.
    bar_hot: bool,
    /// The scroll bar is held, this far below the top of its handle. It follows the mouse once
    /// that has moved.
    drag: Option<i32>,
    follow: bool,
    icons: Vec<IconShot>,
    lively: Vec<IconMotion>,
    sliding: Vec<(RectI, Instant)>,
    /// The line under the current tab, and where it is coming from.
    tab_line: RectI,
    tab_line_from: Option<RectI>,
    /// Where the emblem is on the overview while the protection is on.
    wave_place: Option<RectI>,
    wave_since: Option<Instant>,
}

/// All that is needed to draw a switch again without the rest of its page.
#[derive(Clone, Copy)]
struct SwitchShot {
    rect: RectI,
    clip: Option<RectI>,
    on: bool,
    hovered: bool,
}

/// A page on its way to another scroll position. It keeps its speed when the goal changes, so many
/// turns of the wheel make one movement.
#[derive(Clone, Copy)]
struct Glide {
    position: f32,
    speed: f32,
    target: f32,
    at: Instant,
}

impl Glide {
    /// Pulled like by a spring that never swings over.
    fn step(&mut self, seconds: f32) {
        const PULL: f32 = 26.0;
        let away = self.position - self.target;
        let left = (-PULL * seconds).exp();
        let push = (self.speed + PULL * away) * seconds;
        self.position = self.target + (away + push) * left;
        self.speed = (self.speed - PULL * push) * left;
        if (self.position - self.target).abs() < 0.3 && self.speed.abs() < 10.0 {
            (self.position, self.speed) = (self.target, 0.0);
        }
    }
}

/// An icon as last drawn, with all that is needed to draw it again.
#[derive(Clone, Copy)]
struct IconShot {
    cell: RectI,
    /// The button around it.
    button: RectI,
    clip: Option<RectI>,
    glyph: &'static str,
    small: bool,
    under: u32,
    color: u32,
    hovered: bool,
    /// Moves along with the page.
    on_page: bool,
}

struct IconMotion {
    cell: RectI,
    glyph: &'static str,
    /// From 0, at rest, to 1, under the mouse.
    from: f32,
    to: f32,
    since: Instant,
    /// Colours it is coming from.
    under: u32,
    color: u32,
    clicked: Option<Instant>,
}

impl IconMotion {
    fn hover(&self) -> f32 {
        self.from + (self.to - self.from) * settle(self.since, HOVER_TIME)
    }
}

/// From 0 to 1, slowing down.
fn settle(since: Instant, time: Duration) -> f32 {
    1.0 - (1.0 - since.elapsed().as_secs_f32() / time.as_secs_f32()).max(0.0).powi(3)
}

const HOVER_TIME: Duration = Duration::from_millis(420);
const CLICK_TIME: Duration = Duration::from_millis(650);
const PAGE_TIME: Duration = Duration::from_millis(250);
const SHORT_TIME: Duration = Duration::from_millis(167);
const WAVE_TIME: Duration = Duration::from_millis(1400);
const WAVE_EVERY: Duration = Duration::from_secs(5);

/// The content has changed, so the window has to be drawn anew and not only shown again.
static STALE: AtomicBool = AtomicBool::new(true);

pub unsafe fn refresh(hwnd: HWND) {
    STALE.store(true, Ordering::Relaxed);
    InvalidateRect(hwnd, std::ptr::null(), FALSE);
}

/// How far a movement has come, from 0 to 1. It starts fast and settles gently: the curve
/// cubic-bezier(0.1, 0.9, 0.2, 1) of Windows 11.
fn progress(since: Instant, time: Duration) -> f32 {
    ease(since.elapsed().as_secs_f32() / time.as_secs_f32())
}

fn ease(x: f32) -> f32 {
    if x >= 1.0 {
        return 1.0;
    }
    let curve = |t: f32, a: f32, b: f32| 3.0 * (1.0 - t) * t * ((1.0 - t) * a + t * b) + t * t * t;
    let (mut low, mut high) = (0.0f32, 1.0f32);
    for _ in 0..18 {
        let mid = (low + high) / 2.0;
        if curve(mid, 0.1, 0.2) < x {
            low = mid;
        } else {
            high = mid;
        }
    }
    let y = curve(low, 0.9, 1.0);
    // The rest of the way is less than anybody can see.
    if y > 0.996 { 1.0 } else { y }
}

/// Follows the setting "Animation effects" of Windows.
fn animations_on() -> bool {
    let mut on: i32 = 1;
    unsafe {
        SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &mut on as *mut i32 as *mut _, 0);
    }
    on != 0
}

impl GuiRuntimeState {
    fn new() -> Self {
        Self {
            view: View::Overview,
            mouse_x: -1,
            mouse_y: -1,
            hovered_hit_idx: None,
            scroll: 0,
            max_scroll: 0,
            hit_regions: Vec::new(),
            incident_rows: Vec::new(),
            flash: None,
            shown: 0,
            motion: Motion::default(),
        }
    }

    fn open(&mut self, view: View) {
        let side = if (view as i32) < self.view as i32 { -1.0 } else { 1.0 };
        self.view = view;
        self.scroll = 0;
        self.max_scroll = 0;
        self.flash = None;
        self.motion = Motion {
            opened: Some(side),
            tab_line: self.motion.tab_line,
            icons: std::mem::take(&mut self.motion.icons),
            lively: std::mem::take(&mut self.motion.lively),
            // The next wave comes when the page has settled.
            wave_since: Some(Instant::now().checked_sub(WAVE_TIME).unwrap_or_else(Instant::now)),
            ..Motion::default()
        };
    }
}

const FLASH_TIME: Duration = Duration::from_secs(6);

impl GuiRuntimeState {
    /// Lets the page glide to a scroll position.
    fn scroll_to(&mut self, target: f32) {
        let target = target.clamp(0.0, self.max_scroll as f32);
        let now = Instant::now();
        let glide = Glide { position: self.scroll as f32, speed: 0.0, target, at: now };
        self.motion.glide.get_or_insert(glide).target = target;
        // It would cover what scrolls.
        if self.flash.take().is_some() {
            STALE.store(true, Ordering::Relaxed);
        }
    }

    fn scroll_goal(&self) -> f32 {
        self.motion.glide.map_or(self.scroll as f32, |glide| glide.target)
    }

    fn at_scroll_bar(&self, scale: f32) -> bool {
        self.max_scroll > 0 && render::scroll_bar(&self.motion, scale).contains(self.mouse_x, self.mouse_y)
    }

    /// The scroll position for the handle being held where the mouse is.
    fn dragged_to(&self, held: i32, scale: f32) -> f32 {
        let area = self.motion.area;
        let way = area.h - render::thumb(&self.motion, 0.0, scale).h;
        (self.mouse_y - held - area.y) as f32 / way.max(1) as f32 * self.max_scroll as f32
    }

    fn click_icon(&mut self) {
        let (x, y) = (self.mouse_x, self.mouse_y);
        let Some(shot) = self.motion.icons.iter().rfind(|shot| shot.button.contains(x, y)).copied() else {
            return;
        };
        let known = self.motion.lively.iter_mut().find(|m| m.cell == shot.cell && m.glyph == shot.glyph);
        if let Some(motion) = known {
            motion.clicked = Some(Instant::now());
        } else {
            self.motion.lively.push(IconMotion { clicked: Some(Instant::now()), ..IconMotion::still(&shot) });
        }
    }
}

impl IconMotion {
    fn still(shot: &IconShot) -> Self {
        let at = f32::from(u8::from(shot.hovered));
        let since = Instant::now();
        let IconShot { cell, glyph, under, color, .. } = *shot;
        Self { cell, glyph, from: at, to: at, since, under, color, clicked: None }
    }
}

fn mouse_scale(hwnd: HWND) -> f32 {
    get_window_dpi(hwnd) as f32 / 96.0
}

static GUI_CTX: OnceLock<Arc<AppContext>> = OnceLock::new();
static GUI_STATE: OnceLock<Mutex<GuiRuntimeState>> = OnceLock::new();
static RENDER_CACHE: OnceLock<Mutex<RendererCache>> = OnceLock::new();

pub const WM_APP_SHOW_WINDOW: u32 = WM_USER + 77;

pub fn create_and_run_gui(ctx: Arc<AppContext>, start_hidden: bool) -> Result<()> {
    let _ = GUI_CTX.set(Arc::clone(&ctx));
    let _ = RENDER_CACHE.set(Mutex::new(RendererCache::default()));
    let mut state = GuiRuntimeState::new();
    if !ctx.config.read().map_or(true, |c| c.welcome_shown) {
        state.open(View::Welcome);
    }
    let _ = GUI_STATE.set(Mutex::new(state));

    unsafe {
        let _ = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);

        let hinst = GetModuleHandleW(std::ptr::null());
        // The class keeps its first name: this is how versions find and replace each other.
        let class_name = wide_null("FalconGuardTacticalWindow");
        let title = wide_null("Vigil");
        let big_icon = load_brand_icon(0);
        let small_icon = load_brand_icon(16);

        let mut wc: WNDCLASSW = zeroed();
        wc.lpfnWndProc = Some(gui_wnd_proc);
        wc.hInstance = hinst;
        wc.hIcon = big_icon;
        wc.hCursor = LoadCursorW(std::ptr::null_mut(), IDC_ARROW);
        wc.hbrBackground = CreateSolidBrush(crate::canvas::hex_colorref(render::BG));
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

        // An ordinary window whose frame is taken off in WM_NCCALCSIZE. Windows moves only such
        // ones when they are minimized, restored, opened and hidden.
        let style = WS_OVERLAPPEDWINDOW;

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
            bail!("Failed to create Vigil GUI window");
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

/// Waits for the screen to take the last picture and asks for the next one, so that the movement
/// keeps to the refresh rate of the screen, whatever it is.
unsafe fn next_frame(hwnd: HWND, moving: RectI, drawn_at: Instant) {
    if IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
        return;
    }
    let wave_only = GUI_STATE
        .get()
        .is_some_and(|l| l.lock().is_ok_and(|st| st.motion.wave_place == Some(moving)));
    // The slow wave looks the same with fewer pictures.
    let at_least = Duration::from_millis(if wave_only { 12 } else { 3 });
    wait_for_screen(drawn_at + at_least);
    InvalidateRect(hwnd, &moving.to_win_rect(), FALSE);
}

/// Sleeps until the screen begins its first refresh after `earliest`. `DwmFlush` would be simpler,
/// but with large pictures it lets every other refresh pass.
unsafe fn wait_for_screen(earliest: Instant) {
    let mut info: DWM_TIMING_INFO = zeroed();
    info.cbSize = std::mem::size_of::<DWM_TIMING_INFO>() as u32;
    let (mut now, mut per_second) = (0i64, 0i64);
    let known = DwmGetCompositionTimingInfo(std::ptr::null_mut(), &mut info) == 0;
    QueryPerformanceCounter(&mut now);
    QueryPerformanceFrequency(&mut per_second);
    let per_second = per_second.max(1) as f64;
    let (refresh, period) = (info.qpcVBlank, info.qpcRefreshPeriod);
    // From 20 to 1000 pictures a second; anything else is not a screen.
    let period = if known && (0.001..0.05).contains(&(period as f64 / per_second)) {
        period as f64 / per_second
    } else {
        1.0 / 60.0
    };
    let since_refresh = now.wrapping_sub(refresh as i64) as f64 / per_second;
    let at_least = earliest.saturating_duration_since(Instant::now()).as_secs_f64();
    // `rem_euclid`: the refresh told may also be the coming one.
    let wait = at_least + period - (since_refresh + at_least).rem_euclid(period);

    let timer = CreateWaitableTimerExW(
        std::ptr::null(),
        std::ptr::null(),
        CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
        TIMER_ALL_ACCESS,
    );
    let due = -((wait * 1e7) as i64).max(1);
    if timer.is_null() || SetWaitableTimer(timer, &due, 0, None, std::ptr::null(), 0) == 0 {
        std::thread::sleep(Duration::from_secs_f64(wait));
    } else {
        WaitForSingleObject(timer, 100);
    }
    if !timer.is_null() {
        CloseHandle(timer);
    }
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
        // 33 = DWMWA_WINDOW_CORNER_PREFERENCE -> 2 = DWMWCP_ROUND
        let round: i32 = 2;
        let _ = dwm_set(hwnd, 33, &round as *const _ as *const _, 4);
        // 34 = DWMWA_BORDER_COLOR -> thin dark border instead of the white system one
        let dark_border: u32 = crate::canvas::hex_colorref(render::LINE);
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

/// The mouse has left the window. Returns whether something was lit up under it.
fn forget_mouse() -> bool {
    let Some(Ok(mut st)) = GUI_STATE.get().map(|l| l.lock()) else {
        return false;
    };
    if st.motion.drag.is_some() {
        return false;
    }
    (st.mouse_x, st.mouse_y) = (-1, -1);
    let hot = std::mem::take(&mut st.motion.bar_hot);
    st.hovered_hit_idx.take().is_some() || hot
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
                if IsZoomed(hwnd) != 0 {
                    // Windows lets the frame of a maximized window hang over the edges of the
                    // screen, and here the picture goes as far as the frame.
                    let mut mi: MONITORINFO = zeroed();
                    mi.cbSize = size_of::<MONITORINFO>() as u32;
                    if GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST_VAL), &mut mi) != 0 {
                        *(lparam as *mut RECT) = mi.rcWork;
                    }
                }
                return 0;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_NCHITTEST => {
            let screen_x = (lparam & 0xFFFF) as i16 as i32;
            let screen_y = ((lparam >> 16) & 0xFFFF) as i16 as i32;

            let mut wr: RECT = zeroed();
            GetClientRect(hwnd, &mut wr);
            let mut origin: POINT = zeroed();
            ClientToScreen(hwnd, &mut origin);
            let (lx, ly) = (screen_x - origin.x, screen_y - origin.y);
            let (ww, wh) = (wr.right, wr.bottom);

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
                forget_mouse();
                if let Some(rc_lock) = RENDER_CACHE.get() {
                    if let Ok(mut rc) = rc_lock.lock() {
                        rc.release_and_trim_ram();
                    }
                }
            } else {
                refresh(hwnd);
                // Coming back, the picture has to be there before the window is.
                let empty = RENDER_CACHE.get().is_some_and(|l| l.lock().is_ok_and(|c| c.canvas.is_none()));
                if empty && IsWindowVisible(hwnd) != 0 {
                    UpdateWindow(hwnd);
                }
            }
            0
        }
        WM_DPICHANGED => {
            refresh(hwnd);
            0
        }
        WM_TIMER => {
            // Skip all rendering & RAM queries when window is hidden in tray or minimized!
            if IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
                return 0;
            }
            let now_shown = content_signature();
            let mut repaint = false;
            let in_front = GetForegroundWindow() == hwnd;
            if let Some(Ok(mut st)) = GUI_STATE.get().map(|l| l.lock()) {
                if st.flash.as_ref().is_some_and(|(_, since)| since.elapsed() >= FLASH_TIME) {
                    st.flash = None;
                    repaint = true;
                }
                if st.shown != now_shown {
                    st.shown = now_shown;
                    repaint = true;
                }
                if in_front
                    && st.motion.wave_since.is_none_or(|at| at.elapsed() >= WAVE_EVERY)
                    && animations_on()
                {
                    if let Some(place) = st.motion.wave_place {
                        st.motion.wave_since = Some(Instant::now());
                        InvalidateRect(hwnd, &place.to_win_rect(), FALSE);
                    }
                }
            }
            if repaint {
                refresh(hwnd);
            }
            0
        }
        WM_MOUSEMOVE => {
            let mx = (lparam & 0xFFFF) as i16 as i32;
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let mut hover_changed = false;
            let mut leave = TRACKMOUSEEVENT {
                cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                dwFlags: TME_LEAVE,
                hwndTrack: hwnd,
                dwHoverTime: 0,
            };
            TrackMouseEvent(&mut leave);
            let scale = mouse_scale(hwnd);
            if let Some(st_lock) = GUI_STATE.get() {
                if let Ok(mut st) = st_lock.lock() {
                    let moved = (st.mouse_x, st.mouse_y) != (mx, my);
                    st.mouse_x = mx;
                    st.mouse_y = my;
                    if let Some(held) = st.motion.drag {
                        if moved {
                            st.motion.follow = true;
                            let target = st.dragged_to(held, scale);
                            st.scroll_to(target);
                            drop(st);
                            InvalidateRect(hwnd, std::ptr::null(), FALSE);
                        }
                        return 0;
                    }
                    if st.motion.glide.is_some() {
                        // What is under the mouse is found out when the page has come to rest.
                        return 0;
                    }
                    let hot = st.at_scroll_bar(scale);
                    hover_changed = hot != st.motion.bar_hot;
                    st.motion.bar_hot = hot;
                    let new_idx = st.hit_regions.iter().rposition(|h| h.rect.contains(mx, my));
                    if new_idx != st.hovered_hit_idx {
                        st.hovered_hit_idx = new_idx;
                        hover_changed = true;
                    }
                }
            }
            // Repaint ONLY when hovered control actually changes -> ZERO memory/CPU spikes on mouse move!
            if hover_changed {
                refresh(hwnd);
            }
            0
        }
        WM_MOUSELEAVE => {
            if forget_mouse() {
                refresh(hwnd);
            }
            0
        }
        WM_LBUTTONUP | WM_CAPTURECHANGED => {
            let held = GUI_STATE
                .get()
                .is_some_and(|l| l.lock().is_ok_and(|mut st| st.motion.drag.take().is_some()));
            if held {
                if msg == WM_LBUTTONUP {
                    ReleaseCapture();
                }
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
            let way = delta as f32 / 120.0 * 100.0 * mouse_scale(hwnd);
            let smooth = animations_on();
            if let Some(Ok(mut st)) = GUI_STATE.get().map(|l| l.lock()) {
                let target = (st.scroll_goal() - way).clamp(0.0, st.max_scroll as f32);
                if target == st.scroll_goal() || st.motion.drag.is_some() {
                    return 0;
                }
                if smooth {
                    st.scroll_to(target.round());
                } else {
                    st.scroll = target.round() as i32;
                    STALE.store(true, Ordering::Relaxed);
                }
            }
            InvalidateRect(hwnd, std::ptr::null(), FALSE);
            0
        }
        WM_LBUTTONDOWN => {
            let mx = (lparam & 0xFFFF) as i16 as i32;
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let scale = mouse_scale(hwnd);
            let smooth = animations_on();
            if let Some(Ok(mut st)) = GUI_STATE.get().map(|l| l.lock()) {
                (st.mouse_x, st.mouse_y) = (mx, my);
                if st.at_scroll_bar(scale) {
                    let handle = render::thumb(&st.motion, st.scroll as f32, scale);
                    let on_handle = (handle.y..handle.y + handle.h).contains(&my);
                    let held = if on_handle { my - handle.y } else { handle.h / 2 };
                    st.motion.follow = !smooth;
                    let target = if on_handle { st.scroll as f32 } else { st.dragged_to(held, scale) };
                    st.scroll_to(target);
                    st.motion.drag = Some(held);
                    drop(st);
                    SetCapture(hwnd);
                    InvalidateRect(hwnd, std::ptr::null(), FALSE);
                    return 0;
                }
                if st.motion.glide.take().is_some() {
                    // Stops where it is, so that the click meets what is seen under the mouse.
                    drop(st);
                    refresh(hwnd);
                    UpdateWindow(hwnd);
                }
            }
            let clicked_action = GUI_STATE.get().and_then(|st_lock| {
                let mut st = st_lock.lock().ok()?;
                if smooth {
                    st.click_icon();
                }
                st.hit_regions
                    .iter()
                    .rev()
                    .find(|h| h.rect.contains(mx, my))
                    .map(|h| h.action.clone())
            });

            if let Some(act) = clicked_action {
                handle_ui_action(hwnd, act);
                refresh(hwnd);
            }
            0
        }
        // Right-Click on any row in Threat Log -> instant Whitelist / Relaunch / Quarantine popup menu!
        WM_RBUTTONUP => {
            let mx = (lparam & 0xFFFF) as i16 as i32;
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let clicked_rec = GUI_STATE.get().and_then(|st_lock| {
                let st = st_lock.lock().ok()?;
                if st.view != View::Journal {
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
                refresh(hwnd);
                show_incident_right_click_menu(hwnd, &rec);
                refresh(hwnd);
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

            let drawn_at = Instant::now();
            let mut moving = None;
            if w > 0 && h > 0 {
                let dpi = get_window_dpi(hwnd);
                if let Some(Ok(mut cache)) = RENDER_CACHE.get().map(|l| l.lock()) {
                    if cache.prepare(hdc, w, h, dpi) {
                        let RendererCache { canvas, fonts, fade, strip, .. } = &mut *cache;
                        let (c, f) = (canvas.as_mut().unwrap(), fonts.as_ref().unwrap());
                        moving = render::next_picture(IsZoomed(hwnd) != 0, c, fade, strip, f, dpi as f32 / 96.0);
                        c.present(hdc);
                    }
                }
            }

            EndPaint(hwnd, &ps);
            #[cfg(test)]
            render::note_frame(drawn_at, moving.is_some());
            if let Some(moving) = moving {
                next_frame(hwnd, moving, drawn_at);
            }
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
                    forget_mouse();
                    // Immediately free the 8MB offscreen GUI canvas when hidden in tray!
                    if let Some(rc_lock) = RENDER_CACHE.get() {
                        if let Ok(mut rc) = rc_lock.lock() {
                            rc.release_and_trim_ram();
                        }
                    }
                    if !ctx.first_close_notified.swap(true, Ordering::Relaxed) {
                        ctx.notify(
                            "Vigil работает в фоне",
                            crate::tray::how_to_open(
                                ctx,
                                "Окно скрыто, защита продолжает работать. Значок находится возле часов.",
                                "Окно скрыто, защита продолжает работать. Чтобы открыть его, запустите Vigil ещё раз.",
                            ),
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

    let hdr = wide_text(&format!("{}, PID {}", rec.process_name, rec.pid));
    AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, hdr.as_ptr());
    AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());

    let m_wl = wide_text(&format!(
        "Доверять «{}»",
        rec.process_name
    ));
    let m_wl_run = wide_text(&format!(
        "Доверять «{}» и запустить заново",
        rec.process_name
    ));
    let m_exp = wide_text("Показать в папке");
    let m_kill = wide_text("Завершить");
    let m_report = wide_text("Сообщить автору");
    let m_advice = wide_text("Что делать?");
    let m_del = wide_text("Удалить запись");

    if !rec.own_test {
        AppendMenuW(hmenu, MF_STRING, 7, m_advice.as_ptr());
        AppendMenuW(hmenu, MF_STRING, 1, m_wl.as_ptr());
        AppendMenuW(hmenu, MF_STRING, 2, m_wl_run.as_ptr());
        AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
    }
    AppendMenuW(hmenu, MF_STRING, 3, m_exp.as_ptr());
    if rec.status == IncidentStatus::Suspended || rec.status == IncidentStatus::AlertOnly {
        AppendMenuW(hmenu, MF_STRING, 4, m_kill.as_ptr());
    }
    AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
    if !rec.own_test {
        AppendMenuW(hmenu, MF_STRING, 6, m_report.as_ptr());
    }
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
        6 => handle_ui_action(hwnd, UiAction::ReportIncident(rec.id)),
        7 => handle_ui_action(hwnd, UiAction::AdviseOnIncident(rec.id)),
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
        UiAction::SwitchView(view) => {
            if let Some(Ok(mut st)) = GUI_STATE.get().map(|l| l.lock()) {
                st.open(view);
            }
        }
        UiAction::OpenIncident(id) => {
            ctx.selected_incident_id.store(id, Ordering::Relaxed);
            if let Some(Ok(mut st)) = GUI_STATE.get().map(|l| l.lock()) {
                st.open(View::Journal);
            }
        }
        UiAction::ToggleProtection => {
            ctx.update_config(|c| c.protection_enabled = !c.protection_enabled);
        }
        UiAction::SimulateAttack => {
            ctx.update_config(|c| c.protection_enabled = true);
            ctx.trigger_simulated_attack();
            set_flash_message("Проверка запущена, результат появится в журнале");
        }
        UiAction::SetLanguage(lang) => {
            lang.use_it();
            ctx.update_config(|c| c.language = lang);
        }
        UiAction::ToggleAutoUpdate => {
            ctx.update_config(|c| c.auto_update = !c.auto_update);
        }
        UiAction::UpdateNow => {
            ctx.update_asked.store(true, Ordering::Relaxed);
        }
        // Not in this thread: the window has to go on drawing.
        UiAction::ShowTerms => {
            std::thread::spawn(crate::setup::show_terms);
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
                found_new = c.search_again();
            });
            if found_new > 0 {
                set_flash_message(&format!("Добавлено программ: {found_new}"));
            } else {
                set_flash_message("Новых программ не нашлось");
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
                ctx.update_config(|c| c.allow_in_app(idx, &picked_exe));
                set_flash_message("Доступ разрешён");
            }
        }
        UiAction::RemoveProtectedApp(idx) => {
            ctx.update_config(|c| {
                c.remove_protected_app(idx);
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
        UiAction::ToggleProgramDecoys => {
            ctx.update_config(|c| c.decoys_among_programs = !c.decoys_among_programs);
        }
        UiAction::ClaimDecoy(path) => {
            if let Some(answer) = ask_about_claimed_file(hwnd, &path) {
                set_flash_message(&ctx.answer_changed_decoy(&path, answer));
            }
        }
        UiAction::RestoreDecoy(path) => {
            set_flash_message(&ctx.answer_changed_decoy(&path, Answer::Restore));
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
        UiAction::AdviseOnIncident(rec_id) => {
            let rec = ctx.incidents.lock().ok().and_then(|s| s.records.iter().find(|r| r.id == rec_id).cloned());
            if let Some(rec) = rec {
                // Already in the right language.
                let (text, title) = (wide_null(&crate::advice::text(&rec)), wide_text("Что делать?"));
                unsafe { MessageBoxW(hwnd, text.as_ptr(), title.as_ptr(), MB_ICONINFORMATION) };
            }
        }
        UiAction::ReportIncident(rec_id) => {
            let rec = ctx.incidents.lock().ok().and_then(|s| s.records.iter().find(|r| r.id == rec_id && !r.own_test).cloned());
            let Some(report) = rec.map(|rec| Report::new(&rec)) else {
                return;
            };
            if let Some(kind) = ask_about_report(hwnd, &report) {
                match report.open(kind, &ctx.base_dir) {
                    Ok(()) => set_flash_message("Спасибо! Страница открывается в браузере"),
                    Err(e) => set_flash_message(&format!("Не получилось: {e}")),
                }
            }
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
                ctx.update_config(|c| c.trust_program(&exe_path));
            }
            let target = ctx.incidents.lock().ok().and_then(|store| {
                store.records.iter().find(|r| r.id == rec_id).map(|r| PathBuf::from(&r.target_path))
            });
            if target.is_some_and(|target| ctx.leave_folder_to_owner(&target, &exe_path)) {
                ctx.refresh_targets();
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
                if ctx.is_elevated {
                    // The desktop shell starts it with normal rights instead of our admin ones.
                    let _ = Command::new("explorer.exe").arg(&exe_path).spawn();
                } else {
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
                }
                ctx.notify(
                    "Программа добавлена в доверенные",
                    &format!("Запущена заново:\n{exe_path}"),
                    false,
                );
            } else {
                ctx.notify(
                    "Программа добавлена в доверенные",
                    &exe_path,
                    false,
                );
            }
        }
        UiAction::AddWhitelistExe => {
            if let Some(picked_exe) =
                prompt_open_exe_dialog(hwnd, "Выберите доверенную программу (.exe)")
            {
                ctx.update_config(|c| c.trust_program(&picked_exe));
            }
        }
        UiAction::RemoveWhitelistIndex(idx) => {
            ctx.update_config(|c| {
                c.remove_trusted_program(idx);
            });
        }
        UiAction::ToggleAdminAutostart => {
            let enable = !is_admin_autostart_enabled();
            if !ctx.request_admin_autostart(enable) {
                set_flash_message("Ничего не изменилось: нужно подтверждение администратора");
            } else if enable {
                set_flash_message("Настраиваю автозапуск, Vigil перезапустится");
            } else {
                set_flash_message("Автозапуск с правами администратора отключается");
            }
        }
        UiAction::ToggleAutostart if is_admin_autostart_enabled() => {
            set_flash_message("Уже включён автозапуск с правами администратора");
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
        UiAction::ToggleTrayIcon => {
            ctx.update_config(|c| c.show_tray_icon = !c.show_tray_icon);
            crate::tray::apply_icon_setting(ctx);
        }
        UiAction::ToggleInstantFreeze => {
            ctx.update_config(|c| c.instant_freeze = !c.instant_freeze);
        }
        UiAction::ToggleKernelAuditSetting => {
            ctx.update_config(|c| {
                c.use_kernel_audit_when_elevated = !c.use_kernel_audit_when_elevated
            });
        }
        UiAction::ToggleFreezeInProtectedApps => {
            ctx.update_config(|c| c.freeze_in_protected_apps = !c.freeze_in_protected_apps);
        }
        UiAction::FinishWelcome => {
            ctx.update_config(|c| c.welcome_shown = true);
            if let Some(Ok(mut st)) = GUI_STATE.get().map(|l| l.lock()) {
                st.open(View::Overview);
            }
        }
        UiAction::Uninstall => {
            // A separate process: this one is closed on the way.
            if let Ok(exe) = std::env::current_exe() {
                let _ = Command::new(exe).arg("--uninstall").spawn();
            }
        }
        UiAction::CreateDesktopShortcut => match create_desktop_shortcut(&ctx.base_dir) {
            Ok(lnk_path) => {
                set_flash_message(&format!("Ярлык создан: {}", lnk_path.display()));
            }
            Err(e) => {
                set_flash_message(&format!("Не удалось создать ярлык: {e}"));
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
    let (pid, started, related) = ctx
        .incidents
        .lock()
        .ok()
        .and_then(|store| {
            let rec = store.records.iter().find(|r| r.id == rec_id)?;
            Some((rec.pid, rec.process_started, rec.related.clone()))
        })
        .ok_or_else(|| "Запись не найдена".to_string())?;
    let result = control_process(pid, started, action);
    for process in related {
        // Some may be gone by now.
        let _ = control_process(process.pid, process.started, action);
    }
    result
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
            let q_wide = wide_text(&question);
            let t_wide = wide_null("Vigil");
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
            st.scroll = 0;
            st.flash = Some((format!("Теперь под охраной: {display_name}"), Instant::now()));
        }
    }
}

fn prompt_open_exe_dialog(owner: HWND, title_text: &str) -> Option<String> {
    unsafe {
        let filter = wide_text("Программы (*.exe)\0*.exe\0Все файлы (*.*)\0*.*\0\0");
        let title = wide_text(title_text);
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
        let title = wide_text(title_text);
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

/// Hash of the data on screen that can change without a click.
/// `None` if the user has changed their mind.
fn ask_about_claimed_file(owner: HWND, path: &Path) -> Option<Answer> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let question = format!(
        "Файл «{name}» станет вашим, и Vigil перестанет его охранять как ловушку.\n\n\
         Советуем переименовать его: файлы с таким именем вирусы ищут в первую очередь.\n\n\
         • «Да»: переименовать, а на его место поставить новую ловушку\n\
         • «Нет»: оставить имя. Новая ловушка появится рядом, если для неё есть другое имя\n\
         • «Отмена»: ничего не менять, файл останется ловушкой"
    );
    let (question, title) = (wide_text(&question), wide_null("Vigil"));
    match unsafe { MessageBoxW(owner, question.as_ptr(), title.as_ptr(), MB_YESNOCANCEL | MB_ICONQUESTION) } {
        IDYES => Some(Answer::MineRename),
        IDNO => Some(Answer::MineKeep),
        _ => None,
    }
}

/// Shows what the author will get. `None` if the user would rather not.
fn ask_about_report(owner: HWND, report: &Report) -> Option<Kind> {
    let question = [
        &t("Помогите улучшить Vigil! По таким сообщениям автор исправляет ошибки и учит Vigil замечать новых воров."),
        "\n\n",
        &report.text(),
        "\n",
        &t("Вашего имени, путей и содержимого файлов здесь нет."),
        "\n\n",
        &t("Откроется страница GitHub с этим текстом. Там его можно поправить, а отправите вы сами. После отправки его увидят все. Нужен аккаунт GitHub."),
        "\n\n",
        &t("• «Да»: программа честная, остановлена зря"),
        "\n",
        &t("• «Нет»: похоже на вора"),
        "\n",
        &t("• «Отмена»: не сообщать"),
    ]
    .concat();
    // Already in the right language; the names in it are not to be translated.
    let (question, title) = (wide_null(&question), wide_text("Сообщить автору"));
    match unsafe { MessageBoxW(owner, question.as_ptr(), title.as_ptr(), MB_YESNOCANCEL | MB_ICONQUESTION) } {
        IDYES => Some(Kind::Mistake),
        IDNO => Some(Kind::Thief),
        _ => None,
    }
}

fn content_signature() -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    if let Some(ctx) = GUI_CTX.get() {
        if let Ok(store) = ctx.incidents.lock() {
            store.records.len().hash(&mut h);
            for r in store.records.iter().take(20) {
                (r.id, r.status.label_ru()).hash(&mut h);
            }
        }
        if let Ok(targets) = ctx.targets.read() {
            targets.changed_decoys.hash(&mut h);
        }
        ctx.clipper.status_note().hash(&mut h);
        ctx.update_note.lock().unwrap().hash(&mut h);
        ctx.clipper.is_probe_running().hash(&mut h);
    }
    h.finish()
}

fn set_flash_message(msg: &str) {
    if let Some(st_lock) = GUI_STATE.get() {
        if let Ok(mut st) = st_lock.lock() {
            st.flash = Some((msg.to_string(), Instant::now()));
        }
    }
}

fn create_desktop_shortcut(base_dir: &Path) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = PathBuf::from(exe.to_string_lossy().trim_start_matches(r"\\?\"));
    let home = std::env::var("USERPROFILE").map_err(|e| e.to_string())?;
    let desktop = PathBuf::from(home).join("Desktop");
    for old in ["CanaryGuard.lnk", "FalconGuard.lnk"] {
        let _ = std::fs::remove_file(desktop.join(old));
    }
    let link = desktop.join("Vigil.lnk");
    crate::setup::create_shortcut(&link, &exe, base_dir).map_err(|e| e.to_string())?;
    Ok(link)
}
