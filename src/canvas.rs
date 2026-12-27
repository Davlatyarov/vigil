use crate::state::wide_null;
use std::mem::{size_of, zeroed};
use windows_sys::Win32::Foundation::{RECT, SIZE};
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, CreateFontW, DeleteDC, DeleteObject, DrawTextW,
    GdiFlush, GetTextExtentPoint32W, GetTextFaceW, IntersectClipRect, SelectClipRgn, SelectObject,
    SetBkMode, SetTextColor, ANTIALIASED_QUALITY, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DIB_RGB_COLORS, DT_CENTER,
    DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_PATH_ELLIPSIS, DT_SINGLELINE, DT_VCENTER,
    DT_WORDBREAK, HBITMAP, HDC, HFONT, HGDIOBJ, OUT_DEFAULT_PRECIS, SRCCOPY, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// Emblem with straight alpha, drawn by `assets/make_logo.py`.
const LOGO_BGRA: &[u8] = include_bytes!("../assets/logo_128.bgra");
const LOGO_SIZE: usize = 128;

#[derive(Clone, Copy, Debug, Default)]
pub struct RectI {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl RectI {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    pub fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }

    pub fn intersect(&self, o: &RectI) -> RectI {
        let x = self.x.max(o.x);
        let y = self.y.max(o.y);
        let w = ((self.x + self.w).min(o.x + o.w) - x).max(0);
        let h = ((self.y + self.h).min(o.y + o.h) - y).max(0);
        RectI::new(x, y, w, h)
    }

    pub fn to_win_rect(&self) -> RECT {
        RECT {
            left: self.x,
            top: self.y,
            right: self.x + self.w,
            bottom: self.y + self.h,
        }
    }
}

pub const fn hex_colorref(rgb: u32) -> u32 {
    let r = (rgb >> 16) & 0xFF;
    let g = (rgb >> 8) & 0xFF;
    let b = rgb & 0xFF;
    r | (g << 8) | (b << 16)
}

pub struct FontBank {
    pub title: HFONT,
    pub number: HFONT,
    pub heading: HFONT,
    pub body: HFONT,
    pub strong: HFONT,
    pub small: HFONT,
    pub icon: HFONT,
    pub icon_small: HFONT,
}

impl FontBank {
    pub fn create(scale: f32) -> Self {
        let s = |px: i32| -> i32 { -((px as f32 * scale).round() as i32) };
        let icons = icon_font_face();
        Self {
            title: make_font("Segoe UI", s(24), 400, false),
            number: make_font("Segoe UI", s(22), 400, false),
            heading: make_font("Segoe UI Semibold", s(15), 600, false),
            body: make_font("Segoe UI", s(14), 400, false),
            strong: make_font("Segoe UI Semibold", s(14), 600, false),
            small: make_font("Segoe UI", s(12), 400, false),
            icon: make_font(icons, s(17), 400, true),
            icon_small: make_font(icons, s(11), 400, true),
        }
    }
}

impl Drop for FontBank {
    fn drop(&mut self) {
        unsafe {
            for f in [
                self.title,
                self.number,
                self.heading,
                self.body,
                self.strong,
                self.small,
                self.icon,
                self.icon_small,
            ] {
                if !f.is_null() {
                    DeleteObject(f as HGDIOBJ);
                }
            }
        }
    }
}

/// Windows 11 ships "Segoe Fluent Icons"; Windows 10 has the same glyph codes in the MDL2 font.
fn icon_font_face() -> &'static str {
    const FLUENT: &str = "Segoe Fluent Icons";
    unsafe {
        let dc = CreateCompatibleDC(std::ptr::null_mut());
        let font = make_font(FLUENT, -16, 400, true);
        let old = SelectObject(dc, font as HGDIOBJ);
        let mut buf = [0u16; 64];
        let len = GetTextFaceW(dc, buf.len() as i32, buf.as_mut_ptr()).max(1) as usize;
        SelectObject(dc, old);
        DeleteObject(font as HGDIOBJ);
        DeleteDC(dc);
        let face = String::from_utf16_lossy(&buf[..len]);
        if face.trim_end_matches('\0') == FLUENT {
            FLUENT
        } else {
            "Segoe MDL2 Assets"
        }
    }
}

fn make_font(face: &str, height: i32, weight: i32, grayscale: bool) -> HFONT {
    let quality = if grayscale { ANTIALIASED_QUALITY } else { CLEARTYPE_QUALITY };
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32,
            quality as u32,
            0,
            wide_null(face).as_ptr(),
        )
    }
}

#[derive(Clone, Copy)]
pub enum TextAlign {
    Left,
    Center,
}

/// Persistent renderer cache that reuses a single DIB backbuffer and font set across frames (0 per-frame allocations!)
/// and completely frees the backbuffer when the window is minimized/hidden to the system tray.
#[derive(Default)]
pub struct RendererCache {
    pub canvas: Option<OffscreenCanvas>,
    pub fonts: Option<FontBank>,
    pub cached_dpi: u32,
}

unsafe impl Send for RendererCache {}

impl RendererCache {
    pub unsafe fn prepare(&mut self, hdc: HDC, w: i32, h: i32, dpi: u32) -> bool {
        let need_new_canvas = match &self.canvas {
            Some(c) => c.width != w || c.height != h,
            None => true,
        };
        if need_new_canvas {
            self.canvas = None;
            self.canvas = OffscreenCanvas::new(hdc, w, h);
        }
        if self.fonts.is_none() || self.cached_dpi != dpi {
            let scale = dpi as f32 / 96.0;
            self.fonts = Some(FontBank::create(scale));
            self.cached_dpi = dpi;
        }
        self.canvas.is_some() && self.fonts.is_some()
    }

    pub fn release_and_trim_ram(&mut self) {
        self.canvas = None;
        self.fonts = None;
        self.cached_dpi = 0;
        trim_process_working_set();
    }
}

pub fn trim_process_working_set() {
    type SetProcessWorkingSetSizeFn =
        unsafe extern "system" fn(*mut core::ffi::c_void, usize, usize) -> i32;
    unsafe {
        let k32 = GetModuleHandleW(wide_null("kernel32.dll").as_ptr());
        if !k32.is_null() {
            if let Some(f) = GetProcAddress(k32, b"SetProcessWorkingSetSize\0".as_ptr()) {
                let set_ws: SetProcessWorkingSetSizeFn = std::mem::transmute(f);
                let _ = set_ws(GetCurrentProcess(), usize::MAX, usize::MAX);
            }
        }
    }
}

pub struct OffscreenCanvas {
    pub width: i32,
    pub height: i32,
    pub mem_dc: HDC,
    dib_bmp: HBITMAP,
    old_bmp: HGDIOBJ,
    pixels_ptr: *mut u32,
    clip: RectI,
}

impl OffscreenCanvas {
    pub unsafe fn new(target_dc: HDC, width: i32, height: i32) -> Option<Self> {
        let w = width.max(1);
        let h = height.max(1);
        let mem_dc = CreateCompatibleDC(target_dc);
        if mem_dc.is_null() {
            return None;
        }

        let mut bmi: BITMAPINFO = zeroed();
        bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = w;
        bmi.bmiHeader.biHeight = -h;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let dib_bmp = CreateDIBSection(
            mem_dc,
            &bmi,
            DIB_RGB_COLORS,
            &mut bits,
            std::ptr::null_mut(),
            0,
        );
        if dib_bmp.is_null() || bits.is_null() {
            DeleteDC(mem_dc);
            return None;
        }

        let old_bmp = SelectObject(mem_dc, dib_bmp as HGDIOBJ);
        SetBkMode(mem_dc, TRANSPARENT as i32);

        Some(Self {
            width: w,
            height: h,
            mem_dc,
            dib_bmp,
            old_bmp,
            pixels_ptr: bits as *mut u32,
            clip: RectI::new(0, 0, w, h),
        })
    }

    fn pixels_mut(&mut self) -> &mut [u32] {
        unsafe {
            // GDI may still hold queued text for the same memory.
            GdiFlush();
            std::slice::from_raw_parts_mut(self.pixels_ptr, (self.width * self.height) as usize)
        }
    }

    /// Limits all drawing to `r`; `None` allows the whole canvas again.
    pub fn set_clip(&mut self, r: Option<RectI>) {
        let full = RectI::new(0, 0, self.width, self.height);
        self.clip = r.map_or(full, |r| r.intersect(&full));
        unsafe {
            SelectClipRgn(self.mem_dc, std::ptr::null_mut());
            if r.is_some() {
                let c = self.clip;
                IntersectClipRect(self.mem_dc, c.x, c.y, c.x + c.w, c.y + c.h);
            }
        }
    }

    pub fn fill_rect(&mut self, r: RectI, rgb: u32) {
        let c = r.intersect(&self.clip);
        if c.w <= 0 || c.h <= 0 {
            return;
        }
        let stride = self.width as usize;
        let (x0, x1) = (c.x as usize, (c.x + c.w) as usize);
        let buf = self.pixels_mut();
        for y in c.y as usize..(c.y + c.h) as usize {
            buf[y * stride + x0..y * stride + x1].fill(0xFF00_0000 | rgb);
        }
    }

    /// Smooth rounded rectangle. Only the corners need per-pixel coverage.
    pub fn fill_round_rect(&mut self, r: RectI, radius: i32, rgb: u32) {
        let rad = radius.min(r.w / 2).min(r.h / 2);
        if rad <= 0 {
            self.fill_rect(r, rgb);
            return;
        }
        self.fill_rect(RectI::new(r.x, r.y + rad, r.w, r.h - rad * 2), rgb);
        self.fill_rect(RectI::new(r.x + rad, r.y, r.w - rad * 2, rad), rgb);
        self.fill_rect(RectI::new(r.x + rad, r.y + r.h - rad, r.w - rad * 2, rad), rgb);

        let clip = self.clip;
        let stride = self.width;
        let buf = self.pixels_mut();
        for dy in 0..rad {
            for dx in 0..rad {
                let ox = rad as f32 - dx as f32 - 0.5;
                let oy = rad as f32 - dy as f32 - 0.5;
                let cover = (rad as f32 - (ox * ox + oy * oy).sqrt() + 0.5).clamp(0.0, 1.0);
                let alpha = (cover * 255.0) as u8;
                if alpha == 0 {
                    continue;
                }
                for (px, py) in [
                    (r.x + dx, r.y + dy),
                    (r.x + r.w - 1 - dx, r.y + dy),
                    (r.x + dx, r.y + r.h - 1 - dy),
                    (r.x + r.w - 1 - dx, r.y + r.h - 1 - dy),
                ] {
                    if clip.contains(px, py) {
                        let i = (py * stride + px) as usize;
                        buf[i] = alpha_blend_px(buf[i], rgb, alpha);
                    }
                }
            }
        }
    }

    pub fn draw_box(&mut self, r: RectI, radius: i32, line: i32, fill: u32, border: u32) {
        self.fill_round_rect(r, radius, border);
        let inner = RectI::new(r.x + line, r.y + line, r.w - line * 2, r.h - line * 2);
        self.fill_round_rect(inner, radius - line, fill);
    }

    /// Draws the emblem scaled down by averaging, so small sizes stay smooth.
    pub fn draw_logo(&mut self, x: i32, y: i32, size: i32) {
        let clip = self.clip;
        let stride = self.width;
        let step = LOGO_SIZE as f32 / size.max(1) as f32;
        let span = |d: i32| {
            let from = ((d as f32 * step) as usize).min(LOGO_SIZE - 1);
            from..(((d + 1) as f32 * step).ceil() as usize).clamp(from + 1, LOGO_SIZE)
        };
        let buf = self.pixels_mut();
        for dy in 0..size {
            for dx in 0..size {
                if !clip.contains(x + dx, y + dy) {
                    continue;
                }
                let (mut b, mut g, mut r, mut a, mut n) = (0u32, 0u32, 0u32, 0u32, 0u32);
                for sy in span(dy) {
                    for sx in span(dx) {
                        let p = &LOGO_BGRA[(sy * LOGO_SIZE + sx) * 4..][..4];
                        let pa = p[3] as u32;
                        b += p[0] as u32 * pa;
                        g += p[1] as u32 * pa;
                        r += p[2] as u32 * pa;
                        a += pa;
                        n += 1;
                    }
                }
                if a > 0 {
                    let rgb = ((r / a) << 16) | ((g / a) << 8) | (b / a);
                    let i = ((y + dy) * stride + x + dx) as usize;
                    buf[i] = alpha_blend_px(buf[i], rgb, (a / n) as u8);
                }
            }
        }
    }

    pub fn text_width(&mut self, text: &str, font: HFONT) -> i32 {
        let wide: Vec<u16> = text.encode_utf16().collect();
        let mut size = SIZE { cx: 0, cy: 0 };
        unsafe {
            SelectObject(self.mem_dc, font as HGDIOBJ);
            GetTextExtentPoint32W(self.mem_dc, wide.as_ptr(), wide.len() as i32, &mut size);
        }
        size.cx
    }

    /// One line, or wrapped lines when `multiline`. Long file paths are shortened in the middle.
    pub fn draw_text(
        &mut self,
        text: &str,
        r: RectI,
        font: HFONT,
        rgb: u32,
        align: TextAlign,
        multiline: bool,
    ) {
        if text.is_empty() || r.w <= 0 || r.h <= 0 {
            return;
        }
        unsafe {
            GdiFlush();
            SelectObject(self.mem_dc, font as HGDIOBJ);
            SetTextColor(self.mem_dc, hex_colorref(rgb));

            let wide: Vec<u16> = text.encode_utf16().collect();
            let mut rc = r.to_win_rect();
            let h_flag = match align {
                TextAlign::Left => DT_LEFT,
                TextAlign::Center => DT_CENTER,
            };
            let flags = if multiline {
                h_flag | DT_WORDBREAK | DT_NOPREFIX
            } else {
                let cut = if text.contains('\\') { DT_PATH_ELLIPSIS } else { DT_END_ELLIPSIS };
                h_flag | DT_VCENTER | DT_SINGLELINE | cut | DT_NOPREFIX
            };
            DrawTextW(self.mem_dc, wide.as_ptr(), wide.len() as i32, &mut rc, flags);
        }
    }

    /// Pixels as 0xAARRGGBB rows, for the window preview test.
    #[cfg(test)]
    pub fn snapshot(&mut self) -> Vec<u32> {
        unsafe { GdiFlush() };
        self.pixels_mut().to_vec()
    }

    pub unsafe fn present(&self, target_dc: HDC) {
        GdiFlush();
        BitBlt(
            target_dc,
            0,
            0,
            self.width,
            self.height,
            self.mem_dc,
            0,
            0,
            SRCCOPY,
        );
    }
}

impl Drop for OffscreenCanvas {
    fn drop(&mut self) {
        unsafe {
            SelectObject(self.mem_dc, self.old_bmp);
            DeleteObject(self.dib_bmp as HGDIOBJ);
            DeleteDC(self.mem_dc);
        }
    }
}

#[inline]
fn alpha_blend_px(dst: u32, src_rgb: u32, alpha: u8) -> u32 {
    if alpha == 255 {
        return 0xFF00_0000 | src_rgb;
    }
    let a = alpha as u32;
    let inv = 255 - a;
    let dr = (dst >> 16) & 0xFF;
    let dg = (dst >> 8) & 0xFF;
    let db = dst & 0xFF;
    let sr = (src_rgb >> 16) & 0xFF;
    let sg = (src_rgb >> 8) & 0xFF;
    let sb = src_rgb & 0xFF;
    let r = (sr * a + dr * inv) / 255;
    let g = (sg * a + dg * inv) / 255;
    let b = (sb * a + db * inv) / 255;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}
