use crate::lang::t;
use crate::state::wide_null;
use std::cell::RefCell;
use std::collections::HashMap;
use std::mem::{size_of, zeroed};
use std::time::Instant;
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

#[derive(Clone, Copy, Debug, Default, PartialEq)]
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

    /// The smallest rectangle that holds both.
    pub fn union(&self, o: &RectI) -> RectI {
        let (x, y) = (self.x.min(o.x), self.y.min(o.y));
        RectI::new(x, y, (self.x + self.w).max(o.x + o.w) - x, (self.y + self.h).max(o.y + o.h) - y)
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
    /// Icons that can be turned and scaled, made when first needed: glyph, and whether it is small.
    shapes: RefCell<HashMap<(&'static str, bool), IconShape>>,
    icon_face: &'static str,
    scale: f32,
}

const FINE: i32 = 4;

/// An icon drawn four times as large, to be scaled down again at any angle.
struct IconShape {
    size: i32,
    cover: Vec<u8>,
}

/// How an icon lies in its place: turned by degrees, scaled, and moved by pixels.
#[derive(Clone, Copy)]
pub struct Pose {
    pub angle: f32,
    pub scale: f32,
    pub dy: f32,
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
            shapes: RefCell::default(),
            icon_face: icons,
            scale,
        }
    }

    fn make_shape(&self, glyph: &str, small: bool) -> Option<IconShape> {
        let height = (if small { 11.0 } else { 17.0 } * self.scale).round() as i32 * FINE;
        let size = height * 3 / 2;
        let font = make_font(self.icon_face, -height, 400, true);
        let shape = unsafe { OffscreenCanvas::new(std::ptr::null_mut(), size, size) }.map(|mut canvas| {
            let r = RectI::new(0, 0, size, size);
            canvas.fill_rect(r, 0);
            canvas.draw_text(glyph, r, font, 0xFF_FFFF, TextAlign::Center, false);
            IconShape { size, cover: canvas.snapshot().iter().map(|px| *px as u8).collect() }
        });
        unsafe {
            DeleteObject(font as HGDIOBJ);
        }
        shape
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
    pub fade: Option<Fade>,
    pub strip: Option<Strip>,
}

/// The scrolling part of a page, drawn once and longer than what is seen of it. While the page
/// scrolls, only the right piece is copied out.
pub struct Strip {
    pub pixels: Vec<u32>,
    pub area: RectI,
    /// The scroll position of the first line, and the number of lines.
    pub from: i32,
    pub rows: i32,
}

/// The way from the picture on screen to the next one. Both are drawn once; the frames between
/// them are only mixed, which is quick enough for every refresh of the screen.
pub struct Fade {
    pub from: Vec<u32>,
    pub to: Vec<u32>,
    /// What differs between them.
    pub rect: RectI,
    /// A part whose new content also moves in from the side, by so many pixels.
    pub slide: Option<(RectI, f32)>,
    pub since: Instant,
}

impl Fade {
    /// `None` if the pictures are the same.
    pub fn new(from: Vec<u32>, to: Vec<u32>, width: i32) -> Option<Self> {
        let w = width as usize;
        let (mut x0, mut x1, mut y0, mut y1) = (w, 0, None, 0);
        for (y, (a, b)) in from.chunks_exact(w).zip(to.chunks_exact(w)).enumerate() {
            if a == b {
                continue;
            }
            let differs = |x: &usize| a[*x] != b[*x];
            x0 = (0..x0).find(differs).unwrap_or(x0);
            x1 = (x1..w).rev().find(differs).map_or(x1, |x| x + 1);
            y0.get_or_insert(y);
            y1 = y + 1;
        }
        let y0 = y0?;
        let rect = RectI::new(x0 as i32, y0 as i32, (x1 - x0) as i32, (y1 - y0) as i32);
        Some(Self { from, to, rect, slide: None, since: Instant::now() })
    }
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
            self.fade = None;
            self.strip = None;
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
        self.fade = None;
        self.strip = None;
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
    /// Holds a complete picture of the window.
    pub is_drawn: bool,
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
            is_drawn: false,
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

    /// Smooth ring around the middle of `r`, `width` pixels thick and as large as `radius`.
    pub fn draw_ring(&mut self, r: RectI, radius: f32, width: f32, rgb: u32, alpha: f32) {
        let c = r.intersect(&self.clip);
        let (mx, my) = (r.x as f32 + r.w as f32 / 2.0, r.y as f32 + r.h as f32 / 2.0);
        let stride = self.width;
        let buf = self.pixels_mut();
        for y in c.y..c.y + c.h {
            for x in c.x..c.x + c.w {
                let (dx, dy) = (x as f32 + 0.5 - mx, y as f32 + 0.5 - my);
                let off = ((dx * dx + dy * dy).sqrt() - (radius - width / 2.0)).abs();
                let cover = (width / 2.0 - off + 0.5).clamp(0.0, 1.0) * alpha;
                if cover > 0.0 {
                    let i = (y * stride + x) as usize;
                    buf[i] = alpha_blend_px(buf[i], rgb, (cover * 255.0) as u8);
                }
            }
        }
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

    pub fn pixel(&mut self, x: i32, y: i32) -> u32 {
        if !RectI::new(0, 0, self.width, self.height).contains(x, y) {
            return 0;
        }
        let at = (y * self.width + x) as usize;
        self.pixels_mut()[at] & 0x00FF_FFFF
    }

    /// Draws an icon in the middle of `cell`. Every pixel is the average of 16 points.
    pub fn draw_icon(&mut self, cell: RectI, fonts: &FontBank, glyph: &'static str, small: bool, pose: Pose, rgb: u32) {
        let mut shapes = fonts.shapes.borrow_mut();
        if !shapes.contains_key(&(glyph, small)) {
            let Some(shape) = fonts.make_shape(glyph, small) else {
                return;
            };
            shapes.insert((glyph, small), shape);
        }
        let shape = &shapes[&(glyph, small)];
        let c = cell.intersect(&self.clip);
        let stride = self.width;
        let (mx, my) = (cell.x as f32 + cell.w as f32 / 2.0, cell.y as f32 + cell.h as f32 / 2.0 + pose.dy);
        let (sin, cos) = pose.angle.to_radians().sin_cos();
        let (fine, middle) = (FINE as f32 / pose.scale.max(0.1), shape.size as f32 / 2.0);
        let buf = self.pixels_mut();
        for y in c.y..c.y + c.h {
            for x in c.x..c.x + c.w {
                let mut sum = 0u32;
                for i in 0..16 {
                    let dx = x as f32 + (i % 4) as f32 / 4.0 + 0.125 - mx;
                    let dy = y as f32 + (i / 4) as f32 / 4.0 + 0.125 - my;
                    let sx = ((dx * cos + dy * sin) * fine + middle).floor() as i32;
                    let sy = ((dy * cos - dx * sin) * fine + middle).floor() as i32;
                    if (0..shape.size).contains(&sx) && (0..shape.size).contains(&sy) {
                        sum += u32::from(shape.cover[(sy * shape.size + sx) as usize]);
                    }
                }
                if sum > 0 {
                    let i = (y * stride + x) as usize;
                    buf[i] = alpha_blend_px(buf[i], rgb, (sum / 16) as u8);
                }
            }
        }
    }

    /// Shows the piece of `strip` at a scroll position. Between two lines both count, so that slow
    /// movement does not jump from one to the next.
    pub fn draw_strip(&mut self, strip: &Strip, position: f32) {
        let (area, stride) = (strip.area, self.width as usize);
        let first = (position - strip.from as f32).clamp(0.0, (strip.rows - area.h).max(0) as f32);
        let part = (first.fract() * 256.0) as u32;
        let line = |y: i32| {
            let at = (y.min(strip.rows - 1) * area.w) as usize;
            &strip.pixels[at..at + area.w as usize]
        };
        let buf = self.pixels_mut();
        for y in 0..area.h {
            let at = (area.y + y) as usize * stride + area.x as usize;
            let (this, next) = (line(first as i32 + y), line(first as i32 + y + 1));
            mix_row(&mut buf[at..at + area.w as usize], this, next, next, part, 0);
        }
    }

    pub fn text_width(&mut self, text: &str, font: HFONT) -> i32 {
        let wide: Vec<u16> = t(text).encode_utf16().collect();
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

            let text = t(text);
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

    /// Pixels as 0xAARRGGBB rows.
    pub fn snapshot(&mut self) -> Vec<u32> {
        self.pixels_mut().to_vec()
    }

    /// Draws the picture `t` of the way through `fade`, from 0 to 1.
    pub fn draw_fade(&mut self, fade: &Fade, t: f32) {
        let stride = self.width as usize;
        let new = (t.clamp(0.0, 1.0) * 256.0).round() as u32;
        let r = fade.rect;
        let slide = fade.slide.filter(|_| new < 256);
        let buf = self.pixels_mut();
        for y in r.y as usize..(r.y + r.h) as usize {
            // What slides is drawn below.
            let (left, right) = match slide {
                Some((part, _)) if (part.y..part.y + part.h).contains(&(y as i32)) => (part.x, part.x + part.w),
                _ => (r.x + r.w, r.x + r.w),
            };
            for (x0, x1) in [(r.x, left), (right, r.x + r.w)] {
                let row = y * stride + x0 as usize..y * stride + x1.max(x0) as usize;
                let to = &fade.to[row.clone()];
                mix_row(&mut buf[row.clone()], &fade.from[row], to, to, new, 0);
            }
        }
        let Some((part, distance)) = slide else {
            return;
        };
        // Between two pixels both count, so slow movement does not jump from one to the next.
        let shift = distance * (1.0 - t);
        let whole = shift.floor();
        let second = (new as f32 * (shift - whole)) as u32;
        let (x0, x1) = (part.x, part.x + part.w);
        let near = whole as i32;
        // Columns for which both neighbours lie within the part.
        let a = (x0 + near + 1).clamp(x0, x1);
        let b = (x1 + near).clamp(a, x1);
        for y in part.y as usize..(part.y + part.h) as usize {
            let line = y * stride;
            let at = |x: i32| line + x as usize;
            let empty = fade.to[at(x0)];
            for x in (x0..a).chain(b..x1) {
                mix_row(&mut buf[at(x)..=at(x)], &fade.from[at(x)..=at(x)], &[empty], &[empty], new, 0);
            }
            if a >= b {
                continue;
            }
            mix_row(
                &mut buf[at(a)..at(b)],
                &fade.from[at(a)..at(b)],
                &fade.to[at(a - near)..at(b - near)],
                &fade.to[at(a - near - 1)..at(b - near - 1)],
                new - second,
                second,
            );
        }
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

/// `a` of `new_a` and `b` of `new_b` in 256ths, the rest is `old`. Each colour fits 16 bits, so
/// the compiler can work on many of them at once.
fn mix_row(out: &mut [u32], old: &[u32], new_a: &[u32], new_b: &[u32], a: u32, b: u32) {
    fn bytes(px: &[u32]) -> &[u8] {
        unsafe { std::slice::from_raw_parts(px.as_ptr().cast(), px.len() * 4) }
    }
    let out = unsafe { std::slice::from_raw_parts_mut(out.as_mut_ptr().cast::<u8>(), out.len() * 4) };
    let (rest, a, b) = ((256 - a - b) as u16, a as u16, b as u16);
    if b == 0 {
        for ((out, old), new) in out.iter_mut().zip(bytes(old)).zip(bytes(new_a)) {
            *out = ((*old as u16 * rest + *new as u16 * a) >> 8) as u8;
        }
        return;
    }
    for (((out, old), new_a), new_b) in out.iter_mut().zip(bytes(old)).zip(bytes(new_a)).zip(bytes(new_b)) {
        *out = ((*old as u16 * rest + *new_a as u16 * a + *new_b as u16 * b) >> 8) as u8;
    }
}

/// The colour between two others; `t` from 0 to 1.
pub fn mix(from: u32, to: u32, t: f32) -> u32 {
    alpha_blend_px(from, to, (t.clamp(0.0, 1.0) * 255.0) as u8) & 0x00FF_FFFF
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
